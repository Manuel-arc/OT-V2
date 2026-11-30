import argparse
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time
from uuid import UUID, uuid4

from backend import worker
from tools.validate_worker_modbus_real import (
    check, ingestion_snapshot, module_state, results,
)


STAGE_TIMEOUT_SECONDS = 45
COMMAND_TIMEOUT_SECONDS = 120
MAX_LOG_BYTES = 1024 * 1024


def assert_scope(connection, allowed_ids):
    pending = connection.execute(
        """SELECT analysis_id FROM analyses
           WHERE status IN ('queued', 'processing')
           UNION
           SELECT analysis_id FROM analysis_modules
           WHERE status IN ('queued', 'processing')""",
    ).fetchall()
    unexpected = {row["analysis_id"] for row in pending} - set(allowed_ids)
    check(not unexpected,
          "Existem trabalhos pendentes externos ao teste: "
          + ", ".join(sorted(map(str, unexpected))))


def emit(phase, job=None):
    # Não incluir caminhos de armazenamento no protocolo do teste.
    payload = None if job is None else {
        key: job[key] for key in (
            "analysis_id", "run_token", "worker_id", "attempt_count"
        )
    }
    print(
        f"OTV2_INGESTION_CLAIM:{phase}:{os.getpid()}:"
        + json.dumps(payload, default=str, separators=(",", ":")),
        flush=True,
    )


def wait_command(expected):
    ready, _, _ = select.select(
        [sys.stdin.buffer], [], [], COMMAND_TIMEOUT_SECONDS,
    )
    check(bool(ready), f"Prazo excedido à espera de {expected}")
    received = sys.stdin.buffer.readline(64)
    check(received == (expected + "\n").encode("ascii"),
          f"Canal fechado ou comando inválido; esperado {expected}")


def send(child, command):
    check(child.poll() is None and child.stdin is not None,
          "Processo filho terminou antes do comando")
    child.stdin.write((command + "\n").encode("ascii"))
    child.stdin.flush()


def read_log(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_LOG_BYTES + 1)
    check(len(data) <= MAX_LOG_BYTES, "Log do filho excedeu 1 MiB")
    return data.decode("utf-8", errors="replace")


def read_event(text, phase, pid):
    prefix = f"OTV2_INGESTION_CLAIM:{phase}:{pid}:"
    matches = []
    for line in text.splitlines(keepends=True):
        # Ignorar uma escrita parcial até a linha estar completa.
        if line.endswith("\n") and line.startswith(prefix):
            matches.append(json.loads(line[len(prefix):]))
    check(len(matches) <= 1, f"Evento {phase} repetido pelo processo {pid}")
    return (True, matches[0]) if matches else (False, None)


def wait_events(children, paths, phase):
    deadline = time.monotonic() + STAGE_TIMEOUT_SECONDS
    while True:
        observed = {}
        for child in children:
            check(child.poll() is None,
                  f"Filho {child.pid} terminou antes do fim: {child.returncode}")
            found, payload = read_event(read_log(paths[child.pid]), phase, child.pid)
            if found:
                observed[child.pid] = payload
        if len(observed) == len(children):
            return observed
        check(time.monotonic() < deadline,
              f"Prazo excedido à espera de {phase} nos dois filhos")
        time.sleep(0.05)


def stop_owned(child):
    if child.poll() is None:
        child.kill()
        child.wait(timeout=10)
    if child.stdin is not None:
        child.stdin.close()


def run_child(allowed_ids):
    # Executar exclusivamente claim_job() real, nunca main()/extração/ingestão.
    with worker.connect() as connection:
        connection.execute("SET statement_timeout = '10s'")
        connection.execute("SET lock_timeout = '3s'")
        emit("READY")
        for phase in ("LOCKED", "SINGLE", "PAIR", "EMPTY"):
            wait_command(phase)
            assert_scope(connection, allowed_ids)
            job = worker.claim_job(connection)
            if job is not None:
                check(job["analysis_id"] in allowed_ids,
                      "claim_job reservou uma análise externa ao teste")
            emit(phase, job)
        wait_command("EXIT")


def analysis_state(connection, analysis_id):
    row = connection.execute(
        "SELECT * FROM analyses WHERE analysis_id = %s", (analysis_id,),
    ).fetchone()
    check(row is not None, "Análise temporária desapareceu")
    return dict(row)


def check_reservation(connection, before, payload, pid):
    analysis_id = UUID(payload["analysis_id"])
    state = analysis_state(connection, analysis_id)
    changed = {
        "status", "run_token", "worker_id", "attempt_count", "heartbeat_at",
        "lease_expires_at", "next_attempt_at", "completed_at", "error_summary",
    }
    check(
        {key: value for key, value in state.items() if key not in changed}
        == {key: value for key, value in before.items() if key not in changed},
        "A reserva alterou campos que não pertencem à execução",
    )
    check(state["status"] == "processing"
          and state["attempt_count"] == payload["attempt_count"] == 1
          and state["run_token"] == UUID(payload["run_token"])
          and state["worker_id"] == payload["worker_id"]
          and f":{pid}:" in state["worker_id"]
          and state["heartbeat_at"] is not None
          and state["lease_expires_at"] is not None
          and state["next_attempt_at"] is None
          and state["completed_at"] is None
          and state["error_summary"] is None,
          "Estado, token, lease, worker ou contador incorretos na reserva")
    return state


def validate(source_analysis_id):
    check(os.name == "posix", "Este teste destina-se a Linux/POSIX")
    ids = [uuid4(), uuid4(), uuid4()]
    allowed = set(ids)
    created = []
    children = []
    paths = {}

    with worker.connect() as connection:
        connection.execute("SET statement_timeout = '10s'")
        connection.execute("SET lock_timeout = '3s'")
        assert_scope(connection, set())
        reference = connection.execute(
            """SELECT capture_id FROM analyses
               WHERE analysis_id = %s AND status = 'completed'""",
            (source_analysis_id,),
        ).fetchone()
        check(reference is not None, "Referência inexistente ou ingestão não concluída")
        reference_ingestion = ingestion_snapshot(connection, source_analysis_id)
        reference_module = module_state(connection, source_analysis_id)
        reference_results = results(connection, source_analysis_id)
        print("Pré-condição: OK — filas vazias; referência concluída")

        with tempfile.TemporaryDirectory(prefix="ot-v2-ingestion-concurrency-") as directory:
            try:
                def create_queued(analysis_id):
                    connection.execute(
                        """INSERT INTO analyses (
                               analysis_id, capture_id, status, schema_version,
                               detail_coverage, attempt_count
                           ) VALUES (%s, %s, 'queued', 1, 'selected_fields', 0)""",
                        (analysis_id, reference["capture_id"]),
                    )
                    created.append(analysis_id)
                    print(f"Análise temporária: {analysis_id}")
                    return analysis_state(connection, analysis_id)

                before = {ids[0]: create_queued(ids[0])}
                root = Path(__file__).resolve().parent.parent
                for index in range(2):
                    path = Path(directory) / f"child-{index + 1}.log"
                    command = [sys.executable, "-u", "-m",
                               "tools.validate_ingestion_concurrency", "--child"]
                    for value in ids:
                        command.extend(["--allowed-analysis-id", str(value)])
                    with path.open("wb") as output:
                        child = subprocess.Popen(
                            command, cwd=root, stdin=subprocess.PIPE,
                            stdout=output, stderr=subprocess.STDOUT,
                        )
                    children.append(child)
                    paths[child.pid] = path
                wait_events(children, paths, "READY")

                # Primeiro demonstrar que SKIP LOCKED evita ficar à espera
                # de uma linha reservada numa transação independente.
                with connection.transaction():
                    connection.execute(
                        "SELECT analysis_id FROM analyses WHERE analysis_id = %s FOR UPDATE",
                        (ids[0],),
                    )
                    for child in children:
                        send(child, "LOCKED")
                    skipped = wait_events(children, paths, "LOCKED")
                    check(all(payload is None for payload in skipped.values()),
                          "Um executor reservou uma linha bloqueada por outra transação")
                    check(analysis_state(connection, ids[0]) == before[ids[0]],
                          "O candidato bloqueado foi alterado")
                print("FOR UPDATE SKIP LOCKED: OK — dois processos ignoraram a linha ocupada")

                assert_scope(connection, allowed)
                for child in children:
                    send(child, "SINGLE")
                single = wait_events(children, paths, "SINGLE")
                winners = [(pid, payload) for pid, payload in single.items()
                           if payload is not None]
                check(len(winners) == 1
                      and UUID(winners[0][1]["analysis_id"]) == ids[0],
                      "Uma única ingestão não produziu exatamente uma reserva")
                pid, payload = winners[0]
                reserved = {ids[0]: check_reservation(
                    connection, before[ids[0]], payload, pid,
                )}
                print("Um candidato, dois processos: OK — uma reserva e um retorno None")

                # Agora provar que duas ingestões distintas podem ser
                # reservadas sem os dois executores receberem o mesmo UUID.
                before[ids[1]] = create_queued(ids[1])
                before[ids[2]] = create_queued(ids[2])
                assert_scope(connection, allowed)
                for child in children:
                    send(child, "PAIR")
                pair = wait_events(children, paths, "PAIR")
                check(all(payload is not None for payload in pair.values()),
                      "Um dos dois candidatos não foi reservado")
                check({UUID(payload["analysis_id"]) for payload in pair.values()}
                      == set(ids[1:]),
                      "Os executores não reservaram duas ingestões distintas")
                for pid, payload in pair.items():
                    value = UUID(payload["analysis_id"])
                    reserved[value] = check_reservation(connection, before[value], payload, pid)
                check(len({row["run_token"] for row in reserved.values()}) == 3,
                      "Foi reutilizado um token entre reservas diferentes")
                check(analysis_state(connection, ids[0]) == reserved[ids[0]],
                      "A segunda disputa alterou a primeira reserva")
                print("Dois candidatos, dois processos: OK — reservas distintas, um token por tentativa")

                for child in children:
                    send(child, "EMPTY")
                empty = wait_events(children, paths, "EMPTY")
                check(all(payload is None for payload in empty.values()),
                      "Um executor voltou a reservar uma ingestão processing")
                for value in ids:
                    check(analysis_state(connection, value) == reserved[value],
                          "Uma passagem sem queued alterou uma reserva")
                print("Sem candidatos queued: OK — reservas processing não repetidas")

                for child in children:
                    send(child, "EXIT")
                for child in children:
                    check(child.wait(timeout=10) == 0,
                          f"Processo filho {child.pid} terminou com erro")
                for value in ids:
                    snapshot = ingestion_snapshot(connection, value)
                    check(not snapshot["summaries"] and not snapshot["details"]
                          and snapshot["analysis"]["packet_count"] == 0,
                          "O teste de reservas criou pacotes ou detalhes")
                    check(connection.execute(
                        "SELECT 1 FROM analysis_modules WHERE analysis_id = %s", (value,),
                    ).fetchone() is None, "Foi agendado um módulo sem ingestão")
                check(ingestion_snapshot(connection, source_analysis_id) == reference_ingestion
                      and module_state(connection, source_analysis_id) == reference_module
                      and results(connection, source_analysis_id) == reference_results,
                      "A análise de referência foi alterada")
                print("Pacotes e módulos temporários: OK — não foram criados")
                print("Referência: OK — ingestão, módulo e resultados preservados")

            except Exception:
                for child in children:
                    path = paths.get(child.pid)
                    if path is not None and path.exists():
                        print(f"Diagnóstico do filho {child.pid}:")
                        print(read_log(path)[-6000:])
                raise
            finally:
                for child in children:
                    stop_owned(child)
                if created:
                    deleted = connection.execute(
                        """DELETE FROM analyses
                           WHERE analysis_id = ANY(%s::uuid[]) AND capture_id = %s""",
                        (created, reference["capture_id"]),
                    )
                    check(deleted.rowcount == len(created),
                          "Limpeza incompleta das análises temporárias")
                    print(f"Análises temporárias removidas: {deleted.rowcount}")

    print("Validação da reserva concorrente de ingestões concluída.")
    print("claim_job() e PostgreSQL reais; sem mocks, main(), TShark, heartbeat ou COPY.")
    print("Não demonstra ingestões simultâneas completas nem interrupção durante COPY.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Testar claim_job() com dois processos reais e filas exclusivas. "
            "API e outros workers têm de estar parados durante todo o teste."
        )
    )
    parser.add_argument("source_analysis_id", type=UUID, nargs="?")
    parser.add_argument("--confirm-exclusive", action="store_true")
    parser.add_argument("--child", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--allowed-analysis-id", type=UUID, action="append",
                        default=[], help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.child:
        if args.source_analysis_id is not None or len(set(args.allowed_analysis_id)) != 3:
            parser.error("Modo filho exige exatamente os três UUIDs temporários")
        run_child(set(args.allowed_analysis_id))
    else:
        if args.source_analysis_id is None or not args.confirm_exclusive:
            parser.error("Indicar referência e --confirm-exclusive após parar API/outros workers")
        if args.allowed_analysis_id:
            parser.error("Não indicar UUIDs de filho no modo principal")
        validate(args.source_analysis_id)
