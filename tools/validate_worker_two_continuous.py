import argparse
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time
from uuid import UUID, uuid4

from backend import worker
from tools.validate_worker_global import (
    assert_pending_scope, comparable_packets, file_digest,
)
from tools.validate_worker_modbus_real import (
    check, ingestion_snapshot, module_state, results, verify_fc23_fixture,
)


FIRST_BATCH_SIZE = 6
SECOND_BATCH_SIZE = 2
POLL_SECONDS = 0.2
STAGE_TIMEOUT_SECONDS = 180
IDLE_SECONDS = 2
MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_CAPTURE_BYTES = 32 * 1024 * 1024
ERROR_MARKER = "A execução falhou. Nova consulta à fila dentro de 5 segundos."
STOP_MARKER = "Worker interrompido pelo utilizador."
OWNER_PID = re.compile(r":(\d+):[0-9a-fA-F-]{36}$")


def owner_pid(value):
    match = OWNER_PID.search(value or "")
    check(match is not None, "Formato worker_id desconhecido; não inferir o executor")
    return int(match.group(1))


def read_log(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_LOG_BYTES + 1)
    check(len(data) <= MAX_LOG_BYTES, "O log excedeu o limite de 2 MiB por worker")
    return data.decode("utf-8", errors="replace")


def signal_owned_group(child, sig):
    # Cada filho foi criado com start_new_session=True; nunca sinalizar
    # processos por nome nem um PID fornecido externamente ao teste.
    if child.poll() is None:
        try:
            os.killpg(child.pid, sig)
        except ProcessLookupError:
            pass


def ensure_stopped(children):
    errors = []
    for child in children:
        if child.poll() is None:
            signal_owned_group(child, signal.SIGINT)
    for child in children:
        if child.poll() is None:
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                signal_owned_group(child, signal.SIGKILL)
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    errors.append(child.pid)
    return errors


def batch_states(connection, ids):
    rows = connection.execute(
        """SELECT a.analysis_id, a.status AS analysis_status,
                  a.attempt_count AS ingestion_attempts,
                  m.status AS module_status
           FROM analyses a
           LEFT JOIN analysis_modules m
             ON m.analysis_id = a.analysis_id AND m.module_name = 'modbus'
           WHERE a.analysis_id = ANY(%s::uuid[])""",
        (list(ids),),
    ).fetchall()
    check(len(rows) == len(ids), "Uma análise temporária desapareceu")
    for row in rows:
        check(row["analysis_status"] != "failed"
              and row["module_status"] != "failed",
              f"Trabalho temporário falhou: {row['analysis_id']}")
    return rows


def both_participated(ingestion_owners, module_owners, pids):
    check(set(ingestion_owners) <= set(pids) and set(module_owners) <= set(pids),
          "Uma execução pertence a um processo externo ao teste")
    check(set(ingestion_owners) == set(pids),
          "EVIDÊNCIA INCONCLUSIVA: nem ambos os workers reservaram ingestões; "
          "não declarar concorrência integral aprovada apenas por dois processos vivos")
    check(set(module_owners) == set(pids),
          "EVIDÊNCIA INCONCLUSIVA: nem ambos os workers executaram módulos; "
          "isto não demonstra, por si só, um defeito no consumidor")


def validate(source_analysis_id):
    check(os.name == "posix", "Este teste destina-se a Linux/POSIX")
    test_ids = [uuid4() for _ in range(FIRST_BATCH_SIZE + SECOND_BATCH_SIZE)]
    allowed_ids = set(test_ids)
    created_ids = []
    children = []
    paths = {}
    appnames = []
    saved = {}

    with worker.connect() as connection:
        connection.execute("SET statement_timeout = '10s'")
        connection.execute("SET lock_timeout = '3s'")
        assert_pending_scope(connection, set())
        reference = connection.execute(
            """SELECT a.capture_id, a.packet_count, c.storage_path, c.sha256,
                      (SELECT COUNT(*) FROM packet_summaries p
                       WHERE p.analysis_id = a.analysis_id) AS summaries,
                      (SELECT COUNT(*) FROM packet_details d
                       WHERE d.analysis_id = a.analysis_id) AS details
               FROM analyses a JOIN captures c USING (capture_id)
               JOIN analysis_modules m USING (analysis_id)
               WHERE a.analysis_id = %s AND a.status = 'completed'
                 AND m.module_name = 'modbus' AND m.status = 'completed'
                 AND m.module_version = %s""",
            (source_analysis_id, worker.MODBUS_MODULE_VERSION),
        ).fetchone()
        check(reference is not None,
              "Referência inexistente ou sem ingestão/Modbus concluídos na versão atual")
        check(reference["packet_count"] == reference["summaries"] == reference["details"] == 15,
              "Este teste exige a referência sintética FC23 de 15 pacotes")
        check(bool(reference["storage_path"]), "A referência não tem caminho registado")
        capture_path = Path(reference["storage_path"])
        check(capture_path.is_file() and 0 < capture_path.stat().st_size <= MAX_CAPTURE_BYTES,
              "PCAP sintético ausente, vazio ou maior que 32 MiB")
        original_hash = file_digest(capture_path)
        if reference["sha256"] is not None:
            check(original_hash == reference["sha256"].lower(),
                  "SHA256 do ficheiro difere do registado")
        reference_ingestion = ingestion_snapshot(connection, source_analysis_id)
        reference_module = module_state(connection, source_analysis_id)
        expected_results = results(connection, source_analysis_id)
        verify_fc23_fixture(expected_results)
        expected_packets = comparable_packets(reference_ingestion)
        print("Pré-condições: OK — filas vazias, referência FC23 e ficheiro preservável")

        with tempfile.TemporaryDirectory(prefix="ot-v2-two-workers-") as directory:
            try:
                root = Path(__file__).resolve().parent.parent
                for index in range(2):
                    appname = f"otv2-two-workers-{uuid4()}"
                    environment = os.environ.copy()
                    environment.update({
                        "PGAPPNAME": appname,
                        "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8",
                        "ANALYSIS_LEASE_SECONDS": "60",
                        "ANALYSIS_HEARTBEAT_SECONDS": "1",
                        "ANALYSIS_MAX_ATTEMPTS": "3",
                        "ANALYSIS_RETRY_DELAY_SECONDS": "2",
                        "MODULE_LEASE_SECONDS": "60",
                        "MODULE_HEARTBEAT_SECONDS": "1",
                        "MODULE_MAX_ATTEMPTS": "3",
                        "MODULE_RETRY_DELAY_SECONDS": "2",
                        "TSHARK_TIMEOUT_SECONDS": "30",
                    })
                    path = Path(directory) / f"worker-{index + 1}.log"
                    with path.open("wb") as output:
                        child = subprocess.Popen(
                            [sys.executable, "-u", "-m", "backend.worker",
                             "--continuous", "--poll-seconds", str(POLL_SECONDS)],
                            cwd=root, env=environment, stdin=subprocess.DEVNULL,
                            stdout=output, stderr=subprocess.STDOUT,
                            start_new_session=True,
                        )
                    children.append(child)
                    paths[child.pid] = path
                    appnames.append(appname)

                next_scope_check = 0.0

                def observe():
                    nonlocal next_scope_check
                    logs = {}
                    for child in children:
                        check(child.poll() is None,
                              f"Worker {child.pid} terminou inesperadamente: {child.returncode}")
                        text = read_log(paths[child.pid])
                        check(ERROR_MARKER not in text and "Traceback (most recent call last)" not in text,
                              f"Worker {child.pid} registou uma falha; consultar diagnóstico")
                        logs[child.pid] = text
                    now = time.monotonic()
                    if now >= next_scope_check:
                        assert_pending_scope(connection, allowed_ids)
                        next_scope_check = now + 0.5
                    return logs

                def wait(predicate, message):
                    deadline = time.monotonic() + STAGE_TIMEOUT_SECONDS
                    while True:
                        logs = observe()
                        value = predicate(logs)
                        if value:
                            return value
                        check(time.monotonic() < deadline, message)
                        time.sleep(0.1)

                def idle():
                    deadline = time.monotonic() + IDLE_SECONDS
                    while True:
                        observe()
                        assert_pending_scope(connection, set())
                        if time.monotonic() >= deadline:
                            break
                        time.sleep(0.1)

                wait(lambda logs: all("Worker contínuo iniciado." in text
                                      for text in logs.values()),
                     "Os dois CLI não registaram o arranque")
                idle()
                print("Dois CLI --continuous: OK — vivos em vazio; PIDs "
                      + ", ".join(str(child.pid) for child in children))

                def enqueue_batch(ids, label):
                    assert_pending_scope(connection, set())
                    # Lote publicado de uma vez: ambos os workers veem a mesma
                    # fila global; não há mocks, filtros ou barreiras na aplicação.
                    with connection.transaction():
                        for analysis_id in ids:
                            connection.execute(
                                """INSERT INTO analyses (
                                       analysis_id, capture_id, status, schema_version,
                                       detail_coverage
                                   ) VALUES (%s, %s, 'queued', 1, 'selected_fields')""",
                                (analysis_id, reference["capture_id"]),
                            )
                    created_ids.extend(ids)
                    print(f"{label}: {len(ids)} análises temporárias publicadas", flush=True)
                    for analysis_id in ids:
                        print(f"  {analysis_id}")

                def batch_complete(ids):
                    current = batch_states(connection, ids)
                    return all(row["analysis_status"] == "completed"
                               and row["module_status"] == "completed" for row in current)

                def verify_batch(ids):
                    for analysis_id in ids:
                        snapshot = ingestion_snapshot(connection, analysis_id)
                        state = module_state(connection, analysis_id)
                        check(snapshot["analysis"]["status"] == "completed"
                              and snapshot["analysis"]["attempt_count"] == 1
                              and snapshot["analysis"]["packet_count"] == 15
                              and snapshot["analysis"]["run_token"] is not None
                              and snapshot["analysis"]["lease_expires_at"] is None,
                              "Ingestão não terminou numa única tentativa válida")
                        check(state["status"] == "completed"
                              and state["module_version"] == worker.MODBUS_MODULE_VERSION
                              and state["attempt_count"] == state["cycle_attempt_count"] == 1
                              and state["execution_cycle_id"] is not None
                              and state["run_token"] is not None
                              and state["completed_at"] is not None
                              and state["lease_expires_at"] is None,
                              "Módulo repetido, ciclo ausente ou estado final incorreto")
                        actual_results = results(connection, analysis_id)
                        verify_fc23_fixture(actual_results)
                        check(comparable_packets(snapshot) == expected_packets
                              and actual_results == expected_results,
                              "Pacotes, detalhes ou resultados diferem da referência FC23")
                        saved[analysis_id] = (snapshot, state, actual_results)

                first = test_ids[:FIRST_BATCH_SIZE]
                second = test_ids[FIRST_BATCH_SIZE:]
                enqueue_batch(first, "Lote 1")
                wait(lambda logs: batch_complete(first),
                     "O primeiro lote não terminou com os dois workers ativos")
                verify_batch(first)
                print("Lote 1: OK — seis ingestões completas e módulos reais, sem tentativas repetidas")
                idle()
                enqueue_batch(second, "Lote 2 após retorno a vazio")
                wait(lambda logs: batch_complete(second),
                     "Os workers não receberam o segundo lote após espera")
                verify_batch(second)
                print("Lote 2: OK — novos trabalhos recebidos sem reiniciar os processos")
                idle()
                logs = observe()
                pids = {child.pid for child in children}
                ingestion_owners = [owner_pid(item[0]["analysis"]["worker_id"])
                                    for item in saved.values()]
                module_owners = [owner_pid(item[1]["worker_id"]) for item in saved.values()]
                both_participated(ingestion_owners, module_owners, pids)
                for pid in sorted(pids):
                    print(f"Participação real PID {pid}: "
                          f"{ingestion_owners.count(pid)} ingestão(ões), "
                          f"{module_owners.count(pid)} módulo(s)")

                ingestion_tokens = [item[0]["analysis"]["run_token"] for item in saved.values()]
                module_tokens = [item[1]["run_token"] for item in saved.values()]
                cycles = [item[1]["execution_cycle_id"] for item in saved.values()]
                check(len(set(ingestion_tokens)) == len(set(module_tokens))
                      == len(set(cycles)) == len(test_ids),
                      "Token ou ciclo reutilizado entre trabalhos distintos")
                for analysis_id, (snapshot, state, expected) in saved.items():
                    owner = owner_pid(snapshot["analysis"]["worker_id"])
                    module_owner = owner_pid(state["worker_id"])
                    phrase = f"A processar análise {analysis_id}."
                    check(sum(text.count(phrase) for text in logs.values()) == 1
                          and logs[owner].count(phrase) == 1,
                          "O log indica uma ingestão repetida ou posse inconsistente")
                    module_phrase = f"tentativa 1; token {state['run_token']}"
                    check(sum(text.count(module_phrase) for text in logs.values()) == 1
                          and logs[module_owner].count(module_phrase) == 1,
                          "O log indica execução Modbus repetida ou executor inconsistente")
                    check(ingestion_snapshot(connection, analysis_id) == snapshot
                          and module_state(connection, analysis_id) == state
                          and results(connection, analysis_id) == expected,
                          "Um trabalho terminado foi alterado depois do retorno a vazio")
                check(sum(text.count("Módulo modbus: completed") for text in logs.values())
                      == len(test_ids), "Número de conclusões Modbus inesperado nos logs")
                print("Reservas/publicação: OK — oito ingestões e oito módulos; tokens/ciclos distintos")
                print("Retorno a vazio: OK — sem repetição de trabalhos concluídos")

                # Ensaio de paragem normal só em vazio, em ambos os grupos próprios.
                for child in children:
                    signal_owned_group(child, signal.SIGINT)
                for child in children:
                    check(child.wait(timeout=15) == 0,
                          f"Worker {child.pid} não terminou normalmente por SIGINT")
                    check(STOP_MARKER in read_log(paths[child.pid]),
                          f"Worker {child.pid} não registou a paragem em vazio")
                deadline = time.monotonic() + 10
                while True:
                    sessions = connection.execute(
                        """SELECT COUNT(*) AS total FROM pg_stat_activity
                           WHERE application_name = ANY(%s::text[])""",
                        (appnames,),
                    ).fetchone()["total"]
                    if sessions == 0:
                        break
                    check(time.monotonic() < deadline,
                          "Persistem sessões PostgreSQL dos workers parados")
                    time.sleep(0.1)
                assert_pending_scope(connection, set())
                check(ingestion_snapshot(connection, source_analysis_id) == reference_ingestion
                      and module_state(connection, source_analysis_id) == reference_module
                      and results(connection, source_analysis_id) == expected_results
                      and file_digest(capture_path) == original_hash,
                      "Referência ou ficheiro original alterados")
                print("Paragem: OK — dois SIGINT em vazio, códigos zero e sessões fechadas")
                print("Referência e PCAP: OK — preservados")
                warning_count = sum(read_log(path).count(
                    "O TShark produziu mensagens de diagnóstico."
                ) for path in paths.values())
                print(f"Diagnósticos TShark observados: {warning_count}; causa não investigada aqui")

            except Exception:
                for child in children:
                    path = paths.get(child.pid)
                    if path is not None and path.exists():
                        print(f"Últimas mensagens do worker {child.pid}:")
                        print(read_log(path)[-12000:])
                raise
            finally:
                active_exception = sys.exc_info()[0] is not None
                unstopped = ensure_stopped(children)
                if unstopped:
                    print("LIMPEZA NÃO CONFIRMADA: processos do teste ainda ativos: "
                          + ", ".join(map(str, unstopped)))
                    print("Não eliminar fixtures enquanto estes processos não pararem.")
                    if not active_exception:
                        raise RuntimeError("Não foi possível parar todos os workers do teste")
                elif created_ids:
                    try:
                        deleted = connection.execute(
                            """DELETE FROM analyses
                               WHERE analysis_id = ANY(%s::uuid[]) AND capture_id = %s""",
                            (created_ids, reference["capture_id"]),
                        )
                        check(deleted.rowcount == len(created_ids),
                              "Limpeza incompleta das análises temporárias")
                        print(f"Análises temporárias removidas: {deleted.rowcount}")
                    except Exception:
                        print("LIMPEZA NÃO CONFIRMADA; UUIDs do teste: "
                              + ", ".join(map(str, created_ids)))
                        if not active_exception:
                            raise

    print("Validação de dois workers CLI globais concluída.")
    print("Dois processos --continuous reais, filas partilhadas, extração/ingestão/Modbus reais; sem mocks.")
    print("Ambos participaram nas duas categorias; distribuição não tem de ser igual.")
    print("Não demonstra sobreposição temporal dos dois COPY, soak test, escala ou paragem em trabalho ativo.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Validar dois CLI --continuous sobre oito análises temporárias FC23. "
            "Parar API e restantes workers durante todo o teste."
        )
    )
    parser.add_argument("source_analysis_id", type=UUID)
    parser.add_argument("--confirm-exclusive", action="store_true")
    args = parser.parse_args()
    if not args.confirm_exclusive:
        parser.error("Parar API/outros workers e indicar --confirm-exclusive")
    validate(args.source_analysis_id)
