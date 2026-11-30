import argparse
import ast
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import types
from unittest.mock import patch
from uuid import UUID, uuid4

from backend import worker
from tools.validate_ingestion_copy_interrupt import (
    create_tsv, prepare_extract, observe_copy, packet_counts,
    validate_imported_packets, TOTAL_ROWS, PAUSE_AFTER_ROWS,
)
from tools.validate_worker_global import assert_pending_scope, file_digest
from tools.validate_worker_modbus_real import (
    check, ingestion_snapshot, module_state, results,
)


LEASE_SECONDS = 12
HEARTBEAT_SECONDS = 1
POLL_SECONDS = 0.2
WAIT_SECONDS = 60
MAX_LOG_BYTES = 2 * 1024 * 1024
STOP_MESSAGE = "Worker interrompido pelo utilizador."


def read_log(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_LOG_BYTES + 1)
    check(len(data) <= MAX_LOG_BYTES, "Log do teste excedeu 2 MiB")
    return data.decode("utf-8", errors="replace")


def cli_node(source_text):
    expected = ast.dump(ast.parse('__name__ == "__main__"', mode="eval").body)
    nodes = [node for node in ast.parse(source_text).body
             if isinstance(node, ast.If) and ast.dump(node.test) == expected]
    check(len(nodes) == 1, "Não foi identificado um único bloco CLI do worker")
    return ast.Module(body=nodes, type_ignores=[])


def parse_pause(text, analysis_id, child_pid):
    prefix = f"OTV2_ACTIVE_SIGNAL:{analysis_id}:{child_pid}:"
    matches = []
    for line in text.splitlines(keepends=True):
        if line.endswith("\n") and line.startswith(prefix):
            matches.append(int(line.strip()[len(prefix):]))
    check(len(matches) <= 1, "O filho declarou mais de uma pausa")
    return matches[0] if matches else None


def wait_for(predicate, message, *, child=None, timeout=WAIT_SECONDS):
    deadline = time.monotonic() + timeout
    while True:
        if child is not None:
            check(child.poll() is None,
                  f"O filho terminou antes da observação: {child.returncode}")
        result = predicate()
        if result:
            return result
        check(time.monotonic() < deadline, message)
        time.sleep(0.1)


def classify_exit(returncode, sent_signal, text):
    if sent_signal == signal.SIGINT:
        check(returncode == 0 and STOP_MESSAGE in text,
              "SIGINT não percorreu a saída normal esperada do CLI; rever log")
        return "SIGINT capturado pelo CLI; saída normal (0)"
    check(returncode in (0, -signal.SIGTERM),
          f"Código inesperado após SIGTERM: {returncode}")
    if returncode == -signal.SIGTERM:
        return "SIGTERM terminou o processo por sinal (-15), sem demonstrar shutdown gracioso"
    check(STOP_MESSAGE in text, "SIGTERM devolveu 0 sem evidência de saída normal; rever log")
    return "SIGTERM produziu saída normal (0); rever a política do handler instalado"


def kill_owned_group(child):
    # Só grupo próprio, criado por este teste com start_new_session=True.
    if child is not None and child.poll() is None:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait(timeout=10)


def child_main(analysis_id, tsv_path, capture_path, mode):
    """Executar o bloco CLI atual sem modificar os seus handlers/loop.

    Instrumentação só neste processo: TSV em vez de TShark; pausa na leitura
    do segundo COPY; ficheiros de extração dentro da pasta privada do pai.
    O bloco CLI é lido do worker.py instalado e compilado sem alterações.
    Não é um lançamento nativo python -m backend.worker sem instrumentação.
    """
    with worker.connect() as observer:
        assert_pending_scope(observer, {analysis_id})

    real_ingest = worker.ingest
    real_records = worker.records
    context = {"path": None, "pid": None, "pass": 0}

    def tracked_ingest(connection, job, extracted_path, version):
        check(job["analysis_id"] == analysis_id,
              "O worker reservou uma análise externa ao teste")
        context["path"] = extracted_path
        context["pid"] = connection.execute(
            "SELECT pg_backend_pid() AS pid"
        ).fetchone()["pid"]
        return real_ingest(connection, job, extracted_path, version)

    def controlled_records(path):
        check(path == context["path"], "Extração inesperada")
        context["pass"] += 1
        current = context["pass"]
        for number, fields in enumerate(real_records(path), start=1):
            if mode == "pause" and current == 2 and number == PAUSE_AFTER_ROWS + 1:
                print(f"OTV2_ACTIVE_SIGNAL:{analysis_id}:{os.getpid()}:{context['pid']}",
                      flush=True)
                threading.Event().wait(WAIT_SECONDS)
                raise RuntimeError("O teste não enviou o sinal dentro do prazo")
            yield fields

    scratch = tsv_path.parent.resolve()
    real_tempdir = tempfile.TemporaryDirectory

    def confined_tempdir(*args, **kwargs):
        check(not args and "dir" not in kwargs,
              "Contrato de TemporaryDirectory mudou; rever a limpeza")
        return real_tempdir(dir=scratch, **kwargs)

    test_tempfile = types.SimpleNamespace(TemporaryDirectory=confined_tempdir)
    path = Path(worker.__file__).resolve()
    original_cli = compile(cli_node(path.read_text(encoding="utf-8")), str(path), "exec")
    # O main real, o scheduler, reservas, heartbeat e transações não são substituídos.
    with patch.object(worker, "extract", prepare_extract(tsv_path, capture_path)), \
         patch.object(worker, "ingest", tracked_ingest), \
         patch.object(worker, "records", controlled_records), \
         patch.object(worker, "tempfile", test_tempfile), \
         patch.dict(worker.__dict__, {"__name__": "__main__"}), \
         patch.object(sys, "argv", [str(path), "--continuous",
                                    "--poll-seconds", str(POLL_SECONDS)]):
        exec(original_cli, worker.__dict__)


def validate(source_analysis_id):
    check(os.name == "posix", "Este teste destina-se a Linux/POSIX")
    with worker.connect() as connection:
        connection.execute("SET statement_timeout = '10s'")
        connection.execute("SET lock_timeout = '3s'")
        assert_pending_scope(connection, set())
        check(connection.execute(
            "SELECT to_regclass('pg_catalog.pg_stat_progress_copy') AS relation"
        ).fetchone()["relation"] is not None, "pg_stat_progress_copy indisponível")
        reference = connection.execute(
            """SELECT a.capture_id, c.storage_path FROM analyses a
               JOIN captures c USING (capture_id)
               WHERE a.analysis_id = %s AND a.status = 'completed'""",
            (source_analysis_id,),
        ).fetchone()
        check(reference is not None and bool(reference["storage_path"]),
              "Referência inexistente/incompleta")
        capture_path = Path(reference["storage_path"])
        check(capture_path.is_file(), "Ficheiro da referência ausente")
        original_hash = file_digest(capture_path)
        original_ingestion = ingestion_snapshot(connection, source_analysis_id)
        original_module = module_state(connection, source_analysis_id)
        original_results = results(connection, source_analysis_id)
        print("Pré-condições: OK — filas vazias, referência e progresso COPY disponíveis")

        with tempfile.TemporaryDirectory(prefix="ot-v2-active-signals-") as directory:
            root = Path(directory)
            tsv_path = root / "synthetic.tsv"
            create_tsv(tsv_path)
            check(tsv_path.stat().st_size <= 8 * 1024 * 1024, "TSV excedeu 8 MiB")

            for signum in (signal.SIGINT, signal.SIGTERM):
                analysis_id = uuid4()
                created = False
                children = []
                paths = []
                name = signal.Signals(signum).name
                appnames = []
                print(f"Caso {name}: preparação de {analysis_id}", flush=True)
                try:
                    assert_pending_scope(connection, set())
                    connection.execute(
                        """INSERT INTO analyses (
                               analysis_id, capture_id, status, schema_version, detail_coverage
                           ) VALUES (%s, %s, 'queued', 1, 'selected_fields')""",
                        (analysis_id, reference["capture_id"]),
                    )
                    created = True

                    def launch(mode):
                        log_path = root / f"{name}-{mode}.log"
                        appname = f"otv2-sig-{uuid4()}"
                        environment = os.environ.copy()
                        environment.update({
                            "PGAPPNAME": appname, "PYTHONUNBUFFERED": "1",
                            "PYTHONIOENCODING": "utf-8",
                            "ANALYSIS_LEASE_SECONDS": str(LEASE_SECONDS),
                            "ANALYSIS_HEARTBEAT_SECONDS": str(HEARTBEAT_SECONDS),
                            "ANALYSIS_MAX_ATTEMPTS": "3",
                            "ANALYSIS_RETRY_DELAY_SECONDS": "1",
                            "MODULE_LEASE_SECONDS": str(LEASE_SECONDS),
                            "MODULE_HEARTBEAT_SECONDS": str(HEARTBEAT_SECONDS),
                            "MODULE_MAX_ATTEMPTS": "3",
                            "MODULE_RETRY_DELAY_SECONDS": "1",
                        })
                        with log_path.open("wb") as output:
                            child = subprocess.Popen(
                                [sys.executable, "-u", "-m", "tools.validate_worker_active_signals",
                                 "--child-analysis-id", str(analysis_id),
                                 "--tsv", str(tsv_path), "--capture-path", str(capture_path),
                                 "--mode", mode],
                                cwd=Path(__file__).resolve().parent.parent,
                                env=environment, stdin=subprocess.DEVNULL,
                                stdout=output, stderr=subprocess.STDOUT,
                                start_new_session=True,
                            )
                        children.append(child)
                        paths.append(log_path)
                        appnames.append(appname)
                        return child, log_path

                    child, log_path = launch("pause")
                    pid = wait_for(lambda: parse_pause(read_log(log_path), analysis_id, child.pid),
                                   "Não chegou à pausa dos detalhes", child=child)
                    progress = wait_for(lambda: observe_copy(connection, pid, "details"),
                                        "Servidor não confirmou COPY details ativo", child=child)
                    before = connection.execute(
                        "SELECT * FROM analyses WHERE analysis_id = %s", (analysis_id,),
                    ).fetchone()
                    check(before["status"] == "processing" and before["attempt_count"] == 1,
                          "Reserva inicial incorreta")

                    def renewed():
                        row = connection.execute(
                            """SELECT heartbeat_at > %s AS renewed,
                                      lease_expires_at > clock_timestamp() AS valid
                               FROM analyses WHERE analysis_id = %s""",
                            (before["heartbeat_at"], analysis_id),
                        ).fetchone()
                        return row["renewed"] is True and row["valid"] is True

                    wait_for(renewed, "Heartbeat não renovou durante COPY", child=child, timeout=8)
                    check(packet_counts(connection, analysis_id)
                          == {"summaries": 0, "details": 0, "modules": 0},
                          "Publicação parcial anterior ao sinal")
                    print(f"COPY details: OK — {progress['tuples_processed']} linhas processadas; "
                          "heartbeat ativo, resumos/detalhes ainda não confirmados")

                    # Sinal só ao PID do worker, como um supervisor faria.
                    # Neste ensaio não existe subprocesso TShark: extract é controlado.
                    child.send_signal(signum)
                    code = child.wait(timeout=15)
                    outcome = classify_exit(code, signum, read_log(log_path))
                    print(f"Comportamento observado: {outcome}")

                    def no_sessions():
                        return connection.execute(
                            """SELECT COUNT(*) AS total FROM pg_stat_activity
                               WHERE application_name = ANY(%s::text[])""",
                            (appnames,),
                        ).fetchone()["total"] == 0

                    wait_for(no_sessions, "Sessões do filho não fecharam", timeout=15)
                    after = connection.execute(
                        "SELECT * FROM analyses WHERE analysis_id = %s", (analysis_id,),
                    ).fetchone()
                    check(after["status"] == "processing"
                          and after["run_token"] == before["run_token"]
                          and after["attempt_count"] == 1
                          and after["completed_at"] is None,
                          "Estado inesperado após o sinal; rever antes de alterar a aplicação")
                    check(packet_counts(connection, analysis_id)
                          == {"summaries": 0, "details": 0, "modules": 0},
                          "COPY interrompido deixou resultados confirmados")
                    print("Rollback e ligações: OK — zero publicação parcial e sessões fechadas")

                    def expired():
                        row = connection.execute(
                            "SELECT * FROM analyses WHERE analysis_id = %s", (analysis_id,),
                        ).fetchone()
                        check(row["heartbeat_at"] == after["heartbeat_at"]
                              and row["lease_expires_at"] == after["lease_expires_at"],
                              "Heartbeat continuou depois da saída")
                        now = connection.execute("SELECT clock_timestamp() AS now").fetchone()["now"]
                        return row["lease_expires_at"] <= now

                    wait_for(expired, "Lease não expirou naturalmente", timeout=30)
                    print("Lease: OK — expirou sem UPDATE do prazo")
                    assert_pending_scope(connection, {analysis_id})
                    resumed, resumed_log = launch("resume")

                    def completed():
                        row = connection.execute(
                            "SELECT * FROM analyses WHERE analysis_id = %s", (analysis_id,),
                        ).fetchone()
                        check(row["status"] != "failed", "A ingestão recuperada falhou")
                        module = connection.execute(
                            """SELECT status FROM analysis_modules
                               WHERE analysis_id = %s AND module_name = 'modbus'""",
                            (analysis_id,),
                        ).fetchone()
                        check(module is None or module["status"] != "failed", "O módulo falhou")
                        return row if row["status"] == "completed" and module is not None                             and module["status"] == "completed" else None

                    final = wait_for(completed, "A retomada não concluiu", child=resumed)
                    check(final["attempt_count"] == 2
                          and final["run_token"] != before["run_token"]
                          and final["packet_count"] == TOTAL_ROWS
                          and final["lease_expires_at"] is None,
                          "Tentativas/token ou publicação da retomada incorretos")
                    validate_imported_packets(connection, analysis_id)
                    module = module_state(connection, analysis_id)
                    check(module["attempt_count"] == module["cycle_attempt_count"] == 1
                          and module["execution_cycle_id"] is not None,
                          "Módulo repetido na retomada")
                    check(results(connection, analysis_id) == {"operations": [], "unmatched": []},
                          "O TSV sem mensagens Modbus produziu operações inesperadas")
                    check(packet_counts(connection, analysis_id) == {
                        "summaries": TOTAL_ROWS, "details": TOTAL_ROWS, "modules": 1,
                    }, "Duplicação ou perda de pacotes na retomada")
                    snapshot = ingestion_snapshot(connection, analysis_id)
                    time.sleep(0.5)
                    check(resumed.poll() is None
                          and ingestion_snapshot(connection, analysis_id) == snapshot
                          and module_state(connection, analysis_id) == module,
                          "Repetição posterior ou saída inesperada")
                    resumed.send_signal(signal.SIGINT)
                    check(resumed.wait(timeout=15) == 0
                          and STOP_MESSAGE in read_log(resumed_log),
                          "Retomada não parou normalmente em vazio")
                    wait_for(no_sessions, "Sessões da retomada não fecharam", timeout=10)
                    print(f"Retomada: OK — tentativa 2, novo token, {TOTAL_ROWS} pares corretos; "
                          "um módulo concluído sem operações (TSV sem Modbus)")
                    check(ingestion_snapshot(connection, source_analysis_id) == original_ingestion
                          and module_state(connection, source_analysis_id) == original_module
                          and results(connection, source_analysis_id) == original_results
                          and file_digest(capture_path) == original_hash,
                          "Referência ou ficheiro original alterados")
                    print(f"Caso {name}: consistência e recuperação confirmadas; referência preservada")

                except Exception:
                    for log_path in paths:
                        print(f"Diagnóstico {log_path.name}:")
                        print(read_log(log_path)[-10000:])
                    raise
                finally:
                    active_exception = sys.exc_info()[0] is not None
                    cleanup_errors = []
                    for child in children:
                        try:
                            kill_owned_group(child)
                        except Exception as exc:
                            cleanup_errors.append(str(exc))
                    if all(child.poll() is not None for child in children) and created:
                        try:
                            deleted = connection.execute(
                                """DELETE FROM analyses
                                   WHERE analysis_id = %s AND capture_id = %s""",
                                (analysis_id, reference["capture_id"]),
                            )
                            check(deleted.rowcount == 1, "Limpeza da análise não confirmada")
                            print(f"Análise temporária removida: {analysis_id}")
                        except Exception as exc:
                            cleanup_errors.append(str(exc))
                    elif created:
                        cleanup_errors.append("Filho ainda ativo; fixture não eliminada")
                    if cleanup_errors:
                        print(f"LIMPEZA NÃO CONFIRMADA para {analysis_id}: {cleanup_errors}")
                        if not active_exception:
                            raise RuntimeError("Limpeza incompleta do teste")

    print("Ensaio de sinais durante COPY details concluído.")
    print("O resultado valida consistência/recuperação, não shutdown gracioso em todos os sinais.")
    print("CLI atual executado com instrumentação de TSV/pausa; handlers não substituídos.")
    print("TShark/subprocessos reais, sinais durante Modbus e SIGTERM em produção não ficam aprovados.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Observar SIGINT/SIGTERM durante COPY details, com API/outros workers parados."
    )
    parser.add_argument("source_analysis_id", type=UUID, nargs="?")
    parser.add_argument("--confirm-exclusive", action="store_true")
    parser.add_argument("--child-analysis-id", type=UUID, help=argparse.SUPPRESS)
    parser.add_argument("--tsv", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--capture-path", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--mode", choices=("pause", "resume"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.child_analysis_id is not None:
        if (args.source_analysis_id is not None or args.tsv is None
                or args.capture_path is None or args.mode is None):
            parser.error("Opções incompletas/incompatíveis no modo filho")
        child_main(args.child_analysis_id, args.tsv, args.capture_path, args.mode)
    else:
        if args.source_analysis_id is None or not args.confirm_exclusive:
            parser.error("Indicar referência e --confirm-exclusive com API/outros workers parados")
        if args.tsv is not None or args.capture_path is not None or args.mode is not None:
            parser.error("Não fornecer opções internas do filho")
        validate(args.source_analysis_id)
