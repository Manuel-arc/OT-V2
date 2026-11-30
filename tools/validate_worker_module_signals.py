import argparse
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch
from uuid import UUID, uuid4

from backend import worker
from tools.validate_worker_active_signals import cli_node, classify_exit
from tools.validate_worker_global import assert_pending_scope, file_digest
from tools.validate_worker_module_interrupt import (
    persisted_results, can_lock, lease_state,
)
from tools.validate_worker_modbus_real import (
    OPERATION_FIELDS, SUMMARY_FIELDS, check, ingestion_snapshot,
    module_state, results, verify_fc23_fixture,
)


LEASE_SECONDS = 12
HEARTBEAT_SECONDS = 1
RETRY_DELAY_SECONDS = 1
STAGE_TIMEOUT_SECONDS = 60
PAUSE_TIMEOUT_SECONDS = 90
MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_CAPTURE_BYTES = 32 * 1024 * 1024
STOP_MESSAGE = "Worker interrompido pelo utilizador."


def forbidden(*args, **kwargs):
    raise AssertionError("O ensaio de módulos tentou executar uma ingestão")


def read_log(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_LOG_BYTES + 1)
    check(len(data) <= MAX_LOG_BYTES, "O log do teste excedeu 2 MiB")
    return data.decode("utf-8", errors="replace")


def pause_marker(analysis_id, pid):
    return f"OTV2_MODULE_SIGNAL_PAUSED:{analysis_id}:{pid}"


def reached_pause(text, analysis_id, pid):
    wanted = pause_marker(analysis_id, pid) + "\n"
    occurrences = text.splitlines(keepends=True).count(wanted)
    check(occurrences <= 1, "O processo declarou mais de uma pausa")
    return occurrences == 1


def wait_for(predicate, message, *, child=None, timeout=STAGE_TIMEOUT_SECONDS):
    deadline = time.monotonic() + timeout
    while True:
        if child is not None:
            check(child.poll() is None,
                  f"O filho terminou antes da observação: {child.returncode}")
        found = predicate()
        if found:
            return found
        check(time.monotonic() < deadline, message)
        time.sleep(0.1)


def stop_owned(child):
    # Cada processo foi criado com start_new_session=True.
    if child.poll() is None:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait(timeout=10)


def verify_interrupted_module(before, after, cycle_id):
    check(after["status"] == "processing"
          and after["run_token"] == before["run_token"]
          and after["worker_id"] == before["worker_id"]
          and after["attempt_count"] == 21
          and after["cycle_attempt_count"] == 1
          and after["execution_cycle_id"] == cycle_id
          and after["completed_at"] is None
          and after["error_summary"] is None,
          "O módulo interrompido foi publicado ou alterado indevidamente")


def verify_resumed_module(before, after, cycle_id):
    check(after["status"] == "completed"
          and after["attempt_count"] == 22
          and after["cycle_attempt_count"] == 2
          and after["execution_cycle_id"] == cycle_id
          and after["run_token"] is not None
          and after["run_token"] != before["run_token"]
          and after["completed_at"] is not None
          and after["lease_expires_at"] is None
          and after["error_summary"] is None,
          "A retomada não preservou o ciclo, mudou contadores indevidamente "
          "ou reutilizou o token anterior")


def paused_child(analysis_id):
    """Executar o CLI instalado com pausa só na tarefa Modbus deste filho.

    O cálculo real é executado; a pausa acontece antes de a tarefa regressar
    ao runner e antes de completed/commit. Não substituir handlers ou loop.
    A retomada do teste usa depois um CLI nativo, sem esta instrumentação.
    """
    with worker.connect() as connection:
        assert_pending_scope(connection, {analysis_id})
    real_compute = worker.compute_modbus

    def controlled_compute(selected_id, connection=None):
        check(selected_id == analysis_id and connection is not None,
              "O filho tentou calcular outra análise ou não recebeu a ligação")
        real_compute(selected_id, connection=connection)
        print(pause_marker(analysis_id, os.getpid()), flush=True)
        threading.Event().wait(PAUSE_TIMEOUT_SECONDS)
        raise RuntimeError("A pausa do módulo terminou sem receber o sinal esperado")

    path = Path(worker.__file__).resolve()
    original_cli = compile(cli_node(path.read_text(encoding="utf-8")), str(path), "exec")
    with patch.object(worker, "compute_modbus", controlled_compute), \
         patch.object(worker, "claim_job", forbidden), \
         patch.object(worker, "extract", forbidden), \
         patch.object(worker, "ingest", forbidden), \
         patch.dict(worker.__dict__, {"__name__": "__main__"}), \
         patch.object(sys, "argv", [str(path), "--continuous", "--poll-seconds", "0.2"]):
        exec(original_cli, worker.__dict__)


def validate(source_analysis_id):
    check(os.name == "posix", "Este ensaio destina-se a Linux/POSIX")
    with worker.connect() as observer:
        observer.execute("SET statement_timeout = '10s'")
        observer.execute("SET lock_timeout = '3s'")
        assert_pending_scope(observer, set())
        reference = observer.execute(
            """SELECT a.capture_id, a.packet_count, c.storage_path,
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
              "O teste exige a referência FC23 de 15 pacotes")
        check(bool(reference["storage_path"]), "Referência sem caminho registado")
        capture_path = Path(reference["storage_path"])
        check(capture_path.is_file() and 0 < capture_path.stat().st_size <= MAX_CAPTURE_BYTES,
              "PCAP da referência ausente, vazio ou maior que 32 MiB")
        reference_hash = file_digest(capture_path)
        reference_ingestion = ingestion_snapshot(observer, source_analysis_id)
        reference_module = module_state(observer, source_analysis_id)
        reference_exact_results = persisted_results(observer, source_analysis_id)
        expected = results(observer, source_analysis_id)
        verify_fc23_fixture(expected)
        print("Pré-condições: OK — filas vazias, referência FC23 e ficheiro verificados")

        with tempfile.TemporaryDirectory(prefix="ot-v2-module-signals-") as directory:
            root = Path(directory)
            project_root = Path(__file__).resolve().parent.parent
            for signum in (signal.SIGINT, signal.SIGTERM):
                analysis_id, cycle_id = uuid4(), uuid4()
                name = signal.Signals(signum).name
                created = False
                children = []
                logs = []
                appnames = []
                print(f"Caso {name}: análise temporária {analysis_id}", flush=True)
                try:
                    assert_pending_scope(observer, set())
                    with observer.transaction():
                        observer.execute(
                            """INSERT INTO analyses (
                                   analysis_id, capture_id, status, schema_version,
                                   detail_coverage, packet_count, tshark_version,
                                   analysis_config, start_timestamp, end_timestamp,
                                   completed_at, attempt_count
                               ) SELECT %s, capture_id, 'completed', schema_version,
                                        detail_coverage, packet_count, tshark_version,
                                        analysis_config, start_timestamp, end_timestamp,
                                        clock_timestamp(), 7
                                 FROM analyses WHERE analysis_id = %s""",
                            (analysis_id, source_analysis_id),
                        )
                        columns = ', '.join(SUMMARY_FIELDS)
                        observer.execute(
                            f"""INSERT INTO packet_summaries (analysis_id, {columns})
                                SELECT %s, {columns} FROM packet_summaries
                                WHERE analysis_id = %s""",
                            (analysis_id, source_analysis_id),
                        )
                        observer.execute(
                            """INSERT INTO packet_details (
                                   analysis_id, packet_number, detail_type, extracted_fields
                               ) SELECT %s, packet_number, detail_type, extracted_fields
                                 FROM packet_details WHERE analysis_id = %s""",
                            (analysis_id, source_analysis_id),
                        )
                        columns = ', '.join(OPERATION_FIELDS)
                        for operation in expected["operations"]:
                            inserted = observer.execute(
                                f"""INSERT INTO modbus_operations (
                                        operation_id, analysis_id, {columns}
                                    ) SELECT %s, %s, {columns} FROM modbus_operations
                                      WHERE analysis_id = %s AND request_packet_number = %s""",
                                (uuid4(), analysis_id, source_analysis_id,
                                 operation["request_packet_number"]),
                            )
                            check(inserted.rowcount == 1,
                                  "Não foi copiada exatamente uma operação de referência")
                        observer.execute(
                            """INSERT INTO modbus_unmatched_messages (
                                   analysis_id, packet_number, message_type, reason, diagnostic
                               ) SELECT %s, packet_number, message_type, reason, diagnostic
                                 FROM modbus_unmatched_messages WHERE analysis_id = %s""",
                            (analysis_id, source_analysis_id),
                        )
                        observer.execute(
                            """INSERT INTO analysis_modules (
                                   analysis_id, module_name, module_version, status,
                                   attempt_count, execution_cycle_id, cycle_attempt_count,
                                   next_attempt_at
                               ) VALUES (%s, 'modbus', %s, 'queued', 20, %s, 0,
                                         clock_timestamp())""",
                            (analysis_id, worker.MODBUS_MODULE_VERSION, cycle_id),
                        )
                    created = True
                    original_ingestion = ingestion_snapshot(observer, analysis_id)
                    old_results = persisted_results(observer, analysis_id)
                    check(results(observer, analysis_id) == expected,
                          "A cópia inicial difere da referência")

                    def launch(*, paused):
                        suffix = "paused" if paused else "resume"
                        path = root / f"{name}-{suffix}.log"
                        appname = f"otv2-modsig-{uuid4()}"
                        environment = os.environ.copy()
                        environment.update({
                            "PGAPPNAME": appname,
                            "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8",
                            "ANALYSIS_LEASE_SECONDS": str(LEASE_SECONDS),
                            "ANALYSIS_HEARTBEAT_SECONDS": str(HEARTBEAT_SECONDS),
                            "ANALYSIS_MAX_ATTEMPTS": "3",
                            "ANALYSIS_RETRY_DELAY_SECONDS": "1",
                            "MODULE_LEASE_SECONDS": str(LEASE_SECONDS),
                            "MODULE_HEARTBEAT_SECONDS": str(HEARTBEAT_SECONDS),
                            "MODULE_MAX_ATTEMPTS": "3",
                            "MODULE_RETRY_DELAY_SECONDS": str(RETRY_DELAY_SECONDS),
                        })
                        command = (
                            [sys.executable, "-u", "-m", "tools.validate_worker_module_signals",
                             "--paused-analysis-id", str(analysis_id)]
                            if paused else
                            [sys.executable, "-u", "-m", "backend.worker",
                             "--continuous", "--poll-seconds", "0.2"]
                        )
                        assert_pending_scope(observer, {analysis_id})
                        with path.open("wb") as output:
                            child = subprocess.Popen(
                                command, cwd=project_root, env=environment,
                                stdin=subprocess.DEVNULL, stdout=output,
                                stderr=subprocess.STDOUT, start_new_session=True,
                            )
                        children.append(child)
                        logs.append(path)
                        appnames.append(appname)
                        return child, path

                    child, path = launch(paused=True)
                    wait_for(lambda: reached_pause(read_log(path), analysis_id, child.pid),
                             "O cálculo real não chegou à pausa antes do commit", child=child)
                    processing = module_state(observer, analysis_id)
                    check(processing["status"] == "processing"
                          and processing["attempt_count"] == 21
                          and processing["cycle_attempt_count"] == 1
                          and processing["execution_cycle_id"] == cycle_id
                          and processing["run_token"] is not None
                          and f":{child.pid}:" in (processing["worker_id"] or ""),
                          "Reserva inicial do módulo incorreta")
                    check(can_lock(observer, analysis_id) is False,
                          "O filho não mantém o advisory lock do módulo")

                    def renewed():
                        state = lease_state(observer, analysis_id)
                        return (state["valid"] is True
                                and state["heartbeat_at"] > processing["heartbeat_at"])

                    wait_for(renewed, "Heartbeat não renovou durante a tarefa", child=child, timeout=8)
                    check(persisted_results(observer, analysis_id) == old_results,
                          "Alterações da tarefa ainda não confirmada ficaram visíveis")
                    print("Modbus real: OK — tarefa calculada, heartbeat/lock ativos e publicação pendente")
                    print("Resultados anteriores: OK — únicos visíveis, incluindo operation_id originais")

                    # Sinal apenas ao worker criado pelo teste. Não há TShark
                    # neste cenário: a ingestão já está concluída.
                    child.send_signal(signum)
                    returncode = child.wait(timeout=15)
                    print("Comportamento observado: "
                          + classify_exit(returncode, signum, read_log(path)))

                    def sessions_closed():
                        return observer.execute(
                            """SELECT COUNT(*) AS total FROM pg_stat_activity
                               WHERE application_name = ANY(%s::text[])""",
                            (appnames,),
                        ).fetchone()["total"] == 0

                    wait_for(sessions_closed, "Persistem sessões do worker interrompido", timeout=15)
                    wait_for(lambda: can_lock(observer, analysis_id),
                             "O advisory lock não foi libertado", timeout=10)
                    interrupted = module_state(observer, analysis_id)
                    verify_interrupted_module(processing, interrupted, cycle_id)
                    check(persisted_results(observer, analysis_id) == old_results,
                          "A interrupção perdeu resultados anteriores ou confirmou novos resultados")
                    check(ingestion_snapshot(observer, analysis_id) == original_ingestion,
                          "A interrupção do módulo alterou a ingestão")
                    print("Rollback: OK — resultados anteriores integralmente preservados; lock e sessões libertados")

                    def expired():
                        state = lease_state(observer, analysis_id)
                        check(state["heartbeat_at"] == interrupted["heartbeat_at"]
                              and state["lease_expires_at"] == interrupted["lease_expires_at"],
                              "A lease continuou a receber renovações depois da saída")
                        return state["expired"] is True

                    wait_for(expired, "Lease não expirou naturalmente", timeout=30)
                    print("Lease Modbus: OK — expiração natural, sem UPDATE do prazo")
                    resumed, resumed_path = launch(paused=False)

                    def completed():
                        state = module_state(observer, analysis_id)
                        check(state["status"] != "failed", "O módulo recuperado falhou")
                        return state if state["status"] == "completed" else None

                    final = wait_for(completed,
                                     "O CLI nativo não recuperou e publicou o módulo", child=resumed)
                    verify_resumed_module(processing, final, cycle_id)
                    check(f":{resumed.pid}:" in (final["worker_id"] or ""),
                          "O módulo final não pertence ao CLI retomado")
                    recalculated = results(observer, analysis_id)
                    verify_fc23_fixture(recalculated)
                    check(recalculated == expected,
                          "O recálculo real difere da referência FC23")
                    new_results = persisted_results(observer, analysis_id)
                    check({row["operation_id"] for row in old_results["operations"]}.isdisjoint(
                        {row["operation_id"] for row in new_results["operations"]}),
                        "Não se observou substituição das operações pelo recálculo")
                    check(ingestion_snapshot(observer, analysis_id) == original_ingestion,
                          "A retomada repetiu ou alterou a ingestão")
                    time.sleep(0.8)
                    check(resumed.poll() is None
                          and module_state(observer, analysis_id) == final
                          and persisted_results(observer, analysis_id) == new_results,
                          "Um módulo concluído voltou a executar ou o worker terminou")
                    native_log = read_log(resumed_path)
                    check("A processar análise " not in native_log,
                          "O CLI retomado executou uma ingestão")
                    check(native_log.count("Módulo modbus: completed") == 1
                          and "Traceback (most recent call last)" not in native_log,
                          "Retomada com repetição ou erro inesperado")
                    resumed.send_signal(signal.SIGINT)
                    check(resumed.wait(timeout=15) == 0
                          and STOP_MESSAGE in read_log(resumed_path),
                          "O CLI retomado não parou normalmente em vazio")
                    wait_for(sessions_closed, "Persistem sessões da retomada", timeout=10)
                    check(can_lock(observer, analysis_id) is True,
                          "O lock continuou ocupado após a publicação/paragem")
                    assert_pending_scope(observer, set())
                    check(ingestion_snapshot(observer, source_analysis_id) == reference_ingestion
                          and module_state(observer, source_analysis_id) == reference_module
                          and persisted_results(observer, source_analysis_id) == reference_exact_results
                          and file_digest(capture_path) == reference_hash,
                          "Referência ou PCAP original alterados")
                    print("Retomada por CLI nativo: OK — mesmo ciclo, novo token e histórico 22/ciclo 2")
                    print("FC23: OK — resultados equivalentes, sem repetição posterior")
                    print("Ingestão: OK — tentativa 7, 15 resumos e 15 detalhes preservados")
                    print("Referência/PCAP e paragem em vazio da retomada: OK")
                    print(f"Caso {name}: consistência e recuperação confirmadas")

                except Exception:
                    for path in logs:
                        print(f"Diagnóstico {path.name}:")
                        print(read_log(path)[-12000:])
                    raise
                finally:
                    active_exception = sys.exc_info()[0] is not None
                    errors = []
                    for child in children:
                        try:
                            stop_owned(child)
                        except Exception as exc:
                            errors.append(f"Paragem PID {child.pid}: {exc}")
                    if created and all(child.poll() is not None for child in children):
                        try:
                            deleted = observer.execute(
                                """DELETE FROM analyses
                                   WHERE analysis_id = %s AND capture_id = %s""",
                                (analysis_id, reference["capture_id"]),
                            )
                            check(deleted.rowcount == 1, "Remoção da análise não confirmada")
                            print(f"Análise temporária removida: {analysis_id}")
                        except Exception as exc:
                            errors.append(f"Remoção da fixture: {exc}")
                    elif created:
                        errors.append("Filho ainda ativo; não remover a fixture")
                    if errors:
                        print(f"LIMPEZA NÃO CONFIRMADA para {analysis_id}: {errors}")
                        if not active_exception:
                            raise RuntimeError("A limpeza ficou incompleta")

    print("Ensaio SIGINT/SIGTERM durante tarefa Modbus antes do commit concluído.")
    print("Primeiro CLI instrumentado só para pausar; handlers/loop atuais; retomada por CLI nativo.")
    print("Não testa todos os pontos do parsing nem sinais com subprocesso TShark ativo.")
    print("Rollback/recuperação aprovados no âmbito observado não equivalem a shutdown gracioso por SIGTERM.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Observar SIGINT/SIGTERM com transação Modbus aberta sobre cópia FC23. "
            "API e outros workers têm de estar parados durante todo o teste."
        )
    )
    parser.add_argument("source_analysis_id", type=UUID, nargs="?")
    parser.add_argument("--confirm-exclusive", action="store_true")
    parser.add_argument("--paused-analysis-id", type=UUID, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.paused_analysis_id is not None:
        if args.source_analysis_id is not None:
            parser.error("Não combinar referência e modo filho")
        paused_child(args.paused_analysis_id)
    else:
        if args.source_analysis_id is None or not args.confirm_exclusive:
            parser.error("Indicar referência e --confirm-exclusive após parar API/outros workers")
        validate(args.source_analysis_id)
