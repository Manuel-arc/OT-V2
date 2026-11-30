import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch
from uuid import UUID, uuid4

from backend import worker
from backend.worker_module_queue import ModuleQueueConsumer
from tools.validate_worker_modbus_real import (
    OPERATION_FIELDS,
    SUMMARY_FIELDS,
    check,
    ingestion_snapshot,
    module_state,
    results,
    verify_fc23_fixture,
)


CHILD_LEASE_SECONDS = 12
CHILD_HEARTBEAT_SECONDS = 1
START_TIMEOUT_SECONDS = 45
EXPIRY_TIMEOUT_SECONDS = 35
MAX_CHILD_LOG_BYTES = 1024 * 1024


def forbidden(*args, **kwargs):
    raise AssertionError("O teste tentou chamar a pipeline de ingestão")


def ready_marker(analysis_id, pid):
    return f"OTV2_MODULE_TRANSACTION_PAUSED:{analysis_id}:{pid}"


def read_child_log(path):
    with path.open("rb") as stream:
        content = stream.read(MAX_CHILD_LOG_BYTES + 1)
    check(len(content) <= MAX_CHILD_LOG_BYTES, "Log do filho excedeu 1 MiB")
    return content.decode("utf-8", errors="replace")


def stop_owned_child(child):
    """Terminar apenas o processo que este teste criou via Popen."""
    if child is not None and child.poll() is None:
        child.kill()
        child.wait(timeout=10)


def wait_until(predicate, *, timeout, message, child=None):
    deadline = time.monotonic() + timeout
    while True:
        if child is not None:
            check(child.poll() is None,
                  f"O processo filho terminou antes do esperado: {child.returncode}")
        result = predicate()
        if result:
            return result
        check(time.monotonic() < deadline, message)
        time.sleep(0.1)


def persisted_results(connection, analysis_id):
    """Incluir os IDs para provar preservação exata após o rollback."""
    return {
        "operations": [dict(row) for row in connection.execute(
            """SELECT * FROM modbus_operations
               WHERE analysis_id = %s ORDER BY request_packet_number""",
            (analysis_id,),
        ).fetchall()],
        "unmatched": [dict(row) for row in connection.execute(
            """SELECT * FROM modbus_unmatched_messages
               WHERE analysis_id = %s ORDER BY packet_number""",
            (analysis_id,),
        ).fetchall()],
    }


def lease_state(connection, analysis_id):
    row = connection.execute(
        """SELECT heartbeat_at, lease_expires_at,
                  lease_expires_at > clock_timestamp() AS valid,
                  lease_expires_at <= clock_timestamp() AS expired
           FROM analysis_modules
           WHERE analysis_id = %s AND module_name = 'modbus'""",
        (analysis_id,),
    ).fetchone()
    check(row is not None, "Módulo temporário desapareceu")
    return dict(row)


def can_lock(connection, analysis_id):
    # A ligação do worker é autocommit. Este lock de teste é libertado
    # ao terminar a transação, mesmo quando a aquisição é bem-sucedida.
    with connection.transaction():
        return connection.execute(
            "SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 0)) AS acquired",
            (f"{analysis_id}:modbus",),
        ).fetchone()["acquired"]


def run_child(analysis_id):
    """Executar o cálculo real e pausar antes da publicação do runner."""
    real_compute = worker.compute_modbus

    def paused_compute(selected_id, connection=None):
        check(selected_id == analysis_id, "Análise inesperada no filho")
        check(connection is not None, "Cálculo sem a ligação do runner")
        real_compute(selected_id, connection=connection)
        # A tarefa ainda não regressou ao runner: deletes/inserts reais
        # estão na transação aberta e completed ainda não foi publicado.
        print(ready_marker(analysis_id, os.getpid()), flush=True)
        threading.Event().wait()
        raise RuntimeError("A pausa do teste terminou inesperadamente")

    with patch.object(worker, "MODULE_MAX_ATTEMPTS", 3), \
         patch.object(worker, "compute_modbus", paused_compute), \
         patch.object(worker, "claim_job", forbidden), \
         patch.object(worker, "extract", forbidden), \
         patch.object(worker, "ingest", forbidden):
        worker.run_modbus_analysis(analysis_id)
    raise RuntimeError("O processo filho regressou sem ser interrompido")


def validate(source_analysis_id):
    check(os.name == "posix", "Este teste de SIGKILL destina-se a Linux/POSIX")
    test_id, cycle_id = uuid4(), uuid4()
    created = False
    child = None

    with worker.connect() as connection:
        reference = connection.execute(
            """SELECT a.capture_id, a.packet_count,
                      (SELECT COUNT(*) FROM packet_summaries p
                       WHERE p.analysis_id = a.analysis_id) AS summaries,
                      (SELECT COUNT(*) FROM packet_details d
                       WHERE d.analysis_id = a.analysis_id) AS details
               FROM analyses a JOIN analysis_modules m USING (analysis_id)
               WHERE a.analysis_id = %s AND a.status = 'completed'
                 AND m.module_name = 'modbus' AND m.status = 'completed'
                 AND m.module_version = %s""",
            (source_analysis_id, worker.MODBUS_MODULE_VERSION),
        ).fetchone()
        check(reference is not None,
              "Referência inexistente ou sem ingestão/Modbus concluídos na versão atual")
        check(reference["packet_count"] == reference["summaries"] == reference["details"] == 15,
              "Este teste exige a referência sintética FC23 de 15 pacotes")
        expected = results(connection, source_analysis_id)
        verify_fc23_fixture(expected)
        reference_ingestion = ingestion_snapshot(connection, source_analysis_id)
        reference_module = module_state(connection, source_analysis_id)
        reference_results = persisted_results(connection, source_analysis_id)
        print("Referência sintética FC23: OK — 15 pacotes e 3 operações")

        with tempfile.TemporaryDirectory(prefix="ot-v2-module-interrupt-") as directory:
            log_path = Path(directory) / "child.log"
            try:
                # Clonar apenas registos necessários da fixture, incluindo
                # resultados anteriores para verificar o rollback exato.
                with connection.transaction():
                    connection.execute(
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
                        (test_id, source_analysis_id),
                    )
                    names = ', '.join(SUMMARY_FIELDS)
                    connection.execute(
                        f"""INSERT INTO packet_summaries (analysis_id, {names})
                            SELECT %s, {names} FROM packet_summaries
                            WHERE analysis_id = %s""",
                        (test_id, source_analysis_id),
                    )
                    connection.execute(
                        """INSERT INTO packet_details (
                               analysis_id, packet_number, detail_type, extracted_fields
                           ) SELECT %s, packet_number, detail_type, extracted_fields
                             FROM packet_details WHERE analysis_id = %s""",
                        (test_id, source_analysis_id),
                    )
                    operation_names = ', '.join(OPERATION_FIELDS)
                    for operation in expected["operations"]:
                        connection.execute(
                            f"""INSERT INTO modbus_operations (
                                    operation_id, analysis_id, {operation_names}
                                ) SELECT %s, %s, {operation_names}
                                  FROM modbus_operations
                                  WHERE analysis_id = %s AND request_packet_number = %s""",
                            (uuid4(), test_id, source_analysis_id,
                             operation["request_packet_number"]),
                        )
                    connection.execute(
                        """INSERT INTO modbus_unmatched_messages (
                               analysis_id, packet_number, message_type, reason, diagnostic
                           ) SELECT %s, packet_number, message_type, reason, diagnostic
                             FROM modbus_unmatched_messages WHERE analysis_id = %s""",
                        (test_id, source_analysis_id),
                    )
                    connection.execute(
                        """INSERT INTO analysis_modules (
                               analysis_id, module_name, module_version, status,
                               attempt_count, execution_cycle_id, cycle_attempt_count,
                               next_attempt_at
                           ) VALUES (%s, 'modbus', %s, 'queued', 20, %s, 0,
                                     clock_timestamp())""",
                        (test_id, worker.MODBUS_MODULE_VERSION, cycle_id),
                    )
                created = True
                print(f"Análise temporária: {test_id}")
                original_ingestion = ingestion_snapshot(connection, test_id)
                original_results = persisted_results(connection, test_id)
                check(results(connection, test_id) == expected,
                      "A cópia inicial de resultados difere da referência")

                environment = os.environ.copy()
                environment.update({
                    "MODULE_LEASE_SECONDS": str(CHILD_LEASE_SECONDS),
                    "MODULE_HEARTBEAT_SECONDS": str(CHILD_HEARTBEAT_SECONDS),
                    "MODULE_MAX_ATTEMPTS": "3",
                })
                project_root = Path(__file__).resolve().parent.parent
                with log_path.open("wb") as output:
                    child = subprocess.Popen(
                        [sys.executable, "-u", "-m",
                         "tools.validate_worker_module_interrupt",
                         "--child-analysis-id", str(test_id)],
                        cwd=project_root, env=environment,
                        stdin=subprocess.DEVNULL, stdout=output,
                        stderr=subprocess.STDOUT,
                    )
                    marker = ready_marker(test_id, child.pid)
                    wait_until(
                        lambda: marker in read_child_log(log_path),
                        timeout=START_TIMEOUT_SECONDS,
                        message="O cálculo do processo filho não chegou à pausa",
                        child=child,
                    )
                    processing = module_state(connection, test_id)
                    check(processing["status"] == "processing"
                          and processing["attempt_count"] == 21
                          and processing["cycle_attempt_count"] == 1
                          and processing["execution_cycle_id"] == cycle_id
                          and processing["run_token"] is not None
                          and f":{child.pid}:" in processing["worker_id"],
                          "Reserva do processo filho incorreta")
                    print("Processo filho: OK — cálculo real concluído, publicação ainda pendente")

                    def renewed():
                        state = lease_state(connection, test_id)
                        return state if (state["valid"] is True
                            and state["heartbeat_at"] > processing["heartbeat_at"]) else None

                    wait_until(renewed, timeout=8,
                               message="Heartbeat do filho não renovou a lease",
                               child=child)
                    check(can_lock(connection, test_id) is False,
                          "O processo filho não mantém o advisory lock esperado")
                    check(persisted_results(connection, test_id) == original_results,
                          "Os resultados não confirmados ficaram visíveis")
                    print("Heartbeat e advisory lock do filho: OK — ativos")
                    print("Transação pendente: OK — apenas resultados anteriores visíveis")

                    stop_owned_child(child)
                    check(child.returncode == -9,
                          f"Processo não terminou por SIGKILL: {child.returncode}")
                    print("Interrupção real: OK — SIGKILL apenas no processo filho criado pelo teste")

                wait_until(lambda: can_lock(connection, test_id), timeout=10,
                           message="Advisory lock não foi libertado após a morte do filho")
                after_kill = module_state(connection, test_id)
                check(after_kill["status"] == "processing"
                      and after_kill["run_token"] == processing["run_token"]
                      and after_kill["execution_cycle_id"] == cycle_id
                      and after_kill["completed_at"] is None,
                      "Estado inesperado após a morte do filho")
                check(persisted_results(connection, test_id) == original_results,
                      "A morte do filho não reverteu os novos resultados")
                print("Morte do filho: OK — lock libertado e resultados anteriores preservados por rollback")

                frozen = lease_state(connection, test_id)
                def expired():
                    state = lease_state(connection, test_id)
                    check(state["heartbeat_at"] == frozen["heartbeat_at"]
                          and state["lease_expires_at"] == frozen["lease_expires_at"],
                          "A reserva continuou a receber heartbeat após a morte do filho")
                    return state["expired"] is True

                wait_until(expired, timeout=EXPIRY_TIMEOUT_SECONDS,
                           message="A lease não expirou após a morte do processo")
                print("Lease: OK — expirou naturalmente, sem alteração SQL do prazo")

                consumer = ModuleQueueConsumer(
                    module_version=worker.MODBUS_MODULE_VERSION,
                    max_cycle_attempts=3, retry_delay_seconds=0,
                )
                with patch.object(worker, "MODULE_QUEUE_CONSUMER", consumer), \
                     patch.object(worker, "MODULE_MAX_ATTEMPTS", 3), \
                     patch.object(worker, "compute_modbus", wraps=worker.compute_modbus) as compute, \
                     patch.object(worker, "claim_job", forbidden), \
                     patch.object(worker, "extract", forbidden), \
                     patch.object(worker, "ingest", forbidden):
                    check(worker.process_module_queue(connection, analysis_ids=[test_id]) is True,
                          "O consumidor não recuperou e executou o módulo")
                    completed = module_state(connection, test_id)
                    check(completed["status"] == "completed"
                          and completed["attempt_count"] == 22
                          and completed["cycle_attempt_count"] == 2
                          and completed["execution_cycle_id"] == cycle_id
                          and completed["run_token"] != processing["run_token"]
                          and completed["run_token"] is not None
                          and completed["lease_expires_at"] is None
                          and completed["completed_at"] is not None
                          and compute.call_count == 1,
                          "Recuperação real: estado, ciclo, token ou contadores incorretos")
                    check(results(connection, test_id) == expected,
                          "O recálculo real difere dos resultados da referência")
                    committed = persisted_results(connection, test_id)
                    check(worker.process_module_queue(connection, analysis_ids=[test_id]) is False
                          and compute.call_count == 1,
                          "O módulo concluído voltou a executar")
                    check(module_state(connection, test_id) == completed
                          and persisted_results(connection, test_id) == committed,
                          "A passagem sem trabalho alterou os resultados ou o estado")
                print("Recuperação e recálculo reais: OK — mesmo ciclo, novo token, histórico 22/ciclo 2")
                print("Resultados FC23: OK — equivalentes à referência, sem execução duplicada posterior")

                check(ingestion_snapshot(connection, test_id) == original_ingestion,
                      "A ingestão ou os pacotes temporários foram alterados")
                check(ingestion_snapshot(connection, source_analysis_id) == reference_ingestion
                      and module_state(connection, source_analysis_id) == reference_module
                      and persisted_results(connection, source_analysis_id) == reference_results,
                      "A análise de referência foi alterada durante o teste")
                print("Ingestão: OK — tentativa 7, 15 resumos e 15 detalhes preservados")
                print("Referência: OK — preservada integralmente")
                print("TShark e pipeline de ingestão: OK — não chamados")

            except Exception:
                if log_path.exists():
                    print("Últimas mensagens do processo filho (diagnóstico):")
                    print(read_child_log(log_path)[-6000:])
                raise
            finally:
                # Nunca procurar ou terminar processos por nome/PID externo.
                # Fechar o filho antes de remover a sua própria análise temporária.
                stop_owned_child(child)
                if created:
                    deleted = connection.execute(
                        """DELETE FROM analyses
                           WHERE analysis_id = %s AND capture_id = %s""",
                        (test_id, reference["capture_id"]),
                    )
                    check(deleted.rowcount == 1,
                          "Limpeza da análise temporária não confirmada")
                    print("Análise temporária removida.")

    print("Validação da interrupção real do módulo concluída.")
    print("Sem worker.main() nem filas globais. Concorrência entre dois executores continua por validar.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Validar morte real de um processo Modbus numa cópia da fixture FC23. "
            "Executar com todos os workers parados."
        )
    )
    parser.add_argument("source_analysis_id", type=UUID, nargs="?")
    parser.add_argument("--child-analysis-id", type=UUID, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.child_analysis_id is not None:
        if args.source_analysis_id is not None:
            parser.error("Não combinar referência e modo de processo filho")
        run_child(args.child_analysis_id)
    else:
        if args.source_analysis_id is None:
            parser.error("É necessário o UUID da referência sintética FC23")
        validate(args.source_analysis_id)
