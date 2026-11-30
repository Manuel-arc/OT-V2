import argparse
from datetime import datetime
import hashlib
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
    SUMMARY_FIELDS, check, ingestion_snapshot, module_state,
    results, verify_fc23_fixture,
)


POLL_SECONDS = 0.25
IDLE_OBSERVATION_SECONDS = 1.5
MODULE_RETRY_SECONDS = 5
EXPECTED_ERROR_BACKOFF_SECONDS = 5
STAGE_TIMEOUT_SECONDS = 120
MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_CAPTURE_BYTES = 32 * 1024 * 1024
ERROR_MESSAGE = "A execução falhou. Nova consulta à fila dentro de 5 segundos."
STOP_MESSAGE = "Worker interrompido pelo utilizador."
STAMP = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3}) ")


def read_log(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_LOG_BYTES + 1)
    check(len(data) <= MAX_LOG_BYTES, "O log do worker excedeu o limite de 2 MiB")
    return data.decode("utf-8", errors="replace")


def message_times(text, message):
    found = []
    for line in text.splitlines(keepends=True):
        if not line.endswith("\n") or message not in line:
            continue
        match = STAMP.match(line)
        check(match is not None,
              "O formato temporal do log mudou; não validar backoff por inferência")
        found.append(datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S,%f"))
    return found


def verify_backoff(error_at, probe_created_at, probe_started_at):
    # Os timestamps do logging são locais ao mesmo host/process environment.
    # A ligação fornece TIMESTAMPTZ; converter para a mesma hora local.
    created_local = probe_created_at.astimezone().replace(tzinfo=None)
    submitted_after = (created_local - error_at).total_seconds()
    elapsed = (probe_started_at - error_at).total_seconds()
    check(-0.1 <= submitted_after <= 2.0,
          "A sonda não entrou nos primeiros 2 s após o erro; "
          "resultado temporal inconclusivo, não declarar backoff aprovado")
    check(elapsed >= EXPECTED_ERROR_BACKOFF_SECONDS - 0.25,
          f"O worker voltou a processar cedo demais após o erro: {elapsed:.3f} s")
    return elapsed, submitted_after


def analysis(connection, analysis_id):
    row = connection.execute(
        "SELECT * FROM analyses WHERE analysis_id = %s", (analysis_id,),
    ).fetchone()
    check(row is not None, "Uma análise temporária desapareceu")
    return dict(row)


def module_or_none(connection, analysis_id):
    row = connection.execute(
        """SELECT * FROM analysis_modules
           WHERE analysis_id = %s AND module_name = 'modbus'""",
        (analysis_id,),
    ).fetchone()
    return None if row is None else dict(row)


def finished(connection, analysis_id):
    row = analysis(connection, analysis_id)
    module = module_or_none(connection, analysis_id)
    check(row["status"] != "failed", f"Ingestão temporária falhou: {analysis_id}")
    check(module is None or module["status"] != "failed",
          f"Módulo temporário falhou: {analysis_id}")
    return (row["status"] == "completed" and module is not None
            and module["status"] == "completed")


def verify_completed_module(state, *, cycle_id=None, historical=1, cycle_attempts=1):
    check(state["status"] == "completed"
          and state["attempt_count"] == historical
          and state["cycle_attempt_count"] == cycle_attempts
          and state["execution_cycle_id"] is not None
          and (cycle_id is None or state["execution_cycle_id"] == cycle_id)
          and state["run_token"] is not None
          and state["completed_at"] is not None
          and state["lease_expires_at"] is None,
          "Conclusão, ciclo, posse ou contadores incorretos no módulo")


def owned_group_signal(child, sig):
    # start_new_session=True: o grupo pertence ao worker criado pelo teste
    # e aos seus subprocessos (por exemplo TShark), nunca à shell do operador.
    if child is not None and child.poll() is None:
        try:
            os.killpg(child.pid, sig)
        except ProcessLookupError:
            pass


def stop_for_cleanup(child):
    if child is None:
        return
    if child.poll() is None:
        owned_group_signal(child, signal.SIGINT)
        try:
            child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            owned_group_signal(child, signal.SIGKILL)
            child.wait(timeout=10)


class Monitor:
    def __init__(self, connection, child, log_path, allowed_ids):
        self.connection = connection
        self.child = child
        self.log_path = log_path
        self.allowed_ids = allowed_ids
        self.next_scope_check = 0.0

    def alive(self):
        check(self.child.poll() is None,
              f"O worker terminou inesperadamente: {self.child.returncode}")
        now = time.monotonic()
        if now >= self.next_scope_check:
            assert_pending_scope(self.connection, self.allowed_ids)
            self.next_scope_check = now + 0.5
        return read_log(self.log_path)

    def wait(self, predicate, message, timeout=STAGE_TIMEOUT_SECONDS):
        deadline = time.monotonic() + timeout
        while True:
            text = self.alive()
            observed = predicate(text)
            if observed:
                return observed
            check(time.monotonic() < deadline, message)
            time.sleep(0.1)

    def idle(self):
        deadline = time.monotonic() + IDLE_OBSERVATION_SECONDS
        while True:
            self.alive()
            assert_pending_scope(self.connection, set())
            if time.monotonic() >= deadline:
                return
            time.sleep(0.1)


def validate(source_analysis_id):
    check(os.name == "posix", "Este validador destina-se a Linux/POSIX")
    first_id, recovered_id, failed_id, probe_id = [uuid4() for _ in range(4)]
    allowed_ids = {first_id, recovered_id, failed_id, probe_id}
    recovery_cycle, expired_token, bad_capture_id = uuid4(), uuid4(), uuid4()
    created_ids = []
    bad_capture_created = False
    child = None
    appname = f"otv2-continuous-{uuid4()}"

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
               FROM analyses a
               JOIN captures c USING (capture_id)
               JOIN analysis_modules m USING (analysis_id)
               WHERE a.analysis_id = %s AND a.status = 'completed'
                 AND m.module_name = 'modbus' AND m.status = 'completed'
                 AND m.module_version = %s""",
            (source_analysis_id, worker.MODBUS_MODULE_VERSION),
        ).fetchone()
        check(reference is not None,
              "Referência inexistente ou sem ingestão/Modbus concluídos na versão atual")
        check(reference["packet_count"] == reference["summaries"] == reference["details"] == 15,
              "Este validador exige a referência sintética FC23 de 15 pacotes")
        check(bool(reference["storage_path"]), "A referência não tem caminho registado")
        capture_path = Path(reference["storage_path"])
        check(capture_path.is_file()
              and 0 < capture_path.stat().st_size <= MAX_CAPTURE_BYTES,
              "O PCAP sintético deve existir e ter no máximo 32 MiB")
        reference_hash = file_digest(capture_path)
        if reference["sha256"] is not None:
            check(reference_hash == reference["sha256"].lower(),
                  "O hash do PCAP difere do SHA256 registado")
        original_reference = ingestion_snapshot(connection, source_analysis_id)
        reference_module = module_state(connection, source_analysis_id)
        expected = results(connection, source_analysis_id)
        verify_fc23_fixture(expected)
        expected_packets = comparable_packets(original_reference)
        print("Pré-condições: OK — filas vazias; referência FC23 e ficheiro verificados")

        with tempfile.TemporaryDirectory(prefix="ot-v2-continuous-") as directory:
            log_path = Path(directory) / "worker.log"
            missing_capture_path = (Path(directory) / "intentionally-missing.pcap").resolve()
            try:
                environment = os.environ.copy()
                environment.update({
                    "PGAPPNAME": appname,
                    "PYTHONUNBUFFERED": "1",
                    "PYTHONIOENCODING": "utf-8",
                    "ANALYSIS_LEASE_SECONDS": "30",
                    "ANALYSIS_HEARTBEAT_SECONDS": "1",
                    "ANALYSIS_MAX_ATTEMPTS": "3",
                    "ANALYSIS_RETRY_DELAY_SECONDS": "2",
                    "MODULE_LEASE_SECONDS": "30",
                    "MODULE_HEARTBEAT_SECONDS": "1",
                    "MODULE_MAX_ATTEMPTS": "3",
                    "MODULE_RETRY_DELAY_SECONDS": str(MODULE_RETRY_SECONDS),
                    "TSHARK_TIMEOUT_SECONDS": "30",
                })
                root = Path(__file__).resolve().parent.parent
                with log_path.open("wb") as output:
                    child = subprocess.Popen(
                        [sys.executable, "-u", "-m", "backend.worker",
                         "--continuous", "--poll-seconds", str(POLL_SECONDS)],
                        cwd=root, env=environment, stdin=subprocess.DEVNULL,
                        stdout=output, stderr=subprocess.STDOUT,
                        start_new_session=True,
                    )
                monitor = Monitor(connection, child, log_path, allowed_ids)
                monitor.wait(lambda text: "Worker contínuo iniciado." in text,
                             "O CLI real não registou o arranque")
                monitor.idle()
                check(not message_times(read_log(log_path), ERROR_MESSAGE),
                      "O worker falhou ainda sem trabalhos de teste")
                print(f"CLI --continuous: OK — PID {child.pid}, vivo em vazio; poll configurado {POLL_SECONDS} s")

                def enqueue(analysis_id, capture_id):
                    connection.execute(
                        """INSERT INTO analyses (
                               analysis_id, capture_id, status, schema_version, detail_coverage
                           ) VALUES (%s, %s, 'queued', 1, 'selected_fields')""",
                        (analysis_id, capture_id),
                    )
                    created_ids.append(analysis_id)
                    print(f"Análise temporária queued: {analysis_id}", flush=True)
                    return analysis(connection, analysis_id)

                # Trabalho submetido depois de o processo estar à espera.
                enqueue(first_id, reference["capture_id"])
                monitor.wait(lambda text: finished(connection, first_id),
                             "A primeira análise e o seu módulo não terminaram")
                first_ingestion = ingestion_snapshot(connection, first_id)
                first_module = module_state(connection, first_id)
                verify_completed_module(first_module)
                check(first_ingestion["analysis"]["attempt_count"] == 1
                      and first_ingestion["analysis"]["packet_count"] == 15
                      and comparable_packets(first_ingestion) == expected_packets
                      and results(connection, first_id) == expected,
                      "A primeira ingestão ou os resultados diferem da referência")
                check(not message_times(read_log(log_path), ERROR_MESSAGE),
                      "Erro inesperado antes da falha deliberada")
                print("Chegada em vazio: OK — TShark, ingestão e Modbus reais sem reiniciar o worker")

                # Sem nova ingestão: criar uma cópia já completed e uma lease
                # Modbus expirada. É injeção SQL, não morte do worker.
                monitor.idle()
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
                        (recovered_id, source_analysis_id),
                    )
                    names = ', '.join(SUMMARY_FIELDS)
                    connection.execute(
                        f"""INSERT INTO packet_summaries (analysis_id, {names})
                            SELECT %s, {names} FROM packet_summaries
                            WHERE analysis_id = %s""",
                        (recovered_id, source_analysis_id),
                    )
                    connection.execute(
                        """INSERT INTO packet_details (
                               analysis_id, packet_number, detail_type, extracted_fields
                           ) SELECT %s, packet_number, detail_type, extracted_fields
                             FROM packet_details WHERE analysis_id = %s""",
                        (recovered_id, source_analysis_id),
                    )
                    connection.execute(
                        """INSERT INTO analysis_modules (
                               analysis_id, module_name, module_version, status,
                               attempt_count, execution_cycle_id, cycle_attempt_count,
                               run_token, worker_id, started_at, heartbeat_at, lease_expires_at
                           ) VALUES (
                               %s, 'modbus', %s, 'processing', 20, %s, 1, %s,
                               'continuous-validation-expired', clock_timestamp(),
                               clock_timestamp() - interval '120 seconds',
                               clock_timestamp() - interval '60 seconds'
                           )""",
                        (recovered_id, worker.MODBUS_MODULE_VERSION,
                         recovery_cycle, expired_token),
                    )
                created_ids.append(recovered_id)
                print(f"Análise temporária — só recuperar módulo: {recovered_id}", flush=True)
                recovered_ingestion = ingestion_snapshot(connection, recovered_id)

                def observe_queued(text):
                    state = module_or_none(connection, recovered_id)
                    check(state is not None and state["status"] != "failed",
                          "A recuperação do módulo falhou")
                    check(state["status"] != "completed",
                          "O módulo terminou antes de observar queued com atraso; "
                          "não declarar esse intervalo validado")
                    return state if state["status"] == "queued" else None

                queued = monitor.wait(observe_queued,
                                      "O worker não recuperou o módulo para queued")
                due_at = queued["next_attempt_at"]
                check(queued["execution_cycle_id"] == recovery_cycle
                      and queued["attempt_count"] == 20
                      and queued["cycle_attempt_count"] == 1
                      and due_at is not None
                      and queued["run_token"] is None
                      and queued["worker_id"] is None,
                      "A recuperação alterou o ciclo/contadores ou manteve a posse antiga")
                observed_at = connection.execute(
                    "SELECT clock_timestamp() AS now"
                ).fetchone()["now"]
                check(observed_at < due_at,
                      "A observação do atraso chegou demasiado tarde; resultado inconclusivo")
                print("Recuperação automática sem nova ingestão: OK — queued no ciclo original")

                def recovered_finished(text):
                    row = connection.execute(
                        """SELECT m.status, clock_timestamp() AS observed_at
                           FROM analysis_modules m
                           WHERE m.analysis_id = %s AND m.module_name = 'modbus'""",
                        (recovered_id,),
                    ).fetchone()
                    check(row["status"] != "failed", "O recálculo do módulo falhou")
                    if row["observed_at"] < due_at:
                        check(row["status"] == "queued",
                              "O worker executou o módulo antes de next_attempt_at")
                    return row["status"] == "completed"

                monitor.wait(recovered_finished, "O módulo recuperado não terminou")
                recovered_module = module_state(connection, recovered_id)
                verify_completed_module(recovered_module, cycle_id=recovery_cycle,
                                        historical=21, cycle_attempts=2)
                check(recovered_module["run_token"] != expired_token
                      and recovered_module["completed_at"] >= due_at
                      and results(connection, recovered_id) == expected
                      and ingestion_snapshot(connection, recovered_id) == recovered_ingestion,
                      "Recálculo, token ou preservação da ingestão incorretos")
                check(not message_times(read_log(log_path), ERROR_MESSAGE),
                      "Erro inesperado antes da falha deliberada")
                print("Atraso e recálculo reais: OK — mesmo ciclo, novo token, histórico 21/ciclo 2")
                print("Só módulo: OK — ingestão permanece na tentativa 7 e pacotes intactos")

                # Falha deliberada antes do TShark: registo de captura do teste
                # aponta para um caminho próprio que não existe. Não alterar
                # a captura de referência nem remover ficheiros existentes.
                monitor.idle()
                check(not missing_capture_path.exists(),
                      "O caminho reservado à falha deliberada já existe")
                failure_hash = hashlib.sha256(
                    f"continuous-missing:{bad_capture_id}".encode("ascii")
                ).hexdigest()
                with connection.transaction():
                    connection.execute(
                        """INSERT INTO captures (
                               capture_id, original_filename, file_size, sha256, storage_path
                           ) VALUES (%s, 'continuous-validation-missing.pcap', 24, %s, %s)""",
                        (bad_capture_id, failure_hash, str(missing_capture_path)),
                    )
                    connection.execute(
                        """INSERT INTO analyses (
                               analysis_id, capture_id, status, schema_version, detail_coverage
                           ) VALUES (%s, %s, 'queued', 1, 'selected_fields')""",
                        (failed_id, bad_capture_id),
                    )
                bad_capture_created = True
                created_ids.append(failed_id)
                print(f"Análise temporária — falha deliberada por ficheiro ausente: {failed_id}", flush=True)

                def error_seen(text):
                    errors = message_times(text, ERROR_MESSAGE)
                    check(len(errors) <= 1, "Ocorreu mais de uma falha no laço contínuo")
                    if not errors:
                        return None
                    check(f"A processar análise {failed_id}." in text,
                          "A falha observada não foi atribuída ao trabalho deliberado")
                    return errors[0]

                error_at = monitor.wait(error_seen, "O CLI não registou o atraso após erro")
                failed_state = analysis(connection, failed_id)
                check(failed_state["status"] == "failed"
                      and failed_state["attempt_count"] == 1
                      and failed_state["error_summary"]
                          == "Falha de processamento: FileNotFoundError"
                      and failed_state["lease_expires_at"] is None
                      and module_or_none(connection, failed_id) is None,
                      "A falha deliberada não ficou terminal como esperado")
                failed_ingestion = ingestion_snapshot(connection, failed_id)
                check(not failed_ingestion["summaries"] and not failed_ingestion["details"],
                      "A falha anterior ao TShark deixou pacotes ou detalhes")

                # Submeter cedo durante os 5 segundos de backoff e medir
                # timestamps do próprio log, não duração total do teste.
                probe_initial = enqueue(probe_id, reference["capture_id"])
                monitor.wait(lambda text: finished(connection, probe_id),
                             "O worker não recuperou da falha para processar a sonda")
                text = read_log(log_path)
                starts = message_times(text, f"A processar análise {probe_id}.")
                check(len(starts) == 1, "A sonda não tem exatamente um início de execução")
                elapsed, submitted_after = verify_backoff(
                    error_at, probe_initial["created_at"], starts[0],
                )
                probe_ingestion = ingestion_snapshot(connection, probe_id)
                probe_module = module_state(connection, probe_id)
                verify_completed_module(probe_module)
                check(probe_ingestion["analysis"]["attempt_count"] == 1
                      and comparable_packets(probe_ingestion) == expected_packets
                      and results(connection, probe_id) == expected,
                      "A sonda posterior à falha tem ingestão ou resultados incorretos")
                print(f"Falha deliberada: OK — failed com FileNotFoundError, worker continua vivo")
                print(f"Backoff CLI: OK — sonda criada {submitted_after:.3f} s após erro; "
                      f"nova execução após {elapsed:.3f} s (esperado pelo menos ~5 s)")
                print("Depois do erro: OK — nova ingestão e Modbus reais, no mesmo PID")

                monitor.idle()
                for analysis_id, snapshot, saved_module in (
                    (first_id, first_ingestion, first_module),
                    (recovered_id, recovered_ingestion, recovered_module),
                    (probe_id, probe_ingestion, probe_module),
                ):
                    check(ingestion_snapshot(connection, analysis_id) == snapshot
                          and module_state(connection, analysis_id) == saved_module
                          and results(connection, analysis_id) == expected,
                          "O worker repetiu ou alterou um trabalho concluído")
                check(ingestion_snapshot(connection, failed_id) == failed_ingestion,
                      "O laço voltou a alterar a análise failed")
                text = read_log(log_path)
                check(len(message_times(text, ERROR_MESSAGE)) == 1,
                      "Houve falhas adicionais ou repetição indevida da falha deliberada")
                for analysis_id in (first_id, failed_id, probe_id):
                    check(len(message_times(text, f"A processar análise {analysis_id}.")) == 1,
                          "Uma ingestão foi reservada mais de uma vez")
                check(not message_times(text, f"A processar análise {recovered_id}."),
                      "A análise destinada só ao módulo foi novamente ingerida")
                print("Retorno a vazio: OK — processo vivo, trabalhos concluídos/failed não repetidos")

                # Paragem normal em vazio; não é teste de shutdown a meio de COPY.
                owned_group_signal(child, signal.SIGINT)
                check(child.wait(timeout=15) == 0,
                      f"Paragem por SIGINT não terminou com código zero: {child.returncode}")
                check(STOP_MESSAGE in read_log(log_path),
                      "O CLI não registou a paragem pelo utilizador")

                deadline = time.monotonic() + 10
                while True:
                    sessions = connection.execute(
                        "SELECT COUNT(*) AS total FROM pg_stat_activity WHERE application_name = %s",
                        (appname,),
                    ).fetchone()["total"]
                    if sessions == 0:
                        break
                    check(time.monotonic() < deadline,
                          "Persistem sessões PostgreSQL do worker parado")
                    time.sleep(0.1)
                assert_pending_scope(connection, set())
                check(ingestion_snapshot(connection, source_analysis_id) == original_reference
                      and module_state(connection, source_analysis_id) == reference_module
                      and results(connection, source_analysis_id) == expected
                      and file_digest(capture_path) == reference_hash,
                      "A referência ou o PCAP original foram alterados")
                print("Paragem em vazio: OK — SIGINT, exit 0, log de paragem e sessões fechadas")
                print("Referência e PCAP original: OK — preservados")
                tshark_warnings = read_log(log_path).count(
                    "O TShark produziu mensagens de diagnóstico."
                )
                print(f"Diagnósticos TShark observados: {tshark_warnings}; "
                      "o teste não identifica nem resolve a sua causa")

            except Exception:
                if log_path.exists():
                    print("Últimas mensagens do worker de teste (incluem a falha deliberada):")
                    print(read_log(log_path)[-14000:])
                raise
            finally:
                # Parar o worker/grupo próprio antes de remover as fixtures,
                # incluindo em caminhos de falha do teste.
                active_exception = sys.exc_info()[0] is not None
                cleanup_errors = []
                try:
                    stop_for_cleanup(child)
                except Exception as exc:
                    cleanup_errors.append(f"Paragem do worker de teste: {type(exc).__name__}")
                safe_to_delete = child is None or child.poll() is not None
                if safe_to_delete:
                    try:
                        if created_ids:
                            deleted = connection.execute(
                                """DELETE FROM analyses
                                   WHERE analysis_id = ANY(%s::uuid[])
                                     AND capture_id = ANY(%s::uuid[])""",
                                (created_ids, [reference["capture_id"], bad_capture_id]),
                            )
                            check(deleted.rowcount == len(created_ids),
                                  "Remoção incompleta das análises temporárias")
                            print(f"Análises temporárias removidas: {deleted.rowcount}")
                        if bad_capture_created:
                            deleted_capture = connection.execute(
                                """DELETE FROM captures
                                   WHERE capture_id = %s AND storage_path = %s""",
                                (bad_capture_id, str(missing_capture_path)),
                            )
                            check(deleted_capture.rowcount == 1,
                                  "Remoção da captura fictícia não confirmada")
                            print("Registo de captura fictícia removido; nenhum ficheiro original eliminado.")
                    except Exception as exc:
                        cleanup_errors.append(f"Limpeza de fixtures: {type(exc).__name__}: {exc}")
                else:
                    cleanup_errors.append(
                        "Worker ainda ativo: não eliminar fixtures; parar apenas o PID criado pelo teste"
                    )
                if cleanup_errors:
                    for message in cleanup_errors:
                        print("LIMPEZA NÃO CONFIRMADA: " + message)
                    print("UUIDs do teste: " + ", ".join(map(str, created_ids)))
                    if not active_exception:
                        raise RuntimeError("A limpeza do teste ficou incompleta")

    print("Validação funcional do CLI --continuous concluída.")
    print("Um worker CLI real, sem mocks; TShark/ingestão/Modbus reais para as análises válidas.")
    print("Lease do módulo expirada por SQL; falha de ficheiro deliberada; SIGINT só em vazio.")
    print("Não é soak test, benchmark, teste de SIGTERM ou de dois workers globais concorrentes.")
    print("O intervalo de polling foi configurado e houve progresso; não foi medido um limite de carga SQL/CPU.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Validar backend.worker --continuous real numa sessão exclusiva com fixtures FC23. "
            "Parar API e outros workers até ao fim do teste."
        )
    )
    parser.add_argument("source_analysis_id", type=UUID)
    parser.add_argument("--confirm-exclusive", action="store_true")
    args = parser.parse_args()
    if not args.confirm_exclusive:
        parser.error("Parar API/outros workers e indicar --confirm-exclusive")
    validate(args.source_analysis_id)
