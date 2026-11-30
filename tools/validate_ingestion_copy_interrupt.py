import argparse
import csv
from decimal import Decimal
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
from unittest.mock import patch
from uuid import UUID, uuid4

from backend import worker
from backend.ingestion_recovery import recover_expired_analyses
from tools.validate_worker_modbus_real import (
    check, ingestion_snapshot, module_state, results,
)
from tools.validate_worker_module_interrupt import (
    read_child_log, stop_owned_child, wait_until,
)


TOTAL_ROWS = 4096
PAUSE_AFTER_ROWS = 2048
CHILD_LEASE_SECONDS = 12
CHILD_HEARTBEAT_SECONDS = 1
PAUSE_TIMEOUT_SECONDS = 60


def forbidden(*args, **kwargs):
    raise AssertionError("Este teste não deve executar módulos nem filas globais")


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


def synthetic_fields(number):
    fields = {name: "" for name in worker.FIELDS}
    fields.update({
        "frame.number": str(number),
        "frame.time_epoch": str(
            Decimal("1700000000") + Decimal(number) / Decimal("1000000")
        ),
        "frame.len": "60",
        "frame.cap_len": "60",
        "eth.src": "02:00:00:00:00:10",
        "eth.dst": "02:00:00:00:00:20",
        "ip.src": "192.0.2.10",
        "ip.dst": "192.0.2.20",
        "tcp.srcport": "40000",
        "tcp.dstport": "502",
        "tcp.stream": "0",
        # Não há mensagens Modbus: este teste é de transações COPY.
        "frame.protocols": "eth:ethertype:ip:tcp",
    })
    return fields


def create_tsv(path):
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(
            stream, fieldnames=worker.FIELDS, delimiter="\t",
            quotechar='"', quoting=csv.QUOTE_ALL,
        )
        writer.writeheader()
        for number in range(1, TOTAL_ROWS + 1):
            writer.writerow(synthetic_fields(number))


def packet_counts(connection, analysis_id):
    row = connection.execute(
        """SELECT
            (SELECT COUNT(*) FROM packet_summaries WHERE analysis_id = %s) AS summaries,
            (SELECT COUNT(*) FROM packet_details WHERE analysis_id = %s) AS details,
            (SELECT COUNT(*) FROM analysis_modules WHERE analysis_id = %s) AS modules
        """,
        (analysis_id, analysis_id, analysis_id),
    ).fetchone()
    return dict(row)


def assert_no_publication(connection, analysis_id):
    check(packet_counts(connection, analysis_id)
          == {"summaries": 0, "details": 0, "modules": 0},
          "Ficaram visíveis pacotes, detalhes ou agendamento antes do commit")


def copy_marker(analysis_id, pid, backend_pid, target):
    return f"OTV2_COPY_PAUSED:{analysis_id}:{pid}:{backend_pid}:{target}"


def pause_info(text, analysis_id, pid, target):
    prefix = f"OTV2_COPY_PAUSED:{analysis_id}:{pid}:"
    matches = []
    for line in text.splitlines(keepends=True):
        if line.endswith("\n") and line.startswith(prefix):
            backend_pid, observed_target = line.strip()[len(prefix):].split(":", 1)
            check(observed_target == target, "Pausa no COPY errado")
            matches.append(int(backend_pid))
    check(len(matches) <= 1, "O processo filho declarou duas pausas")
    return matches[0] if matches else None


def make_analysis_directory(scratch_root):
    """Fábrica usada só no filho; o pai remove o diretório após SIGKILL."""
    scratch_root = scratch_root.resolve()

    def factory(*args, **kwargs):
        check(not args and "dir" not in kwargs,
              "O contrato de TemporaryDirectory mudou; rever a limpeza do teste")
        return tempfile.TemporaryDirectory(dir=scratch_root, **kwargs)
    return factory


def prepare_extract(source_tsv, expected_capture_path):
    def extract_stub(capture_path, output_path):
        check(capture_path == expected_capture_path,
              "O teste tentou usar outra captura")
        shutil.copyfile(source_tsv, output_path)
        return "synthetic-tsv-copy-interruption-test"
    return extract_stub


def run_child(analysis_id, source_tsv, capture_path, target):
    real_records = worker.records
    real_ingest = worker.ingest
    context = {"records_calls": 0, "backend_pid": None, "extracted_path": None}
    wanted_pass = 1 if target == "summaries" else 2

    def tracked_ingest(connection, job, extracted_path, tshark_version):
        check(job["analysis_id"] == analysis_id,
              "O filho reservou uma análise inesperada")
        context["backend_pid"] = connection.execute(
            "SELECT pg_backend_pid() AS pid"
        ).fetchone()["pid"]
        context["extracted_path"] = extracted_path
        return real_ingest(connection, job, extracted_path, tshark_version)

    def paused_records(path):
        check(path == context["extracted_path"], "Ficheiro TSV inesperado no filho")
        context["records_calls"] += 1
        current_pass = context["records_calls"]
        for number, fields in enumerate(real_records(path), start=1):
            if current_pass == wanted_pass and number == PAUSE_AFTER_ROWS + 1:
                # A iteração anterior já regressou a copy.write_row().
                # O COPY ainda não terminou; a publicação não foi alcançada.
                print(copy_marker(
                    analysis_id, os.getpid(), context["backend_pid"], target,
                ), flush=True)
                threading.Event().wait(PAUSE_TIMEOUT_SECONDS)
                raise RuntimeError("Prazo da pausa do filho excedido sem interrupção")
            yield fields

    def scoped_recovery(connection, **kwargs):
        return recover_expired_analyses(
            connection, analysis_ids=[analysis_id], **kwargs,
        )

    with worker.connect() as observer:
        assert_scope(observer, {analysis_id})

    # Reservas, ingest(), COPY, heartbeat, publicação e tratamento de exceções
    # da aplicação são reais. Só TShark e o ponto de pausa são controlados.
    # Substituir apenas o atributo tempfile do módulo worker, não o módulo
    # standard global: guardar a fábrica real evita recursão.
    test_tempfile = type("TestTempfile", (), {
        "TemporaryDirectory": staticmethod(make_analysis_directory(source_tsv.parent)),
    })
    with patch.object(worker, "tempfile", test_tempfile), \
         patch.object(worker, "recover_expired_analyses", scoped_recovery), \
         patch.object(worker, "extract", prepare_extract(source_tsv, capture_path)), \
         patch.object(worker, "records", paused_records), \
         patch.object(worker, "ingest", tracked_ingest), \
         patch.object(worker, "run_modbus_analysis", forbidden):
        worker.process_ingestion_job()
    raise RuntimeError("O filho terminou sem chegar à interrupção esperada")


def observe_copy(connection, backend_pid, target):
    table = "packet_summaries" if target == "summaries" else "packet_details"
    row = connection.execute(
        """SELECT a.state, a.wait_event_type, a.wait_event, a.query,
                  p.tuples_processed, c.relname
           FROM pg_stat_activity a
           JOIN pg_stat_progress_copy p ON p.pid = a.pid
           JOIN pg_class c ON c.oid = p.relid
           WHERE a.pid = %s""",
        (backend_pid,),
    ).fetchone()
    if row is None:
        return None
    query = " ".join((row["query"] or "").lower().split())
    if (row["state"] == "active" and row["wait_event_type"] == "Client"
            and row["wait_event"] == "ClientRead" and row["relname"] == table
            and f"copy {table}" in query and row["tuples_processed"] > 0):
        return dict(row)
    return None


def lease_state(connection, analysis_id):
    row = connection.execute(
        """SELECT *, lease_expires_at > clock_timestamp() AS lease_valid,
                  lease_expires_at <= clock_timestamp() AS lease_expired
           FROM analyses WHERE analysis_id = %s""",
        (analysis_id,),
    ).fetchone()
    check(row is not None, "A análise temporária desapareceu")
    return dict(row)


def validate_imported_packets(connection, analysis_id):
    rows = connection.execute(
        """SELECT p.packet_number, p.timestamp, p.wire_length, p.captured_length,
                  host(p.src_ip) AS source, host(p.dst_ip) AS destination,
                  p.src_port, p.dst_port, p.transport, p.tcp_stream_id,
                  d.detail_type, d.extracted_fields
           FROM packet_summaries p JOIN packet_details d
             USING (analysis_id, packet_number)
           WHERE p.analysis_id = %s ORDER BY p.packet_number""",
        (analysis_id,),
    ).fetchall()
    check(len(rows) == TOTAL_ROWS, "Quantidade incorreta de pares resumo/detalhe")
    for number, row in enumerate(rows, start=1):
        raw = synthetic_fields(number)
        expected_details = {
            name: value.split("|") if value else [] for name, value in raw.items()
        }
        check(row["packet_number"] == number
              and row["timestamp"] == Decimal(raw["frame.time_epoch"])
              and row["wire_length"] == row["captured_length"] == 60
              and row["source"] == "192.0.2.10" and row["destination"] == "192.0.2.20"
              and row["src_port"] == 40000 and row["dst_port"] == 502
              and row["transport"] == "tcp" and row["tcp_stream_id"] == 0
              and row["detail_type"] == "selected_fields"
              and row["extracted_fields"] == expected_details,
              f"Pacote/detalhe {number} difere do TSV sintético")


def validate(source_analysis_id):
    check(os.name == "posix", "Este teste de SIGKILL destina-se a Linux/POSIX")
    with worker.connect() as observer:
        observer.execute("SET statement_timeout = '10s'")
        observer.execute("SET lock_timeout = '3s'")
        assert_scope(observer, set())
        check(observer.execute(
            "SELECT to_regclass('pg_catalog.pg_stat_progress_copy') AS relation"
        ).fetchone()["relation"] is not None,
              "O teste exige pg_stat_progress_copy (PostgreSQL 14 ou posterior)")
        reference = observer.execute(
            """SELECT a.capture_id, c.storage_path FROM analyses a
               JOIN captures c USING (capture_id)
               WHERE a.analysis_id = %s AND a.status = 'completed'""",
            (source_analysis_id,),
        ).fetchone()
        check(reference is not None, "Referência inexistente ou ingestão não concluída")
        check(bool(reference["storage_path"]), "A captura de referência não tem caminho")
        capture_path = Path(reference["storage_path"])
        check(capture_path.is_file(), "A captura de referência já não existe")
        reference_ingestion = ingestion_snapshot(observer, source_analysis_id)
        reference_module = module_state(observer, source_analysis_id)
        reference_results = results(observer, source_analysis_id)
        print("Pré-condições: OK — filas vazias, referência existente e progresso COPY disponível")

        with tempfile.TemporaryDirectory(prefix="ot-v2-copy-interrupt-") as directory:
            source_tsv = Path(directory) / "synthetic.tsv"
            create_tsv(source_tsv)
            check(source_tsv.stat().st_size <= 8 * 1024 * 1024,
                  "O TSV sintético excedeu o limite de 8 MiB")
            print(f"Entrada sintética: OK — {TOTAL_ROWS} linhas TSV; sem executar TShark")

            for target in ("summaries", "details"):
                analysis_id = uuid4()
                created = False
                child = None
                log_path = Path(directory) / f"{target}.log"
                appname = f"otv2-copy-{analysis_id}"
                try:
                    assert_scope(observer, set())
                    observer.execute(
                        """INSERT INTO analyses (
                               analysis_id, capture_id, status, schema_version, detail_coverage
                           ) VALUES (%s, %s, 'queued', 1, 'selected_fields')""",
                        (analysis_id, reference["capture_id"]),
                    )
                    created = True
                    print(f"Caso {target}: análise temporária {analysis_id}", flush=True)
                    environment = os.environ.copy()
                    environment.update({
                        "PGAPPNAME": appname,
                        "MODULE_MAX_ATTEMPTS": "3",
                        "ANALYSIS_LEASE_SECONDS": str(CHILD_LEASE_SECONDS),
                        "ANALYSIS_HEARTBEAT_SECONDS": str(CHILD_HEARTBEAT_SECONDS),
                    })
                    root = Path(__file__).resolve().parent.parent
                    with log_path.open("wb") as output:
                        child = subprocess.Popen(
                            [sys.executable, "-u", "-m", "tools.validate_ingestion_copy_interrupt",
                             "--child-analysis-id", str(analysis_id),
                             "--source-tsv", str(source_tsv),
                             "--capture-path", str(capture_path), "--target", target],
                            cwd=root, env=environment, stdin=subprocess.DEVNULL,
                            stdout=output, stderr=subprocess.STDOUT,
                        )
                        backend_pid = wait_until(
                            lambda: pause_info(read_child_log(log_path), analysis_id,
                                               child.pid, target),
                            timeout=45, message="O filho não chegou ao ponto de pausa COPY",
                            child=child,
                        )
                        progress = wait_until(
                            lambda: observe_copy(observer, backend_pid, target),
                            timeout=10,
                            message="O PostgreSQL não confirmou COPY ativo com linhas recebidas",
                            child=child,
                        )
                        print(f"COPY {target}: OK — ativo no servidor; "
                              f"{progress['tuples_processed']} linhas processadas; ClientRead")
                        processing = lease_state(observer, analysis_id)
                        check(processing["status"] == "processing"
                              and processing["attempt_count"] == 1
                              and processing["run_token"] is not None
                              and f":{child.pid}:" in (processing["worker_id"] or ""),
                              "Reserva da primeira tentativa incorreta")
                        old_token = processing["run_token"]

                        def renewed():
                            state = lease_state(observer, analysis_id)
                            return (state["lease_valid"] is True
                                    and state["heartbeat_at"] > processing["heartbeat_at"])

                        wait_until(renewed, timeout=8,
                                   message="Heartbeat não renovou durante COPY", child=child)
                        assert_no_publication(observer, analysis_id)
                        print("Durante COPY: OK — heartbeat ativo; zero resultados/módulos visíveis")
                        stop_owned_child(child)
                        check(child.returncode == -9,
                              "O processo filho não terminou por SIGKILL")

                    def sessions_closed():
                        row = observer.execute(
                            "SELECT COUNT(*) AS total FROM pg_stat_activity WHERE application_name = %s",
                            (appname,),
                        ).fetchone()
                        return row["total"] == 0

                    wait_until(sessions_closed, timeout=15,
                               message="Persistem sessões PostgreSQL do filho terminado")
                    after_kill = lease_state(observer, analysis_id)
                    check(after_kill["status"] == "processing"
                          and after_kill["run_token"] == old_token
                          and after_kill["attempt_count"] == 1
                          and after_kill["completed_at"] is None,
                          "O estado foi publicado ou alterado após a morte do filho")
                    assert_no_publication(observer, analysis_id)
                    print("SIGKILL e rollback: OK — zero resumos, detalhes e módulos confirmados")

                    def expired():
                        state = lease_state(observer, analysis_id)
                        check(state["heartbeat_at"] == after_kill["heartbeat_at"]
                              and state["lease_expires_at"] == after_kill["lease_expires_at"],
                              "Heartbeat continuou a renovar após a morte do filho")
                        return state["lease_expired"] is True

                    wait_until(expired, timeout=30,
                               message="A lease de ingestão não expirou naturalmente")
                    print("Lease de ingestão: OK — expiração natural, sem UPDATE do prazo")
                    recovered = recover_expired_analyses(
                        observer, analysis_ids=[analysis_id], max_attempts=3,
                        retry_delay_seconds=0,
                    )
                    check(len(recovered) == 1 and recovered[0]["status"] == "queued",
                          "A ingestão interrompida não voltou à fila")
                    queued = lease_state(observer, analysis_id)
                    check(queued["attempt_count"] == 1
                          and all(queued[name] is None for name in (
                              "run_token", "worker_id", "heartbeat_at", "lease_expires_at")),
                          "A recuperação alterou o contador ou preservou posse antiga")
                    assert_scope(observer, {analysis_id})

                    def scoped_recovery(connection, **kwargs):
                        return recover_expired_analyses(
                            connection, analysis_ids=[analysis_id], **kwargs,
                        )

                    # Repetir a ingestão real e os dois COPY, agora sem pausa.
                    # A seleção claim_job() continua real; API e outros workers
                    # têm de permanecer parados para garantir exclusividade.
                    with patch.object(worker, "recover_expired_analyses", scoped_recovery), \
                         patch.object(worker, "extract", prepare_extract(source_tsv, capture_path)), \
                         patch.object(worker, "run_modbus_analysis", forbidden):
                        check(worker.process_ingestion_job() is True,
                              "A segunda tentativa não processou a análise temporária")

                    completed = lease_state(observer, analysis_id)
                    check(completed["status"] == "completed"
                          and completed["attempt_count"] == 2
                          and completed["run_token"] is not None
                          and completed["run_token"] != old_token
                          and completed["packet_count"] == TOTAL_ROWS
                          and completed["completed_at"] is not None
                          and completed["lease_expires_at"] is None,
                          "Segunda tentativa: conclusão, token ou contadores incorretos")
                    check(packet_counts(observer, analysis_id) == {
                        "summaries": TOTAL_ROWS, "details": TOTAL_ROWS, "modules": 1,
                    }, "Contagens incorretas ou dados duplicados após repetir a ingestão")
                    validate_imported_packets(observer, analysis_id)
                    module = module_state(observer, analysis_id)
                    check(module["status"] == "queued"
                          and module["module_version"] == worker.MODBUS_MODULE_VERSION
                          and module["execution_cycle_id"] is not None
                          and module["attempt_count"] == module["cycle_attempt_count"] == 0
                          and module["run_token"] is None
                          and module["worker_id"] is None
                          and module["lease_expires_at"] is None,
                          "O módulo não foi agendado corretamente após a nova ingestão")
                    print(f"Nova ingestão: OK — tentativa 2, novo token, "
                          f"{TOTAL_ROWS} resumos/detalhes corretos e sem duplicação")
                    print("Agendamento Modbus: OK — queued no commit, ciclo novo e zero execuções")
                    check(ingestion_snapshot(observer, source_analysis_id) == reference_ingestion
                          and module_state(observer, source_analysis_id) == reference_module
                          and results(observer, source_analysis_id) == reference_results,
                          "A análise de referência foi alterada")
                    print("Referência: OK — preservada")

                except Exception:
                    if log_path.exists():
                        print(f"Diagnóstico do filho do caso {target}:")
                        print(read_child_log(log_path)[-6000:])
                    raise
                finally:
                    stop_owned_child(child)
                    if created:
                        deleted = observer.execute(
                            """DELETE FROM analyses
                               WHERE analysis_id = %s AND capture_id = %s""",
                            (analysis_id, reference["capture_id"]),
                        )
                        check(deleted.rowcount == 1,
                              "Remoção da análise temporária não confirmada")
                        print(f"Análise temporária removida: {analysis_id}")

    print("Validação da interrupção real durante os dois COPY concluída.")
    print("COPY/heartbeat/recuperação reais; TSV sintético substitui apenas a extração TShark.")
    print("Sem main() global ou execução de módulos. Não testa dois COPY simultâneos nem --continuous.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Interromper um filho durante COPY de resumos e outro durante COPY de detalhes. "
            "API e outros workers têm de estar parados durante todo o teste."
        )
    )
    parser.add_argument("source_analysis_id", type=UUID, nargs="?")
    parser.add_argument("--confirm-exclusive", action="store_true")
    parser.add_argument("--child-analysis-id", type=UUID, help=argparse.SUPPRESS)
    parser.add_argument("--source-tsv", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--capture-path", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--target", choices=("summaries", "details"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.child_analysis_id is not None:
        if (args.source_analysis_id is not None or args.source_tsv is None
                or args.capture_path is None or args.target is None):
            parser.error("Argumentos incompletos ou incompatíveis no modo filho")
        run_child(args.child_analysis_id, args.source_tsv, args.capture_path, args.target)
    else:
        if args.source_analysis_id is None or not args.confirm_exclusive:
            parser.error("Indicar referência e --confirm-exclusive após parar API/outros workers")
        if args.source_tsv is not None or args.capture_path is not None or args.target is not None:
            parser.error("Não fornecer opções internas do modo filho")
        validate(args.source_analysis_id)
