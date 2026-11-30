import argparse
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch
from uuid import UUID, uuid4

from backend import worker
from backend.worker_module_queue import ModuleQueueConsumer
from tools.validate_worker_modbus_real import (
    SUMMARY_FIELDS,
    check,
    ingestion_snapshot,
    module_state,
    results,
    verify_fc23_fixture,
)
from tools.validate_worker_module_interrupt import (
    can_lock,
    lease_state,
    read_child_log,
    stop_owned_child,
    wait_until,
)


GATE_TIMEOUT_SECONDS = 60
STAGE_TIMEOUT_SECONDS = 40
CHILD_LEASE_SECONDS = 20
CHILD_HEARTBEAT_SECONDS = 1


def forbidden(*args, **kwargs):
    raise AssertionError("O teste tentou executar a pipeline de ingestão")


def marker(phase, analysis_id, pid):
    return f"OTV2_MODULE_CONCURRENCY:{phase}:{analysis_id}:{pid}"


def announce(phase, analysis_id):
    print(marker(phase, analysis_id, os.getpid()), flush=True)


def await_command(expected):
    # Só o subprocesso filho lê stdin. O pai não pede input ao operador.
    # O prazo impede que um filho fique indefinidamente à espera se o pai falhar.
    ready, _, _ = select.select([sys.stdin.buffer], [], [], GATE_TIMEOUT_SECONDS)
    check(bool(ready), f"Prazo excedido à espera do comando {expected}")
    command = sys.stdin.buffer.readline(64)
    check(command == (expected + "\n").encode("ascii"),
          f"Comando inválido ou canal fechado; esperado {expected}")


def send_command(child, command):
    check(child.poll() is None, "O filho terminou antes de receber o comando")
    check(child.stdin is not None, "O filho não tem canal de controlo")
    child.stdin.write((command + "\n").encode("ascii"))
    child.stdin.flush()


def race_outcome(logs, analysis_id):
    """Detetar um vencedor pausado e um concorrente recusado, antes do commit."""
    paused = [pid for pid, text in logs.items()
              if marker("PAUSED", analysis_id, pid) in text]
    refused = [pid for pid, text in logs.items()
               if marker("RETURN_FALSE", analysis_id, pid) in text]
    check(len(paused) <= 1, "Dois processos entraram na tarefa protegida")
    check(len(refused) <= 1, "Nenhum processo conseguiu executar a tarefa")
    check(not set(paused) & set(refused), "Um processo executou mas declarou ausência de reserva")
    check(not any(marker("RETURN_TRUE", analysis_id, pid) in text
                  for pid, text in logs.items()),
          "Um processo publicou antes da autorização COMMIT do teste")
    if len(paused) == len(refused) == 1:
        return paused[0], refused[0]
    return None


def run_child(analysis_id):
    real_executor = worker.run_modbus_analysis
    real_compute = worker.compute_modbus

    def synchronized_executor(selected_id):
        check(selected_id == analysis_id, "O consumidor selecionou uma análise inesperada")
        # Os dois processos só avançam depois de ambos terem selecionado
        # o mesmo candidato queued, antes de tentar a reserva do runner.
        announce("SELECTED", analysis_id)
        await_command("RESERVE")
        return real_executor(selected_id)

    def paused_compute(selected_id, connection=None):
        check(selected_id == analysis_id and connection is not None,
              "Tarefa sem o UUID/ligação esperados")
        announce("COMPUTE", analysis_id)
        real_compute(selected_id, connection=connection)
        # Manter a transação de resultados e o advisory lock ativos enquanto
        # o outro processo tenta reservar exatamente o mesmo candidato.
        announce("PAUSED", analysis_id)
        await_command("COMMIT")

    consumer = ModuleQueueConsumer(
        module_version=worker.MODBUS_MODULE_VERSION,
        max_cycle_attempts=3, retry_delay_seconds=0,
        candidate_batch_size=1,
    )
    with patch.object(worker, "MODULE_QUEUE_CONSUMER", consumer), \
         patch.object(worker, "MODULE_MAX_ATTEMPTS", 3), \
         patch.object(worker, "run_modbus_analysis", synchronized_executor), \
         patch.object(worker, "compute_modbus", paused_compute), \
         patch.object(worker, "claim_job", forbidden), \
         patch.object(worker, "extract", forbidden), \
         patch.object(worker, "ingest", forbidden):
        with worker.connect() as connection:
            announce("READY", analysis_id)
            await_command("START")
            outcome = worker.process_module_queue(connection, analysis_ids=[analysis_id])
            check(outcome is True or outcome is False, "Retorno inválido do consumidor")
            announce("RETURN_TRUE" if outcome else "RETURN_FALSE", analysis_id)


def validate(source_analysis_id):
    check(os.name == "posix", "Este teste destina-se a Linux/POSIX")
    test_id, cycle_id = uuid4(), uuid4()
    created = False
    children = []
    log_paths = {}

    with worker.connect() as connection:
        # Limites apenas na sessão de observação deste teste.
        connection.execute("SET statement_timeout = '10s'")
        connection.execute("SET lock_timeout = '3s'")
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
        print("Referência sintética FC23: OK — 15 pacotes e 3 operações")

        with tempfile.TemporaryDirectory(prefix="ot-v2-module-concurrency-") as directory:
            try:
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
                empty_results = {"operations": [], "unmatched": []}
                check(results(connection, test_id) == empty_results,
                      "A análise temporária já tem resultados Modbus")

                environment = os.environ.copy()
                environment.update({
                    "MODULE_LEASE_SECONDS": str(CHILD_LEASE_SECONDS),
                    "MODULE_HEARTBEAT_SECONDS": str(CHILD_HEARTBEAT_SECONDS),
                    "MODULE_MAX_ATTEMPTS": "3",
                })
                root = Path(__file__).resolve().parent.parent
                for index in range(2):
                    path = Path(directory) / f"child-{index + 1}.log"
                    with path.open("wb") as output:
                        child = subprocess.Popen(
                            [sys.executable, "-u", "-m",
                             "tools.validate_worker_module_concurrency",
                             "--child-analysis-id", str(test_id)],
                            cwd=root, env=environment, stdin=subprocess.PIPE,
                            stdout=output, stderr=subprocess.STDOUT,
                        )
                    children.append(child)
                    log_paths[child.pid] = path

                def observed_logs():
                    logs = {}
                    for child in children:
                        check(child.poll() in (None, 0),
                              f"Filho {child.pid} terminou com erro: {child.returncode}")
                        logs[child.pid] = read_child_log(log_paths[child.pid])
                    return logs

                def both_at(phase):
                    logs = observed_logs()
                    return all(marker(phase, test_id, child.pid) in logs[child.pid]
                               for child in children)

                wait_until(lambda: both_at("READY"), timeout=STAGE_TIMEOUT_SECONDS,
                           message="Os dois processos não chegaram à barreira inicial")
                for child in children:
                    send_command(child, "START")
                wait_until(lambda: both_at("SELECTED"), timeout=STAGE_TIMEOUT_SECONDS,
                           message="Os dois consumidores não selecionaram o mesmo candidato")
                before_reservation = module_state(connection, test_id)
                check(before_reservation["status"] == "queued"
                      and before_reservation["attempt_count"] == 20
                      and before_reservation["cycle_attempt_count"] == 0,
                      "Uma reserva começou antes de libertar a barreira")
                print("Dois processos: OK — ambos selecionaram o mesmo candidato ainda queued")

                for child in children:
                    send_command(child, "RESERVE")
                winner_pid, loser_pid = wait_until(
                    lambda: race_outcome(observed_logs(), test_id),
                    timeout=STAGE_TIMEOUT_SECONDS,
                    message="A disputa não produziu um vencedor e uma reserva recusada",
                )
                by_pid = {child.pid: child for child in children}
                winner, loser = by_pid[winner_pid], by_pid[loser_pid]
                check(loser.wait(timeout=10) == 0,
                      "O concorrente recusado não terminou normalmente")
                check(winner.poll() is None, "O vencedor terminou antes do commit autorizado")
                print("Disputa real de reserva: OK — um executa, o outro devolve False")

                processing = module_state(connection, test_id)
                check(processing["status"] == "processing"
                      and processing["attempt_count"] == 21
                      and processing["cycle_attempt_count"] == 1
                      and processing["execution_cycle_id"] == cycle_id
                      and processing["run_token"] is not None
                      and f":{winner.pid}:" in (processing["worker_id"] or ""),
                      "A disputa alterou contadores, ciclo ou posse indevidamente")
                check(can_lock(connection, test_id) is False,
                      "O vencedor não mantém o advisory lock")
                check(results(connection, test_id) == empty_results,
                      "Resultados não confirmados ficaram visíveis")

                def renewed():
                    check(winner.poll() is None, "O vencedor terminou durante a observação")
                    state = lease_state(connection, test_id)
                    return (state["valid"] is True
                            and state["heartbeat_at"] > processing["heartbeat_at"])

                wait_until(renewed, timeout=8, message="O heartbeat do vencedor não renovou")
                print("Durante a disputa: OK — uma tentativa, um token, heartbeat e lock ativos")
                print("Publicação pendente: OK — resultados ainda invisíveis")

                send_command(winner, "COMMIT")
                check(winner.wait(timeout=STAGE_TIMEOUT_SECONDS) == 0,
                      "O vencedor falhou durante a publicação")
                logs = observed_logs()
                check(sum(text.count(marker("COMPUTE", test_id, pid))
                          for pid, text in logs.items()) == 1,
                      "O cálculo foi executado mais de uma vez")
                check(marker("RETURN_TRUE", test_id, winner_pid) in logs[winner_pid]
                      and marker("RETURN_FALSE", test_id, loser_pid) in logs[loser_pid],
                      "Retornos finais dos consumidores incorretos")

                completed = module_state(connection, test_id)
                check(completed["status"] == "completed"
                      and completed["attempt_count"] == 21
                      and completed["cycle_attempt_count"] == 1
                      and completed["execution_cycle_id"] == cycle_id
                      and completed["run_token"] == processing["run_token"]
                      and completed["lease_expires_at"] is None
                      and completed["completed_at"] is not None,
                      "Conclusão, token ou contadores incorretos após a disputa")
                actual = results(connection, test_id)
                verify_fc23_fixture(actual)
                check(actual == expected, "Resultados FC23 diferentes da referência")
                check(can_lock(connection, test_id) is True,
                      "O lock não foi libertado após a conclusão")
                print("Conclusão: OK — um cálculo, histórico 21/ciclo 1 e mesmo UUID de ciclo")
                print("Resultados FC23: OK — 3 operações e frame 11, equivalentes à referência")

                consumer = ModuleQueueConsumer(
                    module_version=worker.MODBUS_MODULE_VERSION,
                    max_cycle_attempts=3, retry_delay_seconds=0,
                )
                with patch.object(worker, "MODULE_QUEUE_CONSUMER", consumer), \
                     patch.object(worker, "MODULE_MAX_ATTEMPTS", 3), \
                     patch.object(worker, "compute_modbus", forbidden), \
                     patch.object(worker, "claim_job", forbidden), \
                     patch.object(worker, "extract", forbidden), \
                     patch.object(worker, "ingest", forbidden):
                    check(worker.process_module_queue(connection, analysis_ids=[test_id]) is False,
                          "Uma passagem posterior voltou a executar o módulo")
                check(module_state(connection, test_id) == completed
                      and results(connection, test_id) == actual,
                      "A passagem posterior alterou estado ou resultados")
                check(ingestion_snapshot(connection, test_id) == original_ingestion,
                      "A ingestão ou os pacotes temporários foram alterados")
                check(ingestion_snapshot(connection, source_analysis_id) == reference_ingestion
                      and module_state(connection, source_analysis_id) == reference_module
                      and results(connection, source_analysis_id) == expected,
                      "A referência foi alterada durante o teste")
                print("Passagem posterior: OK — sem execução duplicada")
                print("Ingestão: OK — tentativa 7, 15 resumos e 15 detalhes preservados")
                print("Referência: OK — preservada")
                print("TShark e pipeline de ingestão: OK — não chamados")

            except Exception:
                for child in children:
                    path = log_paths.get(child.pid)
                    if path is not None and path.exists():
                        print(f"Últimas mensagens do filho {child.pid} (diagnóstico):")
                        print(read_child_log(path)[-6000:])
                raise
            finally:
                # Os dois filhos são geridos por objetos Popen criados aqui.
                # Nenhum processo externo é procurado ou terminado.
                for child in children:
                    stop_owned_child(child)
                    if child.stdin is not None:
                        child.stdin.close()
                if created:
                    deleted = connection.execute(
                        """DELETE FROM analyses
                           WHERE analysis_id = %s AND capture_id = %s""",
                        (test_id, reference["capture_id"]),
                    )
                    check(deleted.rowcount == 1,
                          "Limpeza da análise temporária não confirmada")
                    print("Análise temporária removida.")

    print("Validação da concorrência real na reserva de um módulo concluída.")
    print("Dois processos independentes com barreiras de teste; não são dois workers --continuous.")
    print("Ciclo global com filas reais, concorrência da ingestão e interrupção de COPY continuam pendentes.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Disputar o mesmo módulo com dois processos reais numa cópia da fixture FC23. "
            "Executar com os restantes workers parados."
        )
    )
    parser.add_argument("source_analysis_id", type=UUID, nargs="?")
    parser.add_argument("--child-analysis-id", type=UUID, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.child_analysis_id is not None:
        if args.source_analysis_id is not None:
            parser.error("Não combinar referência e modo de filho")
        run_child(args.child_analysis_id)
    else:
        if args.source_analysis_id is None:
            parser.error("É necessário o UUID da referência FC23")
        validate(args.source_analysis_id)
