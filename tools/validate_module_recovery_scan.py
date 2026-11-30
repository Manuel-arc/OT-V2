import argparse
from uuid import UUID, uuid4

from backend import worker
from backend.module_recovery import recover_expired_modules
from backend.worker_module_queue import ModuleQueueConsumer
from tools.validate_worker_modbus_real import check, ingestion_snapshot, module_state


RETRY_DELAY_SECONDS = 3600


def forbidden(*args, **kwargs):
    raise AssertionError("Este teste só deve recuperar; nenhuma tarefa deve executar")


def validate(source_analysis_id):
    # UUIDs ordenados: os dois primeiros estarão bloqueados; o terceiro livre.
    ids = sorted([uuid4(), uuid4(), uuid4()])
    created_ids = []
    held_locks = []
    initial = {}
    initial_ingestion = {}

    with worker.connect() as connection, worker.connect() as lock_connection:
        connection.execute("SET statement_timeout = '10s'")
        connection.execute("SET lock_timeout = '3s'")
        source = connection.execute(
            """SELECT capture_id FROM analyses
               WHERE analysis_id = %s AND status = 'completed'""",
            (source_analysis_id,),
        ).fetchone()
        check(source is not None, "Referência inexistente ou ingestão não concluída")

        try:
            for index, test_id in enumerate(ids):
                connection.execute(
                    """INSERT INTO analyses (
                           analysis_id, capture_id, status, completed_at, attempt_count
                       ) VALUES (%s, %s, 'completed', clock_timestamp(), 7)""",
                    (test_id, source["capture_id"]),
                )
                created_ids.append(test_id)
                connection.execute(
                    """INSERT INTO analysis_modules (
                           analysis_id, module_name, module_version, status,
                           attempt_count, execution_cycle_id, cycle_attempt_count,
                           run_token, worker_id, started_at, heartbeat_at, lease_expires_at
                       ) VALUES (
                           %s, 'modbus', %s, 'processing', 20, %s, 1, %s,
                           'recovery-scan-validation', clock_timestamp(),
                           clock_timestamp() - interval '120 seconds',
                           clock_timestamp() - interval '60 seconds'
                       )""",
                    (test_id, worker.MODBUS_MODULE_VERSION, uuid4(), uuid4()),
                )
                initial[test_id] = module_state(connection, test_id)
                initial_ingestion[test_id] = ingestion_snapshot(connection, test_id)
                print(f"Análise temporária {index + 1}: {test_id}")

            for test_id in ids[:2]:
                name = f"{test_id}:modbus"
                lock_connection.execute(
                    "SELECT pg_advisory_lock(hashtextextended(%s, 0))", (name,),
                )
                held_locks.append(name)

            # A seleção antiga privilegia lease_expires_at, por isso as fixtures
            # foram inseridas pela mesma ordem crescente dos UUIDs.
            recovered = recover_expired_modules(
                connection, max_attempts=3, retry_delay_seconds=RETRY_DELAY_SECONDS,
                batch_size=2, analysis_ids=ids, module_names=["modbus"],
            )
            check(recovered == [], "A seleção sem cursor não encontrou os locks esperados")
            for test_id in ids:
                check(module_state(connection, test_id) == initial[test_id],
                      "A passagem sem cursor alterou um módulo")
            print("Cenário original: OK — primeiro lote ocupado deixa o terceiro por examinar")

            consumer = ModuleQueueConsumer(
                module_version=worker.MODBUS_MODULE_VERSION,
                max_cycle_attempts=3, retry_delay_seconds=RETRY_DELAY_SECONDS,
                recovery_batch_size=2, candidate_batch_size=2,
            )
            def consume():
                # Só IDs criados pelo próprio teste; não chamar worker.main().
                return consumer.run_once(
                    connection, execute_modbus=forbidden, analysis_ids=ids,
                )

            check(consume() is False, "O primeiro lote bloqueado deveria devolver False")
            for test_id in ids:
                check(module_state(connection, test_id) == initial[test_id],
                      "O primeiro lote alterou um módulo ocupado ou não examinado")
            print("Primeira passagem com cursor: OK — locks respeitados e sem alterações")

            check(consume() is True, "A segunda passagem não avançou para o módulo livre")
            third = module_state(connection, ids[2])
            for test_id in ids[:2]:
                check(module_state(connection, test_id) == initial[test_id],
                      "Um módulo com lock ocupado foi alterado")
            check(third["status"] == "queued", "O terceiro módulo não voltou à fila")
            print("Segunda passagem: OK — terceiro recuperado apesar dos dois locks ocupados")

            for name in held_locks[:]:
                released = lock_connection.execute(
                    "SELECT pg_advisory_unlock(hashtextextended(%s, 0)) AS released",
                    (name,),
                ).fetchone()["released"]
                check(released is True, "Um advisory lock do teste não foi libertado")
                held_locks.remove(name)

            check(consume() is True, "Os dois módulos libertados não foram recuperados")
            check(module_state(connection, ids[2]) == third,
                  "A rotação alterou novamente o terceiro módulo")
            print("Rotação após libertar locks: OK — restantes módulos recuperados")

            changed_fields = {
                "status", "next_attempt_at", "error_summary", "completed_at",
                "run_token", "worker_id", "heartbeat_at", "lease_expires_at",
            }
            final = {}
            for test_id in ids:
                state = module_state(connection, test_id)
                final[test_id] = state
                before = initial[test_id]
                check({key: value for key, value in state.items() if key not in changed_fields}
                      == {key: value for key, value in before.items() if key not in changed_fields},
                      "Campos imutáveis, ciclo ou contadores foram alterados")
                check(state["status"] == "queued"
                      and all(state[field] is None for field in (
                          "completed_at", "run_token", "worker_id", "heartbeat_at",
                          "lease_expires_at"))
                      and isinstance(state["error_summary"], str)
                      and bool(state["error_summary"].strip()),
                      "Estado recuperado ou limpeza da posse incorretos")
                timing = connection.execute(
                    """SELECT next_attempt_at > clock_timestamp() AS in_future
                       FROM analysis_modules
                       WHERE analysis_id = %s AND module_name = 'modbus'""",
                    (test_id,),
                ).fetchone()
                check(timing["in_future"] is True, "Atraso de repetição não aplicado")
                check(ingestion_snapshot(connection, test_id) == initial_ingestion[test_id],
                      "A ingestão ou as contagens de pacotes foram alteradas")
            print("Ciclos, histórico 20/ciclo 1 e atraso: OK — preservados")
            print("Ingestão e dados temporários: OK — preservados")

            check(consume() is False, "Uma passagem sem módulos elegíveis fez trabalho")
            for test_id in ids:
                check(module_state(connection, test_id) == final[test_id],
                      "A passagem repetida alterou os módulos")
            check(consumer.run_once(connection, execute_modbus=forbidden,
                                    analysis_ids=[]) is False,
                  "A seleção vazia fez trabalho")
            print("Repetição e seleção vazia: OK — sem alterações nem execução de tarefas")

        finally:
            try:
                for name in held_locks:
                    lock_connection.execute(
                        "SELECT pg_advisory_unlock(hashtextextended(%s, 0))", (name,),
                    )
            finally:
                if created_ids:
                    deleted = connection.execute(
                        """DELETE FROM analyses
                           WHERE analysis_id = ANY(%s::uuid[]) AND capture_id = %s""",
                        (created_ids, source["capture_id"]),
                    )
                    check(deleted.rowcount == len(created_ids),
                          "Não foi confirmada a limpeza de todas as análises temporárias")
                    print(f"Análises temporárias removidas: {deleted.rowcount}")

    print("Validação do avanço da recuperação entre lotes concluída.")
    print("Sem cálculo Modbus, TShark ou worker global; os locks são de teste.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Validar rotação da recuperação com workers parados e locks controlados."
    )
    parser.add_argument("source_analysis_id", type=UUID)
    args = parser.parse_args()
    validate(args.source_analysis_id)
