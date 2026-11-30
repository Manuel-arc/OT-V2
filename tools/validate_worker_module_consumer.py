import argparse
from unittest.mock import patch
from uuid import UUID, uuid4

from backend import worker
from backend.worker_module_queue import ModuleQueueConsumer


MAX_ATTEMPTS = 3


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def module_state(connection, analysis_id):
    row = connection.execute(
        "SELECT * FROM analysis_modules WHERE analysis_id = %s",
        (analysis_id,),
    ).fetchone()
    check(row is not None, "Módulo temporário desapareceu")
    return dict(row)


def ingestion_state(connection, analysis_id):
    row = connection.execute(
        "SELECT * FROM analyses WHERE analysis_id = %s",
        (analysis_id,),
    ).fetchone()
    check(row is not None, "Análise temporária desapareceu")
    summaries = connection.execute(
        """SELECT * FROM packet_summaries
           WHERE analysis_id = %s ORDER BY packet_number""",
        (analysis_id,),
    ).fetchall()
    details = connection.execute(
        """SELECT * FROM packet_details
           WHERE analysis_id = %s ORDER BY packet_number""",
        (analysis_id,),
    ).fetchall()
    return (dict(row), [dict(item) for item in summaries],
            [dict(item) for item in details])


def validate(source_analysis_id):
    # Cada caso tem uma análise própria, sempre criada por este teste.
    definitions = {
        "ready": ("queued", 0, None),
        "expired": ("processing", 1, -60),
        "future": ("queued", 0, None),
        "wrong_version": ("queued", 0, None),
        "without_cycle": ("queued", 0, None),
        "exhausted": ("queued", 3, None),
        "unknown": ("queued", 0, None),
        "unknown_expired": ("processing", 1, -60),
        "active": ("processing", 1, 300),
        "legacy": ("processing", 0, None),
        "locked": ("processing", 1, -60),
        "delayed": ("processing", 1, -60),
    }
    cases = {}
    created_ids = []
    lock_held = False
    executions = []

    def forbidden(*args, **kwargs):
        raise AssertionError("A pipeline de ingestão foi chamada")

    def controlled_compute(analysis_id, connection=None):
        allowed = {cases[name]["id"] for name in ("ready", "expired", "locked")}
        check(analysis_id in allowed, "O consumidor executou uma análise inesperada")
        check(connection is not None, "O runner não forneceu a ligação")
        executions.append(analysis_id)
        connection.execute(
            """
            INSERT INTO modbus_unmatched_messages (
                analysis_id, packet_number, message_type, reason, diagnostic
            )
            VALUES (%s, 1, 'unsupported', 'resultado_do_consumidor', '{}'::jsonb)
            """,
            (analysis_id,),
        )

    with worker.connect() as connection, worker.connect() as lock_connection:
        source = connection.execute(
            """SELECT capture_id FROM analyses
               WHERE analysis_id = %s AND status = 'completed'""",
            (source_analysis_id,),
        ).fetchone()
        if source is None:
            raise ValueError("Análise de referência inexistente ou não concluída")

        try:
            for name, (status, attempts, seconds) in definitions.items():
                test_id = uuid4()
                cycle_id = None if name in ("without_cycle", "legacy") else uuid4()
                cases[name] = {"id": test_id, "cycle": cycle_id}
                connection.execute(
                    """
                    INSERT INTO analyses (
                        analysis_id, capture_id, status, completed_at,
                        packet_count, attempt_count
                    ) VALUES (%s, %s, 'completed', now(), 1, 7)
                    """,
                    (test_id, source["capture_id"]),
                )
                created_ids.append(test_id)
                print(f"Caso {name}: análise temporária {test_id}")
                connection.execute(
                    """
                    INSERT INTO packet_summaries (
                        analysis_id, packet_number, timestamp,
                        wire_length, captured_length, summary
                    ) VALUES (%s, 1, 1700000000.123456789, 60, 60,
                              'pacote_sintetico_preservado')
                    """,
                    (test_id,),
                )
                connection.execute(
                    """
                    INSERT INTO packet_details (
                        analysis_id, packet_number, detail_type, extracted_fields
                    ) VALUES (%s, 1, 'selected_fields', '{}'::jsonb)
                    """,
                    (test_id,),
                )
                connection.execute(
                    """
                    INSERT INTO analysis_modules (
                        analysis_id, module_name, module_version, status,
                        started_at, attempt_count, execution_cycle_id,
                        cycle_attempt_count, run_token, worker_id,
                        heartbeat_at, lease_expires_at, next_attempt_at
                    ) VALUES (
                        %s, %s, %s, %s, clock_timestamp(), 20, %s, %s,
                        %s, %s, clock_timestamp(),
                        CASE WHEN %s::integer IS NULL THEN NULL
                             ELSE clock_timestamp() + make_interval(secs => %s) END,
                        CASE WHEN %s THEN clock_timestamp() + interval '1 hour'
                             ELSE NULL END
                    )
                    """,
                    (
                        test_id,
                        "consumer_unknown_validation" if name.startswith("unknown")
                        else "modbus",
                        "consumer-incompatible-validation" if name == "wrong_version"
                        else worker.MODBUS_MODULE_VERSION,
                        status, cycle_id, attempts,
                        uuid4() if status == "processing" else None,
                        "consumer-validation" if status == "processing" else None,
                        seconds, seconds, name == "future",
                    ),
                )

            scope = [case["id"] for name, case in cases.items() if name != "delayed"]
            initial = {name: module_state(connection, case["id"])
                       for name, case in cases.items()}
            ingestion = {name: ingestion_state(connection, case["id"])
                         for name, case in cases.items()}
            lock_name = f"{cases['locked']['id']}:modbus"
            lock_connection.execute(
                "SELECT pg_advisory_lock(hashtextextended(%s, 0))",
                (lock_name,),
            )
            lock_held = True

            consumer = ModuleQueueConsumer(
                module_version=worker.MODBUS_MODULE_VERSION,
                max_cycle_attempts=MAX_ATTEMPTS,
                retry_delay_seconds=0,
                candidate_batch_size=1,
            )

            with patch.object(worker, "MODULE_MAX_ATTEMPTS", MAX_ATTEMPTS), \
                 patch.object(worker, "MODULE_QUEUE_CONSUMER", consumer), \
                 patch.object(worker, "compute_modbus", controlled_compute), \
                 patch.object(worker, "claim_job", forbidden), \
                 patch.object(worker, "extract", forbidden), \
                 patch.object(worker, "ingest", forbidden):

                check(worker.process_module_queue(connection, analysis_ids=[]) is False,
                      "Seleção vazia fez trabalho")
                check(not executions, "Seleção vazia executou uma tarefa")
                for name, case in cases.items():
                    check(module_state(connection, case["id"]) == initial[name],
                          f"Seleção vazia alterou o caso {name}")
                print("Seleção vazia: OK — sem recuperação nem execução")

                for _ in range(4):
                    check(worker.process_module_queue(connection, analysis_ids=scope)
                          in (True, False), "Retorno inválido do consumidor")
                    if len(executions) == 2:
                        break
                check(set(executions) == {cases['ready']['id'], cases['expired']['id']}
                      and len(executions) == 2,
                      "Os dois módulos elegíveis não foram executados uma única vez")
                print("Fila independente: OK — dois módulos executados uma vez")

                for name, expected_cycle_attempt in (("ready", 1), ("expired", 2)):
                    state = module_state(connection, cases[name]["id"])
                    check(state["status"] == "completed"
                          and state["attempt_count"] == 21
                          and state["cycle_attempt_count"] == expected_cycle_attempt
                          and state["execution_cycle_id"] == cases[name]["cycle"]
                          and state["lease_expires_at"] is None,
                          f"Ciclo, contadores ou conclusão incorretos: {name}")
                print("Recuperação e consumo: OK — ciclos originais e contadores corretos")

                preserved = ("future", "wrong_version", "without_cycle", "exhausted",
                             "unknown", "unknown_expired", "active", "legacy", "locked",
                             "delayed")
                for name in preserved:
                    check(module_state(connection, cases[name]["id"]) == initial[name],
                          f"Caso excluído alterado indevidamente: {name}")
                print("Atraso, versão, ciclo, limite, tipos desconhecidos e ativos: OK")
                print("Lease/ciclo antigos e advisory lock ocupado: OK — preservados")

                stable = {name: module_state(connection, case["id"])
                          for name, case in cases.items()}
                check(worker.process_module_queue(connection, analysis_ids=scope) is False,
                      "Fila sem trabalho elegível não devolveu False")
                check(len(executions) == 2, "Foi repetida uma execução")
                for name, case in cases.items():
                    check(module_state(connection, case["id"]) == stable[name],
                          f"Repetição alterou o caso {name}")
                print("Nova passagem: OK — sem repetição nem alterações")

                lock_connection.execute(
                    "SELECT pg_advisory_unlock(hashtextextended(%s, 0))",
                    (lock_name,),
                )
                lock_held = False
                check(worker.process_module_queue(connection, analysis_ids=scope) is True,
                      "O módulo libertado não foi recuperado e executado")
                unlocked = module_state(connection, cases["locked"]["id"])
                check(unlocked["status"] == "completed"
                      and unlocked["attempt_count"] == 21
                      and unlocked["cycle_attempt_count"] == 2
                      and unlocked["execution_cycle_id"] == cases["locked"]["cycle"]
                      and len(executions) == 3,
                      "Recuperação após desbloqueio incorreta")
                print("Lock libertado: OK — recuperado e consumido no mesmo ciclo")

                delayed_consumer = ModuleQueueConsumer(
                    module_version=worker.MODBUS_MODULE_VERSION,
                    max_cycle_attempts=MAX_ATTEMPTS,
                    retry_delay_seconds=30,
                )
                with patch.object(worker, "MODULE_QUEUE_CONSUMER", delayed_consumer):
                    check(worker.process_module_queue(
                        connection, analysis_ids=[cases["delayed"]["id"]]) is True,
                        "A recuperação com atraso não foi sinalizada")
                delayed = module_state(connection, cases["delayed"]["id"])
                timing = connection.execute(
                    """SELECT next_attempt_at > clock_timestamp() AS in_future
                       FROM analysis_modules WHERE analysis_id = %s""",
                    (cases["delayed"]["id"],),
                ).fetchone()
                check(delayed["status"] == "queued"
                      and delayed["attempt_count"] == 20
                      and delayed["cycle_attempt_count"] == 1
                      and delayed["execution_cycle_id"] == cases["delayed"]["cycle"]
                      and delayed["run_token"] is None
                      and timing["in_future"] is True
                      and len(executions) == 3,
                      "Atraso ou contadores da recuperação incorretos")
                print("Recuperação com atraso: OK — queued sem execução antecipada")

                for name, case in cases.items():
                    check(ingestion_state(connection, case["id"]) == ingestion[name],
                          f"Ingestão ou pacotes alterados no caso {name}")
                print("Ingestão, tentativa 7, resumos e detalhes: OK — preservados")
                print("TShark e pipeline de ingestão: OK — não chamados")

        finally:
            try:
                if lock_held:
                    lock_connection.execute(
                        "SELECT pg_advisory_unlock(hashtextextended(%s, 0))",
                        (lock_name,),
                    )
            finally:
                if created_ids:
                    result = connection.execute(
                        """DELETE FROM analyses
                           WHERE analysis_id = ANY(%s::uuid[]) AND capture_id = %s""",
                        (created_ids, source["capture_id"]),
                    )
                    check(result.rowcount == len(created_ids),
                          "Limpeza incompleta das análises temporárias")
                    print(f"Análises temporárias removidas: {result.rowcount}")

    print("Validação isolada do consumidor de módulos concluída.")
    print("Cálculo Modbus real, concorrência e ciclo global ainda não testados aqui.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Validar o consumidor com os workers parados e tarefa controlada."
    )
    parser.add_argument("source_analysis_id", type=UUID)
    args = parser.parse_args()
    validate(args.source_analysis_id)
