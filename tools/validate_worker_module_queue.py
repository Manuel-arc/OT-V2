import argparse
from unittest.mock import patch
from uuid import UUID, uuid4

from backend import worker


class ExpectedTaskFailure(RuntimeError):
    pass


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def module_state(connection, analysis_id):
    row = connection.execute(
        """
        SELECT * FROM analysis_modules
        WHERE analysis_id = %s AND module_name = 'modbus'
        """,
        (analysis_id,),
    ).fetchone()
    check(row is not None, "O módulo temporário desapareceu")
    return dict(row)


def ingestion_state(connection, analysis_id):
    analysis = connection.execute(
        "SELECT * FROM analyses WHERE analysis_id = %s",
        (analysis_id,),
    ).fetchone()
    check(analysis is not None, "A análise temporária desapareceu")
    summaries = connection.execute(
        """
        SELECT * FROM packet_summaries
        WHERE analysis_id = %s ORDER BY packet_number
        """,
        (analysis_id,),
    ).fetchall()
    details = connection.execute(
        """
        SELECT * FROM packet_details
        WHERE analysis_id = %s ORDER BY packet_number
        """,
        (analysis_id,),
    ).fetchall()
    return {
        "analysis": dict(analysis),
        "summaries": [dict(row) for row in summaries],
        "details": [dict(row) for row in details],
    }


def result_state(connection, analysis_id):
    rows = connection.execute(
        """
        SELECT * FROM modbus_unmatched_messages
        WHERE analysis_id = %s ORDER BY packet_number
        """,
        (analysis_id,),
    ).fetchall()
    return [dict(row) for row in rows]


def validate(source_analysis_id):
    test_id = uuid4()
    cycle_id = uuid4()
    created = False
    executions = []
    current_task = {"fail": False}

    def forbidden_pipeline(*args, **kwargs):
        raise AssertionError("O wrapper tentou executar a pipeline de ingestão")

    def controlled_compute(analysis_id, connection=None):
        check(analysis_id == test_id, "Análise inesperada na tarefa")
        check(connection is not None, "Tarefa sem ligação fornecida pelo runner")
        executions.append("failure" if current_task["fail"] else "success")

        if current_task["fail"]:
            connection.execute(
                """
                UPDATE modbus_unmatched_messages
                SET reason = 'alteracao_nao_confirmada'
                WHERE analysis_id = %s AND packet_number = 1
                """,
                (test_id,),
            )
            raise ExpectedTaskFailure("Falha intencional para testar o wrapper")

        connection.execute(
            """
            INSERT INTO modbus_unmatched_messages (
                analysis_id, packet_number, message_type, reason, diagnostic
            )
            VALUES (%s, 1, 'unsupported', 'resultado_confirmado', '{}'::jsonb)
            """,
            (test_id,),
        )

    with worker.connect() as connection:
        source = connection.execute(
            """
            SELECT capture_id FROM analyses
            WHERE analysis_id = %s AND status = 'completed'
            """,
            (source_analysis_id,),
        ).fetchone()
        if source is None:
            raise ValueError("Análise de referência inexistente ou não concluída")

        try:
            connection.execute(
                """
                INSERT INTO analyses (
                    analysis_id, capture_id, status, completed_at,
                    packet_count, attempt_count
                )
                VALUES (%s, %s, 'completed', now(), 1, 7)
                """,
                (test_id, source["capture_id"]),
            )
            created = True
            print(f"Análise temporária: {test_id}")

            connection.execute(
                """
                INSERT INTO packet_summaries (
                    analysis_id, packet_number, timestamp,
                    wire_length, captured_length, summary
                )
                VALUES (%s, 1, 1700000000.123456789, 60, 60,
                        'pacote_sintetico_preservado')
                """,
                (test_id,),
            )
            connection.execute(
                """
                INSERT INTO packet_details (
                    analysis_id, packet_number, detail_type, extracted_fields
                )
                VALUES (%s, 1, 'selected_fields', '{}'::jsonb)
                """,
                (test_id,),
            )
            connection.execute(
                """
                INSERT INTO analysis_modules (
                    analysis_id, module_name, module_version, status,
                    attempt_count, execution_cycle_id, cycle_attempt_count,
                    next_attempt_at
                )
                VALUES (%s, 'modbus', %s, 'queued', 20, %s, 0,
                        clock_timestamp() + interval '1 hour')
                """,
                (test_id, worker.MODBUS_MODULE_VERSION, cycle_id),
            )
            initial_ingestion = ingestion_state(connection, test_id)

            # O cálculo real é substituído exclusivamente neste processo.
            # A reserva, o runner, o heartbeat e a publicação usam PostgreSQL.
            with patch.object(worker, "compute_modbus", controlled_compute), \
                 patch.object(worker, "extract", forbidden_pipeline), \
                 patch.object(worker, "ingest", forbidden_pipeline), \
                 patch.object(worker, "claim_job", forbidden_pipeline):

                before = module_state(connection, test_id)
                check(worker.run_modbus_analysis(test_id) is False,
                      "Agendamento futuro não devolveu False")
                check(not executions, "Tarefa executada antes da hora")
                check(module_state(connection, test_id) == before,
                      "O agendamento futuro foi alterado")
                print("Agendamento futuro: OK — não executado nem alterado")

                connection.execute(
                    """
                    UPDATE analysis_modules
                    SET next_attempt_at = NULL,
                        module_version = 'worker-queue-validation-incompatible'
                    WHERE analysis_id = %s AND module_name = 'modbus'
                    """,
                    (test_id,),
                )
                before = module_state(connection, test_id)
                check(worker.run_modbus_analysis(test_id) is False,
                      "Versão incompatível não devolveu False")
                check(not executions and module_state(connection, test_id) == before,
                      "Versão incompatível executada ou alterada")
                print("Versão incompatível: OK — preservada")

                connection.execute(
                    """
                    UPDATE analysis_modules
                    SET module_version = %s, execution_cycle_id = NULL
                    WHERE analysis_id = %s AND module_name = 'modbus'
                    """,
                    (worker.MODBUS_MODULE_VERSION, test_id),
                )
                before = module_state(connection, test_id)
                check(worker.run_modbus_analysis(test_id) is False,
                      "Registo sem ciclo não devolveu False")
                check(not executions and module_state(connection, test_id) == before,
                      "Foi criado um ciclo indevido")
                print("Registo sem ciclo: OK — preservado")

                connection.execute(
                    """
                    UPDATE analysis_modules SET execution_cycle_id = %s
                    WHERE analysis_id = %s AND module_name = 'modbus'
                    """,
                    (cycle_id, test_id),
                )
                check(worker.run_modbus_analysis(test_id) is True,
                      "Execução elegível não devolveu True")
                state = module_state(connection, test_id)
                check(
                    state["status"] == "completed"
                    and state["attempt_count"] == 21
                    and state["cycle_attempt_count"] == 1
                    and state["execution_cycle_id"] == cycle_id
                    and state["lease_expires_at"] is None
                    and state["completed_at"] is not None,
                    "Conclusão, contadores ou ciclo incorretos",
                )
                results = result_state(connection, test_id)
                check(len(results) == 1
                      and results[0]["reason"] == "resultado_confirmado",
                      "O resultado controlado não foi confirmado")
                print("Execução pelo wrapper: OK — ciclo original e contadores corretos")

                before = module_state(connection, test_id)
                check(worker.run_modbus_analysis(test_id) is False,
                      "Módulo concluído não devolveu False")
                check(len(executions) == 1
                      and module_state(connection, test_id) == before
                      and result_state(connection, test_id) == results,
                      "Módulo concluído executado ou alterado")
                print("Módulo concluído: OK — não repetido")

                connection.execute(
                    """
                    UPDATE analysis_modules
                    SET status = 'queued', next_attempt_at = NULL,
                        cycle_attempt_count = %s
                    WHERE analysis_id = %s AND module_name = 'modbus'
                    """,
                    (worker.MODULE_MAX_ATTEMPTS, test_id),
                )
                before = module_state(connection, test_id)
                check(worker.run_modbus_analysis(test_id) is False,
                      "Limite do ciclo não devolveu False")
                check(len(executions) == 1
                      and module_state(connection, test_id) == before,
                      "Limite do ciclo ignorado")
                print("Limite configurado do ciclo: OK — não executado")

                # Novo ciclo apenas na fixture temporária, para testar
                # uma falha normal com lease válida, qualquer que seja o limite.
                failure_cycle = uuid4()
                connection.execute(
                    """
                    UPDATE analysis_modules
                    SET status = 'queued', next_attempt_at = NULL,
                        execution_cycle_id = %s, cycle_attempt_count = 0,
                        completed_at = NULL
                    WHERE analysis_id = %s AND module_name = 'modbus'
                    """,
                    (failure_cycle, test_id),
                )
                current_task["fail"] = True
                with patch.object(worker.logger, "exception") as error_log:
                    try:
                        worker.run_modbus_analysis(test_id)
                    except ExpectedTaskFailure:
                        check(error_log.called, "Falha não registada pelo wrapper")
                    else:
                        raise RuntimeError("A exceção da tarefa foi ocultada")

                failed = module_state(connection, test_id)
                check(
                    failed["status"] == "failed"
                    and failed["attempt_count"] == 22
                    and failed["cycle_attempt_count"] == 1
                    and failed["execution_cycle_id"] == failure_cycle
                    and failed["lease_expires_at"] is None,
                    "Estado da falha ou contadores incorretos",
                )
                check(result_state(connection, test_id) == results,
                      "A falha deixou alterações parciais ou perdeu o resultado anterior")
                check(executions == ["success", "failure"],
                      "Número ou ordem de execuções inesperados")
                check(worker.run_modbus_analysis(test_id) is False,
                      "Falha terminal foi repetida pelo wrapper")
                check(module_state(connection, test_id) == failed
                      and executions == ["success", "failure"],
                      "Falha terminal foi alterada ou executada")
                print("Exceção normal: OK — propagada, failed e rollback do resultado")

                check(ingestion_state(connection, test_id) == initial_ingestion,
                      "A ingestão, os resumos ou os detalhes foram alterados")
                print("Ingestão: OK — estado, tentativa 7, resumos e detalhes preservados")
                print("Pipeline TShark/ingestão: OK — não chamada pelo wrapper")

        finally:
            if created:
                result = connection.execute(
                    """
                    DELETE FROM analyses
                    WHERE analysis_id = %s AND capture_id = %s
                    """,
                    (test_id, source["capture_id"]),
                )
                check(result.rowcount == 1,
                      "Não foi confirmada a remoção da análise temporária")
                print("Análise temporária removida.")

    print("Validação do wrapper Modbus do worker concluída.")
    print("Cálculo Modbus real, concorrência e consumo global não foram testados aqui.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Validar o wrapper Modbus do worker com tarefa controlada. "
            "Executar com os workers parados."
        )
    )
    parser.add_argument("source_analysis_id", type=UUID)
    args = parser.parse_args()
    validate(args.source_analysis_id)
