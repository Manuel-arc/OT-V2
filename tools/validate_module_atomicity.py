import argparse
from uuid import UUID, uuid4

from backend.module_runner import run_module
from backend.worker import connect


MODULE_NAME = "atomicity_validation"
MODULE_VERSION = "test-1"


class ExpectedFailure(RuntimeError):
    pass


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def insert_packet(connection, analysis_id, number, summary):
    connection.execute(
        """
        INSERT INTO packet_summaries (
            analysis_id,
            packet_number,
            timestamp,
            wire_length,
            captured_length,
            summary
        )
        VALUES (%s, %s, %s, 60, 60, %s)
        """,
        (
            analysis_id,
            number,
            "1700000000.000000000",
            summary,
        ),
    )


def validate(source_analysis_id):
    test_analysis_id = uuid4()
    created = False

    with connect() as connection:
        source = connection.execute(
            """
            SELECT capture_id
            FROM analyses
            WHERE analysis_id = %s
              AND status = 'completed'
            """,
            (source_analysis_id,),
        ).fetchone()

        if source is None:
            raise ValueError(
                "A análise de referência não existe "
                "ou não está concluída"
            )

        try:
            connection.execute(
                """
                INSERT INTO analyses (
                    analysis_id,
                    capture_id,
                    status,
                    completed_at
                )
                VALUES (%s, %s, 'completed', now())
                """,
                (
                    test_analysis_id,
                    source["capture_id"],
                ),
            )
            created = True

            print(f"Análise temporária: {test_analysis_id}")

            # -----------------------------------------------
            # Caso 1: publicação bem-sucedida
            # -----------------------------------------------

            def successful_task(task_connection):
                insert_packet(
                    task_connection,
                    test_analysis_id,
                    1,
                    "resultado_confirmado",
                )

            run_module(
                analysis_id=test_analysis_id,
                module_name=MODULE_NAME,
                module_version=MODULE_VERSION,
                task=successful_task,
            )

            state = connection.execute(
                """
                SELECT status
                FROM analysis_modules
                WHERE analysis_id = %s
                  AND module_name = %s
                """,
                (test_analysis_id, MODULE_NAME),
            ).fetchone()

            packet = connection.execute(
                """
                SELECT summary
                FROM packet_summaries
                WHERE analysis_id = %s
                  AND packet_number = 1
                """,
                (test_analysis_id,),
            ).fetchone()

            check(
                state["status"] == "completed",
                "A tarefa normal não ficou concluída",
            )
            check(
                packet is not None
                and packet["summary"] == "resultado_confirmado",
                "O resultado normal não foi guardado",
            )

            print("Publicação normal e estado completed: OK")

            # -----------------------------------------------
            # Caso 2: alterações seguidas de falha
            # -----------------------------------------------

            def failing_task(task_connection):
                task_connection.execute(
                    """
                    UPDATE packet_summaries
                    SET summary = 'alteracao_nao_confirmada'
                    WHERE analysis_id = %s
                      AND packet_number = 1
                    """,
                    (test_analysis_id,),
                )

                insert_packet(
                    task_connection,
                    test_analysis_id,
                    2,
                    "resultado_parcial",
                )

                raise ExpectedFailure(
                    "Falha intencional para testar rollback"
                )

            try:
                run_module(
                    analysis_id=test_analysis_id,
                    module_name=MODULE_NAME,
                    module_version=MODULE_VERSION,
                    task=failing_task,
                )

            except ExpectedFailure:
                pass

            else:
                raise RuntimeError(
                    "A falha intencional não foi propagada"
                )

            state = connection.execute(
                """
                SELECT status, error_summary
                FROM analysis_modules
                WHERE analysis_id = %s
                  AND module_name = %s
                """,
                (test_analysis_id, MODULE_NAME),
            ).fetchone()

            packets = connection.execute(
                """
                SELECT packet_number, summary
                FROM packet_summaries
                WHERE analysis_id = %s
                ORDER BY packet_number
                """,
                (test_analysis_id,),
            ).fetchall()

            check(
                state["status"] == "failed",
                "A execução falhada não ficou em failed",
            )
            check(
                state["error_summary"] is not None,
                "A falha não ficou registada",
            )
            check(
                len(packets) == 1
                and packets[0]["packet_number"] == 1
                and packets[0]["summary"] == "resultado_confirmado",
                "O rollback não preservou o resultado anterior "
                "ou deixou dados parciais",
            )

            print("Falha registada com estado failed: OK")
            print("Resultado anterior preservado: OK")
            print("Resultado parcial revertido: OK")

        finally:
            if created:
                connection.execute(
                    """
                    DELETE FROM analyses
                    WHERE analysis_id = %s
                      AND capture_id = %s
                    """,
                    (
                        test_analysis_id,
                        source["capture_id"],
                    ),
                )

                print("Análise temporária removida.")

    print("Validação da atomicidade dos módulos concluída.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source_analysis_id", type=UUID)
    args = parser.parse_args()

    validate(args.source_analysis_id)
