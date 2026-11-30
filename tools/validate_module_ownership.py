import argparse
from uuid import UUID, uuid4

from backend.module_runner import (
    ModuleOwnershipLost,
    run_module,
)
from backend.worker import connect


MODULE_NAME = "ownership_validation"


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def validate(source_analysis_id):
    test_analysis_id = uuid4()
    replacement_token = uuid4()
    created = False

    with connect() as observer:
        source = observer.execute(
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
                "Análise de referência inexistente "
                "ou não concluída"
            )

        try:
            observer.execute(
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

            def losing_task(task_connection):
                # Resultado ainda não confirmado.
                task_connection.execute(
                    """
                    INSERT INTO packet_summaries (
                        analysis_id,
                        packet_number,
                        timestamp,
                        wire_length,
                        captured_length,
                        summary
                    )
                    VALUES (
                        %s,
                        1,
                        1700000000.000000000,
                        60,
                        60,
                        'resultado_nao_publicavel'
                    )
                    """,
                    (test_analysis_id,),
                )

                # Simular perda de posse numa ligação independente.
                #
                # Esta alteração deliberada ignora o advisory lock
                # apenas para exercitar a proteção final por token.
                result = observer.execute(
                    """
                    UPDATE analysis_modules
                    SET run_token = %s,
                        worker_id = 'replacement-test-worker'
                    WHERE analysis_id = %s
                      AND module_name = %s
                      AND status = 'processing'
                    """,
                    (
                        replacement_token,
                        test_analysis_id,
                        MODULE_NAME,
                    ),
                )

                check(
                    result.rowcount == 1,
                    "Não foi possível simular a troca de posse",
                )

            try:
                run_module(
                    analysis_id=test_analysis_id,
                    module_name=MODULE_NAME,
                    module_version="test-1",
                    task=losing_task,
                )

            except ModuleOwnershipLost:
                print("Token antigo: OK — publicação rejeitada")

            else:
                raise RuntimeError(
                    "O módulo publicou depois de perder o token"
                )

            packet_count = observer.execute(
                """
                SELECT COUNT(*) AS total
                FROM packet_summaries
                WHERE analysis_id = %s
                """,
                (test_analysis_id,),
            ).fetchone()["total"]

            check(
                packet_count == 0,
                "Ficaram resultados de uma tentativa sem posse",
            )

            print("Resultados não confirmados: OK — revertidos")

            state = observer.execute(
                """
                SELECT
                    status,
                    run_token,
                    worker_id,
                    error_summary,
                    completed_at
                FROM analysis_modules
                WHERE analysis_id = %s
                  AND module_name = %s
                """,
                (test_analysis_id, MODULE_NAME),
            ).fetchone()

            check(
                state["run_token"] == replacement_token,
                "O token substituto foi alterado",
            )

            check(
                state["status"] == "processing"
                and state["worker_id"] == "replacement-test-worker"
                and state["error_summary"] is None
                and state["completed_at"] is None,
                "A tentativa antiga alterou o estado "
                "da tentativa substituta",
            )

            print("Estado da tentativa substituta: OK — preservado")

        finally:
            if created:
                observer.execute(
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

    print("Validação da posse dos módulos concluída.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source_analysis_id", type=UUID)
    args = parser.parse_args()

    validate(args.source_analysis_id)
