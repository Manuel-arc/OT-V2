import argparse
from unittest.mock import patch
from uuid import UUID, uuid4

from backend.module_runner import (
    ModuleOwnershipLost,
    run_module,
)
from backend.worker import connect


MODULE_NAME = "expired_publication_validation"


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


class DisabledHeartbeat:
    """
    Substituição exclusiva deste teste.

    Permite provocar a expiração sem uma renovação concorrente.
    """

    def __init__(self, **kwargs):
        pass

    def start(self):
        pass

    def stop(self):
        pass


def validate(source_analysis_id):
    test_analysis_id = uuid4()
    created = False
    captured_token = None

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

            # Resultado anterior confirmado, que deverá sobreviver
            # à tentativa falhada.
            observer.execute(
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
                    'resultado_anterior'
                )
                """,
                (test_analysis_id,),
            )

            print(f"Análise temporária: {test_analysis_id}")

            def expiring_task(task_connection):
                nonlocal captured_token

                reservation = observer.execute(
                    """
                    SELECT run_token
                    FROM analysis_modules
                    WHERE analysis_id = %s
                      AND module_name = %s
                    """,
                    (test_analysis_id, MODULE_NAME),
                ).fetchone()

                check(
                    reservation is not None,
                    "Reserva do módulo não encontrada",
                )

                captured_token = reservation["run_token"]

                # Alterações ainda não confirmadas.
                task_connection.execute(
                    """
                    UPDATE packet_summaries
                    SET summary = 'alteracao_nao_publicavel'
                    WHERE analysis_id = %s
                      AND packet_number = 1
                    """,
                    (test_analysis_id,),
                )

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
                        2,
                        1700000000.001000000,
                        60,
                        60,
                        'resultado_parcial'
                    )
                    """,
                    (test_analysis_id,),
                )

                # Injetar uma lease expirada sem mudar o token.
                result = observer.execute(
                    """
                    UPDATE analysis_modules
                    SET lease_expires_at =
                        clock_timestamp() - interval '1 second'
                    WHERE analysis_id = %s
                      AND module_name = %s
                      AND run_token = %s
                      AND status = 'processing'
                    """,
                    (
                        test_analysis_id,
                        MODULE_NAME,
                        captured_token,
                    ),
                )

                check(
                    result.rowcount == 1,
                    "Não foi possível provocar a expiração",
                )

            # O patch só afeta o processo deste teste.
            with patch(
                "backend.module_runner.ModuleHeartbeat",
                DisabledHeartbeat,
            ):
                try:
                    run_module(
                        analysis_id=test_analysis_id,
                        module_name=MODULE_NAME,
                        module_version="test-1",
                        task=expiring_task,
                    )

                except ModuleOwnershipLost:
                    print(
                        "Publicação com lease expirada: "
                        "OK — rejeitada"
                    )

                else:
                    raise RuntimeError(
                        "A tarefa publicou com uma lease expirada"
                    )

            packets = observer.execute(
                """
                SELECT packet_number, summary
                FROM packet_summaries
                WHERE analysis_id = %s
                ORDER BY packet_number
                """,
                (test_analysis_id,),
            ).fetchall()

            check(
                len(packets) == 1
                and packets[0]["packet_number"] == 1
                and packets[0]["summary"] == "resultado_anterior",
                "O rollback não preservou o resultado anterior "
                "ou deixou resultados parciais",
            )

            print("Resultado anterior preservado: OK")
            print("Alterações e resultado parcial revertidos: OK")

            state = observer.execute(
                """
                SELECT
                    status,
                    run_token,
                    completed_at,
                    error_summary,
                    lease_expires_at <= clock_timestamp()
                        AS expired
                FROM analysis_modules
                WHERE analysis_id = %s
                  AND module_name = %s
                """,
                (test_analysis_id, MODULE_NAME),
            ).fetchone()

            check(
                state["run_token"] == captured_token,
                "O token foi alterado durante este teste",
            )

            check(
                state["status"] == "processing"
                and state["expired"] is True
                and state["completed_at"] is None
                and state["error_summary"] is None,
                "A tentativa expirada alterou o estado "
                "indevidamente",
            )

            print(
                "Estado expirado preservado para recuperação: OK"
            )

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

    print(
        "Validação da publicação com lease expirada concluída."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source_analysis_id", type=UUID)
    args = parser.parse_args()

    validate(args.source_analysis_id)
