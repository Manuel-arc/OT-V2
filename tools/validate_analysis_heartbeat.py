import argparse
import time
from uuid import UUID, uuid4

from backend.analysis_heartbeat import AnalysisHeartbeat
from backend.worker import connect


LEASE_SECONDS = 6
HEARTBEAT_SECONDS = 1


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def reservation(connection, analysis_id):
    return connection.execute(
        """
        SELECT
            status,
            run_token,
            heartbeat_at,
            lease_expires_at,
            lease_expires_at > clock_timestamp() AS lease_valid
        FROM analyses
        WHERE analysis_id = %s
        """,
        (analysis_id,),
    ).fetchone()


def validate(source_analysis_id):
    test_analysis_id = uuid4()
    run_token = uuid4()

    heartbeat = None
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
                "ou não está concluída."
            )

        try:
            connection.execute(
                """
                INSERT INTO analyses (
                    analysis_id,
                    capture_id,
                    status,
                    run_token,
                    worker_id,
                    attempt_count,
                    heartbeat_at,
                    lease_expires_at
                )
                VALUES (
                    %s,
                    %s,
                    'processing',
                    %s,
                    'heartbeat-validation',
                    1,
                    clock_timestamp(),
                    clock_timestamp()
                        + make_interval(secs => %s)
                )
                """,
                (
                    test_analysis_id,
                    source["capture_id"],
                    run_token,
                    LEASE_SECONDS,
                ),
            )
            created = True

            initial = reservation(connection, test_analysis_id)

            print(f"Análise temporária: {test_analysis_id}")

            heartbeat = AnalysisHeartbeat(
                analysis_id=test_analysis_id,
                run_token=run_token,
                lease_seconds=LEASE_SECONDS,
                interval_seconds=HEARTBEAT_SECONDS,
            )
            heartbeat.start()

            # Esperar mais do que a duração inicial da lease.
            time.sleep(8)

            renewed = reservation(connection, test_analysis_id)

            check(
                renewed["lease_valid"] is True,
                "A lease expirou apesar do heartbeat.",
            )
            check(
                renewed["heartbeat_at"] > initial["heartbeat_at"],
                "O heartbeat não foi atualizado.",
            )
            check(
                renewed["lease_expires_at"]
                > initial["lease_expires_at"],
                "O prazo da lease não foi renovado.",
            )

            print("Renovação periódica: OK")

            heartbeat.stop()
            heartbeat = None

            # Sem renovações, a reserva deve expirar.
            time.sleep(7)

            expired = reservation(connection, test_analysis_id)

            check(
                expired["lease_valid"] is False,
                "A lease deveria estar expirada.",
            )

            print("Expiração após parar o heartbeat: OK")

            # Uma execução antiga não pode reativar a lease.
            heartbeat = AnalysisHeartbeat(
                analysis_id=test_analysis_id,
                run_token=run_token,
                lease_seconds=LEASE_SECONDS,
                interval_seconds=HEARTBEAT_SECONDS,
            )
            heartbeat.start()

            time.sleep(2)

            heartbeat.stop()
            heartbeat = None

            final = reservation(connection, test_analysis_id)

            check(
                final["lease_valid"] is False,
                "Uma reserva expirada foi reativada.",
            )
            check(
                final["lease_expires_at"]
                == expired["lease_expires_at"],
                "O prazo expirado foi alterado.",
            )
            check(
                final["heartbeat_at"] == expired["heartbeat_at"],
                "O heartbeat expirado voltou a atualizar a análise.",
            )

            print("Não reativação de reserva expirada: OK")

        finally:
            if heartbeat is not None:
                heartbeat.stop()

            if created:
                # Eliminar apenas o registo temporário deste teste.
                # Não eliminar a captura nem a análise de referência.
                connection.execute(
                    """
                    DELETE FROM analyses
                    WHERE analysis_id = %s
                      AND run_token = %s
                      AND worker_id = 'heartbeat-validation'
                    """,
                    (test_analysis_id, run_token),
                )

                print("Análise temporária removida.")

    print("Validação do heartbeat concluída.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Validar heartbeat e expiração sem trabalhos reais."
    )
    parser.add_argument("source_analysis_id", type=UUID)
    args = parser.parse_args()

    validate(args.source_analysis_id)
