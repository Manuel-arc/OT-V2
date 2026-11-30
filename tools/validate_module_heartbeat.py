import argparse
import time
from uuid import UUID, uuid4

from backend.module_heartbeat import ModuleHeartbeat
from backend.worker import connect


MODULE_NAME = "heartbeat_validation"
LEASE_SECONDS = 6
HEARTBEAT_SECONDS = 1


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def get_reservation(connection, analysis_id):
    return connection.execute(
        """
        SELECT
            status,
            run_token,
            heartbeat_at,
            lease_expires_at,
            lease_expires_at > clock_timestamp()
                AS lease_valid
        FROM analysis_modules
        WHERE analysis_id = %s
          AND module_name = %s
        """,
        (analysis_id, MODULE_NAME),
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
                "Análise de referência inexistente "
                "ou não concluída"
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

            connection.execute(
                """
                INSERT INTO analysis_modules (
                    analysis_id,
                    module_name,
                    module_version,
                    status,
                    started_at,
                    run_token,
                    worker_id,
                    attempt_count,
                    heartbeat_at,
                    lease_expires_at
                )
                VALUES (
                    %s,
                    %s,
                    'test-1',
                    'processing',
                    clock_timestamp(),
                    %s,
                    'module-heartbeat-validation',
                    1,
                    clock_timestamp(),
                    clock_timestamp()
                        + make_interval(secs => %s)
                )
                """,
                (
                    test_analysis_id,
                    MODULE_NAME,
                    run_token,
                    LEASE_SECONDS,
                ),
            )

            print(f"Análise temporária: {test_analysis_id}")

            initial = get_reservation(
                connection,
                test_analysis_id,
            )

            heartbeat = ModuleHeartbeat(
                analysis_id=test_analysis_id,
                module_name=MODULE_NAME,
                run_token=run_token,
                lease_seconds=LEASE_SECONDS,
                interval_seconds=HEARTBEAT_SECONDS,
            )
            heartbeat.start()

            # Esperar mais do que a validade inicial.
            time.sleep(8)

            renewed = get_reservation(
                connection,
                test_analysis_id,
            )

            check(
                renewed["lease_valid"] is True,
                "A lease expirou apesar do heartbeat",
            )
            check(
                renewed["heartbeat_at"] > initial["heartbeat_at"],
                "O heartbeat não foi atualizado",
            )
            check(
                renewed["lease_expires_at"]
                > initial["lease_expires_at"],
                "A lease não foi prolongada",
            )

            print("Renovação periódica do módulo: OK")

            heartbeat.stop()
            heartbeat = None

            time.sleep(7)

            expired = get_reservation(
                connection,
                test_analysis_id,
            )

            check(
                expired["lease_valid"] is False,
                "A lease deveria ter expirado",
            )

            print("Expiração sem heartbeat: OK")

            # Tentar renovar a mesma reserva já expirada.
            heartbeat = ModuleHeartbeat(
                analysis_id=test_analysis_id,
                module_name=MODULE_NAME,
                run_token=run_token,
                lease_seconds=LEASE_SECONDS,
                interval_seconds=HEARTBEAT_SECONDS,
            )
            heartbeat.start()

            time.sleep(2)

            heartbeat.stop()
            heartbeat = None

            final = get_reservation(
                connection,
                test_analysis_id,
            )

            check(
                final["lease_valid"] is False,
                "Uma lease expirada foi reativada",
            )
            check(
                final["lease_expires_at"]
                == expired["lease_expires_at"],
                "O prazo expirado foi alterado",
            )
            check(
                final["heartbeat_at"] == expired["heartbeat_at"],
                "A reserva expirada recebeu novo heartbeat",
            )

            print("Não reativação da lease expirada: OK")

        finally:
            if heartbeat is not None:
                heartbeat.stop()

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

    print("Validação do heartbeat dos módulos concluída.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source_analysis_id", type=UUID)
    args = parser.parse_args()

    validate(args.source_analysis_id)
