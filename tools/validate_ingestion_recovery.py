import argparse
from uuid import UUID, uuid4

from backend.ingestion_recovery import recover_expired_analyses
from backend.worker import connect


TEST_WORKER = "recovery-validation"


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def validate(source_analysis_id):
    cases = {
        "expired_retry": {
            "attempts": 1,
            "lease_seconds": -60,
        },
        "expired_limit": {
            "attempts": 3,
            "lease_seconds": -60,
        },
        "active": {
            "attempts": 1,
            "lease_seconds": 300,
        },
        "legacy_without_lease": {
            "attempts": 0,
            "lease_seconds": None,
        },
    }

    created_ids = []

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
            for name, case in cases.items():
                analysis_id = uuid4()
                run_token = uuid4()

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
                        %s,
                        %s,
                        clock_timestamp(),
                        CASE
                            WHEN %s::integer IS NULL THEN NULL
                            ELSE
                                clock_timestamp()
                                + make_interval(secs => %s)
                        END
                    )
                    """,
                    (
                        analysis_id,
                        source["capture_id"],
                        run_token,
                        TEST_WORKER,
                        case["attempts"],
                        case["lease_seconds"],
                        case["lease_seconds"],
                    ),
                )

                created_ids.append(analysis_id)

                case["analysis_id"] = analysis_id
                case["run_token"] = run_token

            # Restringir estritamente aos registos deste teste.
            recovered = recover_expired_analyses(
                connection,
                max_attempts=3,
                retry_delay_seconds=30,
                analysis_ids=created_ids,
            )

            expected_recovered = {
                cases["expired_retry"]["analysis_id"],
                cases["expired_limit"]["analysis_id"],
            }

            check(
                {
                    row["analysis_id"]
                    for row in recovered
                } == expected_recovered,
                "Foram recuperados registos inesperados",
            )

            rows = connection.execute(
                """
                SELECT
                    analysis_id,
                    status,
                    attempt_count,
                    run_token,
                    worker_id,
                    lease_expires_at,
                    next_attempt_at,
                    next_attempt_at > clock_timestamp()
                        AS retry_in_future
                FROM analyses
                WHERE analysis_id = ANY(%s::uuid[])
                """,
                (created_ids,),
            ).fetchall()

            states = {
                row["analysis_id"]: row
                for row in rows
            }

            retry = states[
                cases["expired_retry"]["analysis_id"]
            ]

            check(retry["status"] == "queued", "Não voltou à fila")
            check(retry["attempt_count"] == 1, "Tentativas alteradas")
            check(retry["run_token"] is None, "Token antigo preservado")
            check(retry["worker_id"] is None, "Worker antigo preservado")
            check(retry["lease_expires_at"] is None, "Lease não limpa")
            check(retry["retry_in_future"] is True, "Atraso não aplicado")

            print("Lease expirada: OK — novamente na fila")

            exhausted = states[
                cases["expired_limit"]["analysis_id"]
            ]

            check(
                exhausted["status"] == "failed",
                "Limite de tentativas não respeitado",
            )
            check(
                exhausted["attempt_count"] == 3,
                "Contador de tentativas alterado",
            )
            check(
                exhausted["run_token"] is None,
                "Token da tentativa esgotada preservado",
            )
            check(
                exhausted["next_attempt_at"] is None,
                "Falha definitiva com nova tentativa agendada",
            )

            print("Limite de tentativas: OK — failed")

            active_case = cases["active"]
            active = states[active_case["analysis_id"]]

            check(
                active["status"] == "processing"
                and active["run_token"] == active_case["run_token"]
                and active["lease_expires_at"] is not None,
                "Trabalho ativo alterado indevidamente",
            )

            print("Trabalho com lease válida: OK — preservado")

            legacy_case = cases["legacy_without_lease"]
            legacy = states[legacy_case["analysis_id"]]

            check(
                legacy["status"] == "processing"
                and legacy["run_token"] == legacy_case["run_token"]
                and legacy["lease_expires_at"] is None,
                "Registo antigo recuperado sem critério",
            )

            print("Registo sem lease: OK — preservado")

            # Voltar a executar não deve recuperar novamente
            # os trabalhos que já mudaram de estado.
            repeated = recover_expired_analyses(
                connection,
                analysis_ids=created_ids,
            )

            check(
                repeated == [],
                "A segunda passagem repetiu recuperações",
            )

            print("Repetição da recuperação: OK")

        finally:
            if created_ids:
                connection.execute(
                    """
                    DELETE FROM analyses
                    WHERE analysis_id = ANY(%s::uuid[])
                      AND capture_id = %s
                    """,
                    (
                        created_ids,
                        source["capture_id"],
                    ),
                )

                print("Análises temporárias removidas.")

    print("Validação da recuperação de ingestão concluída.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "source_analysis_id",
        type=UUID,
    )

    args = parser.parse_args()

    validate(args.source_analysis_id)
