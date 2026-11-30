import argparse
from pathlib import Path
import tempfile
from uuid import UUID, uuid4

from backend.ingestion_recovery import recover_expired_analyses

from backend.worker import (
    AnalysisLeaseLost,
    connect,
    ingest,
)

from tools.validate_analysis_publication import (
    create_summary,
    get_state,
)


TEST_WORKER = "takeover-validation"


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def validate(source_analysis_id):
    analysis_id = uuid4()
    old_token = uuid4()
    new_token = uuid4()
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
            # Simular uma primeira tentativa abandonada.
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
                    1,
                    clock_timestamp() - interval '120 seconds',
                    clock_timestamp() - interval '60 seconds'
                )
                """,
                (
                    analysis_id,
                    source["capture_id"],
                    old_token,
                    TEST_WORKER,
                ),
            )
            created = True

            recovered = recover_expired_analyses(
                connection,
                retry_delay_seconds=0,
                analysis_ids=[analysis_id],
            )

            check(
                len(recovered) == 1
                and recovered[0]["status"] == "queued",
                "A tentativa abandonada não voltou à fila",
            )

            # Reservar exclusivamente a análise deste teste.
            # Não chamar claim_job(), que poderia reservar
            # outro trabalho real da fila.
            reservation = connection.execute(
                """
                UPDATE analyses
                SET status = 'processing',
                    run_token = %s,
                    worker_id = %s,
                    attempt_count = attempt_count + 1,
                    heartbeat_at = clock_timestamp(),
                    lease_expires_at =
                        clock_timestamp() + interval '60 seconds',
                    next_attempt_at = NULL,
                    error_summary = NULL

                WHERE analysis_id = %s
                  AND status = 'queued'
                  AND (
                      next_attempt_at IS NULL
                      OR next_attempt_at <= clock_timestamp()
                  )

                RETURNING attempt_count
                """,
                (
                    new_token,
                    TEST_WORKER,
                    analysis_id,
                ),
            ).fetchone()

            check(
                reservation is not None
                and reservation["attempt_count"] == 2,
                "A segunda tentativa não foi reservada corretamente",
            )

            print("Recuperação e nova reserva: OK")

            with tempfile.TemporaryDirectory(
                prefix="ot-v2-takeover-test-"
            ) as directory:
                summary_path = Path(directory) / "packets.tsv"
                create_summary(summary_path)

                # Tentativa antiga tenta publicar depois
                # de a nova tentativa ter assumido o trabalho.
                try:
                    ingest(
                        connection,
                        {
                            "analysis_id": analysis_id,
                            "run_token": old_token,
                        },
                        summary_path,
                        "synthetic-takeover-test",
                    )

                except AnalysisLeaseLost:
                    pass

                else:
                    raise RuntimeError(
                        "A tentativa antiga publicou resultados!"
                    )

                state = get_state(connection, analysis_id)

                check(
                    state["status"] == "processing"
                    and state["packet_count"] == 0
                    and state["summaries"] == 0
                    and state["details"] == 0,
                    "A tentativa antiga deixou resultados "
                    "ou alterou o estado",
                )

                owner = connection.execute(
                    """
                    SELECT run_token
                    FROM analyses
                    WHERE analysis_id = %s
                    """,
                    (analysis_id,),
                ).fetchone()

                check(
                    owner["run_token"] == new_token,
                    "A posse da segunda tentativa foi alterada",
                )

                print(
                    "Tentativa antiga: OK — rejeitada "
                    "sem resultados parciais"
                )

                # A nova tentativa deve conseguir publicar
                # exatamente um pacote.
                count = ingest(
                    connection,
                    {
                        "analysis_id": analysis_id,
                        "run_token": new_token,
                    },
                    summary_path,
                    "synthetic-takeover-test",
                )

                state = get_state(connection, analysis_id)

                check(
                    count == 1
                    and state["status"] == "completed"
                    and state["packet_count"] == 1
                    and state["summaries"] == 1
                    and state["details"] == 1,
                    "A nova tentativa não publicou corretamente",
                )

                print(
                    "Nova tentativa: OK — publicação concluída "
                    "sem duplicação"
                )

        finally:
            if created:
                connection.execute(
                    """
                    DELETE FROM analyses
                    WHERE analysis_id = %s
                      AND capture_id = %s
                      AND worker_id = %s
                    """,
                    (
                        analysis_id,
                        source["capture_id"],
                        TEST_WORKER,
                    ),
                )

                print("Análise temporária removida.")

    print("Validação da troca de posse concluída.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source_analysis_id", type=UUID)
    args = parser.parse_args()

    validate(args.source_analysis_id)
