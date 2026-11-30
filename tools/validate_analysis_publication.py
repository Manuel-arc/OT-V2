import argparse
import csv
from pathlib import Path
import tempfile
from uuid import UUID, uuid4

from backend.worker import (
    AnalysisLeaseLost,
    FIELDS,
    connect,
    ingest,
)


TEST_WORKER_ID = "publication-validation"


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def create_summary(path):
    """Criar um TSV compatível com a extração atual."""

    row = {field: "" for field in FIELDS}

    row.update({
        "frame.number": "1",
        "frame.time_epoch": "1700000000.123456789",
        "frame.len": "60",
        "frame.cap_len": "60",
        "eth.src": "02:00:00:00:00:10",
        "eth.dst": "02:00:00:00:00:20",
        "ip.src": "192.0.2.10",
        "ip.dst": "192.0.2.20",
        "tcp.srcport": "40000",
        "tcp.dstport": "502",
        "tcp.stream": "0",
        "frame.protocols": "eth:ethertype:ip:tcp",
    })

    with path.open(
        "w",
        encoding="utf-8",
        newline="",
    ) as stream:
        writer = csv.DictWriter(
            stream,
            fieldnames=FIELDS,
            delimiter="\t",
            quotechar='"',
            quoting=csv.QUOTE_ALL,
        )

        writer.writeheader()
        writer.writerow(row)


def get_state(connection, analysis_id):
    return connection.execute(
        """
        SELECT
            a.status,
            a.packet_count,

            (
                SELECT COUNT(*)
                FROM packet_summaries p
                WHERE p.analysis_id = a.analysis_id
            ) AS summaries,

            (
                SELECT COUNT(*)
                FROM packet_details d
                WHERE d.analysis_id = a.analysis_id
            ) AS details,

            (
                SELECT status
                FROM analysis_modules m
                WHERE m.analysis_id = a.analysis_id
                  AND m.module_name = 'modbus'
            ) AS modbus_status

        FROM analyses a
        WHERE a.analysis_id = %s
        """,
        (analysis_id,),
    ).fetchone()


def run_case(
    connection,
    capture_id,
    summary_path,
    case_name,
    correct_token,
    valid_lease,
):
    analysis_id = uuid4()
    stored_token = uuid4()

    supplied_token = (
        stored_token if correct_token else uuid4()
    )

    lease_seconds = 60 if valid_lease else -60
    created = False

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
                %s,
                1,
                clock_timestamp(),
                clock_timestamp()
                    + make_interval(secs => %s)
            )
            """,
            (
                analysis_id,
                capture_id,
                stored_token,
                TEST_WORKER_ID,
                lease_seconds,
            ),
        )
        created = True

        job = {
            "analysis_id": analysis_id,
            "run_token": supplied_token,
        }

        should_publish = correct_token and valid_lease

        try:
            count = ingest(
                connection,
                job,
                summary_path,
                "synthetic-publication-test",
            )

        except AnalysisLeaseLost:
            check(
                not should_publish,
                f"{case_name}: publicação válida rejeitada",
            )

            state = get_state(connection, analysis_id)
            
            check(
                state["modbus_status"] is None,
                f"{case_name}: ficou um módulo agendado "
                "apesar de a publicação ser rejeitada",
            )

            check(
                state["status"] == "processing",
                f"{case_name}: estado alterado indevidamente",
            )

            check(
                state["packet_count"] == 0
                and state["summaries"] == 0
                and state["details"] == 0,
                f"{case_name}: ficaram resultados parciais",
            )

            print(
                f"{case_name}: OK — publicação rejeitada "
                "e transação revertida"
            )

        else:
            check(
                should_publish,
                f"{case_name}: publicação indevida aceite",
            )

            state = get_state(connection, analysis_id)
            
            check(
                state["modbus_status"] == "queued",
                f"{case_name}: os pacotes foram publicados "
                "sem agendar o módulo",
            )
            
            module = connection.execute(
                """
                SELECT
                    execution_cycle_id,
                    attempt_count,
                    cycle_attempt_count,
                    run_token,
                    worker_id,
                    lease_expires_at
                FROM analysis_modules
                WHERE analysis_id = %s
                  AND module_name = 'modbus'
                """,
                (analysis_id,),
            ).fetchone()

            check(
                module is not None,
                f"{case_name}: módulo não encontrado",
            )

            check(
                module["execution_cycle_id"] is not None,
                f"{case_name}: módulo agendado sem ciclo",
            )

            check(
                module["attempt_count"] == 0
                and module["cycle_attempt_count"] == 0,
                f"{case_name}: o agendamento contou "
                "uma execução que ainda não começou",
            )

            check(
                module["run_token"] is None
                and module["worker_id"] is None
                and module["lease_expires_at"] is None,
                f"{case_name}: módulo na fila "
                "já tem uma reserva indevida",
            )

            print("Ciclo do módulo agendado: OK")

            check(count == 1, "Contagem de ingestão incorreta")

            check(
                state["status"] == "completed"
                and state["packet_count"] == 1
                and state["summaries"] == 1
                and state["details"] == 1,
                f"{case_name}: resultados publicados incorretos",
            )

            print(
                f"{case_name}: OK — um pacote "
                "publicado com sucesso"
            )

    finally:
        if created:
            # Eliminar apenas a análise temporária deste teste.
            # Os resultados temporários são removidos por cascade.
            connection.execute(
                """
                DELETE FROM analyses
                WHERE analysis_id = %s
                  AND worker_id = %s
                """,
                (analysis_id, TEST_WORKER_ID),
            )


def validate(source_analysis_id):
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

        with tempfile.TemporaryDirectory(
            prefix="ot-v2-publication-test-"
        ) as directory:
            summary_path = Path(directory) / "packets.tsv"
            create_summary(summary_path)

            cases = [
                ("Token correto e lease válida", True, True),
                ("Token incorreto", False, True),
                ("Lease expirada", True, False),
            ]

            for name, correct_token, valid_lease in cases:
                run_case(
                    connection,
                    source["capture_id"],
                    summary_path,
                    name,
                    correct_token,
                    valid_lease,
                )

    print("Análises temporárias removidas.")
    print("Validação da publicação concluída.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Validar publicação protegida por token e lease."
        )
    )

    parser.add_argument("source_analysis_id", type=UUID)
    args = parser.parse_args()

    validate(args.source_analysis_id)
