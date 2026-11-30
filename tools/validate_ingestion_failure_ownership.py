import argparse
from pathlib import Path
import tempfile
from unittest.mock import patch
from uuid import UUID, uuid4

from backend import worker
from backend.ingestion_recovery import recover_expired_analyses
from tools.validate_worker_modbus_real import check, ingestion_snapshot


class ExpectedFailure(RuntimeError):
    pass


class DisabledHeartbeat:
    """Exclusivo deste teste: manter as condições de posse determinísticas."""

    def __init__(self, **kwargs):
        pass

    def start(self):
        pass

    def stop(self):
        pass


def forbidden(*args, **kwargs):
    raise AssertionError("Este teste não deve executar o cálculo Modbus")


def assert_valid_failure(before, after):
    """Só uma tentativa com lease válida pode registar a falha normal."""
    expected_analysis = dict(before["analysis"])
    expected_analysis.update({
        "status": "failed",
        "completed_at": None,
        "lease_expires_at": None,
        "error_summary": "Falha de processamento: ExpectedFailure",
    })
    check(after["analysis"] == expected_analysis,
          "Falha com lease válida: atualização de estado incorreta")
    check(after["summaries"] == before["summaries"]
          and after["details"] == before["details"],
          "Falha com lease válida: foram alterados pacotes ou detalhes")


def validate(source_analysis_id):
    check(callable(getattr(worker, "process_ingestion_job", None)),
          "worker.process_ingestion_job() não está disponível")

    with worker.connect() as observer:
        source = observer.execute(
            """SELECT capture_id FROM analyses
               WHERE analysis_id = %s AND status = 'completed'""",
            (source_analysis_id,),
        ).fetchone()
        check(source is not None, "Referência inexistente ou ingestão não concluída")
        reference_before = ingestion_snapshot(observer, source_analysis_id)

        with tempfile.TemporaryDirectory(prefix="ot-v2-failure-ownership-") as directory:
            capture_path = Path(directory) / "synthetic-placeholder.pcap"
            # Só satisfaz is_file(). Nunca é enviado ao TShark nem analisado.
            capture_path.write_bytes(b"\xd4\xc3\xb2\xa1")

            for case in ("valid", "expired", "replaced", "requeued"):
                test_id, old_token = uuid4(), uuid4()
                created = False
                expected = {}
                calls = []
                error_type = ExpectedFailure if case == "valid" else worker.AnalysisLeaseLost
                try:
                    # A reserva já está confirmada antes de entrar no ramo de
                    # processamento. A reserva concorrente não é testada aqui.
                    observer.execute(
                        """INSERT INTO analyses (
                               analysis_id, capture_id, status, run_token, worker_id,
                               attempt_count, heartbeat_at, lease_expires_at
                           ) VALUES (%s, %s, 'processing', %s,
                                     'ingestion-failure-validation', 1,
                                     clock_timestamp(),
                                     clock_timestamp() + interval '10 minutes')""",
                        (test_id, source["capture_id"], old_token),
                    )
                    created = True
                    job = {
                        "analysis_id": test_id,
                        "capture_id": source["capture_id"],
                        "storage_path": str(capture_path),
                        "run_token": old_token,
                        "worker_id": "ingestion-failure-validation",
                        "attempt_count": 1,
                    }

                    def scoped_recovery(connection, **kwargs):
                        check("analysis_ids" not in kwargs,
                              "Contrato de recuperação mudou; rever o âmbito do teste")
                        return recover_expired_analyses(
                            connection, analysis_ids=[test_id], **kwargs,
                        )

                    def fake_extract(selected_path, output_path):
                        check(selected_path == capture_path,
                              "O teste tentou extrair outra captura")
                        calls.append("extract_stub")
                        return "synthetic-failure-ownership-test"

                    def failing_ingest(connection, selected_job, extracted_path, tshark_version):
                        check(selected_job["analysis_id"] == test_id,
                              "O teste tentou processar outra análise")
                        calls.append("ingest_stub")
                        if case in ("expired", "requeued"):
                            observer.execute(
                                """UPDATE analyses
                                   SET lease_expires_at =
                                       clock_timestamp() - interval '1 second'
                                   WHERE analysis_id = %s AND run_token = %s""",
                                (test_id, old_token),
                            )
                        elif case == "replaced":
                            observer.execute(
                                """UPDATE analyses SET run_token = %s,
                                          worker_id = 'replacement-validation-worker'
                                   WHERE analysis_id = %s AND run_token = %s""",
                                (uuid4(), test_id, old_token),
                            )
                        if case == "requeued":
                            recovered = recover_expired_analyses(
                                observer, analysis_ids=[test_id],
                                max_attempts=3, retry_delay_seconds=3600,
                            )
                            check(len(recovered) == 1 and recovered[0]["status"] == "queued",
                                  "Não foi possível simular uma recuperação anterior à exceção")

                        expected["state"] = ingestion_snapshot(observer, test_id)
                        raise error_type("Falha intencional no limite da publicação")

                    # Só as fronteiras externas são substituídas. É executado
                    # o tratamento real de exceções e o UPDATE real do worker.
                    # A recuperação inicial é real mas limitada ao UUID do caso.
                    with patch.object(worker, "claim_job", return_value=job) as claim, \
                         patch.object(worker, "recover_expired_analyses", scoped_recovery), \
                         patch.object(worker, "AnalysisHeartbeat", DisabledHeartbeat), \
                         patch.object(worker, "extract", fake_extract), \
                         patch.object(worker, "ingest", failing_ingest), \
                         patch.object(worker, "run_modbus_analysis", forbidden):
                        try:
                            worker.process_ingestion_job()
                        except error_type:
                            pass
                        else:
                            raise RuntimeError("A exceção original não foi propagada")
                        check(claim.call_count == 1, "Reserva fictícia chamada mais de uma vez")

                    check(calls == ["extract_stub", "ingest_stub"],
                          "O teste não percorreu as fronteiras esperadas")
                    after = ingestion_snapshot(observer, test_id)
                    if case == "valid":
                        assert_valid_failure(expected["state"], after)
                        print("Lease válida: OK — failed, erro registado e exceção propagada")
                    else:
                        check(after == expected["state"],
                              f"Caso {case}: a tentativa antiga alterou estado, posse ou dados")
                        if case == "expired":
                            check(after["analysis"]["status"] == "processing"
                                  and after["analysis"]["run_token"] == old_token,
                                  "O caso expirado não ficou disponível para recuperação")
                            recovered = recover_expired_analyses(
                                observer, analysis_ids=[test_id], max_attempts=3,
                                retry_delay_seconds=3600,
                            )
                            check(len(recovered) == 1 and recovered[0]["status"] == "queued",
                                  "A análise expirada deixou de ser recuperável")
                            print("Lease expirada: OK — tentativa não marca failed; recuperação real para queued")
                        elif case == "replaced":
                            print("Token substituído: OK — estado da nova posse integralmente preservado")
                        else:
                            print("Já recuperada para queued: OK — exceção antiga não altera o agendamento")

                    check(observer.execute(
                        "SELECT 1 FROM analysis_modules WHERE analysis_id = %s", (test_id,),
                    ).fetchone() is None, "O teste agendou indevidamente um módulo")
                    check(ingestion_snapshot(observer, source_analysis_id) == reference_before,
                          "A análise de referência foi alterada")
                finally:
                    if created:
                        deleted = observer.execute(
                            """DELETE FROM analyses
                               WHERE analysis_id = %s AND capture_id = %s""",
                            (test_id, source["capture_id"]),
                        )
                        check(deleted.rowcount == 1,
                              "Limpeza da análise temporária não confirmada")
                        print(f"Análise temporária removida: {test_id}")

    print("Validação da posse no tratamento de falhas da ingestão concluída.")
    print("Exceções e expiração injetadas; heartbeat, TShark e COPY não executados.")
    print("Sem worker.main(), consumo global ou alterações à análise de referência.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Validar UPDATE de falha da ingestão e posse com workers parados. "
            "Cria e remove quatro análises temporárias; não executa TShark."
        )
    )
    parser.add_argument("source_analysis_id", type=UUID)
    args = parser.parse_args()
    validate(args.source_analysis_id)
