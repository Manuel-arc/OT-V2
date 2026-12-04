import argparse
import hashlib
from pathlib import Path
import time
from uuid import UUID, uuid4

from backend import worker
from backend.devices import ARP_FIELDS
from tools.validate_worker_modbus_real import (
    SUMMARY_FIELDS,
    check,
    ingestion_snapshot,
    module_state,
    results,
    verify_fc23_fixture,
)


MAX_PASSES = 6
MAX_RETRY_DELAY_SECONDS = 60
MAX_CAPTURE_BYTES = 32 * 1024 * 1024


def assert_pending_scope(connection, allowed_ids):
    """Abortar se forem detetados trabalhos pendentes externos ao teste.

    Esta consulta não bloqueia pedidos futuros. API e outros workers têm de
    permanecer parados durante TODO o teste, incluindo a sua limpeza.
    """
    analyses = connection.execute(
        """SELECT analysis_id FROM analyses
           WHERE status IN ('queued', 'processing')""",
    ).fetchall()
    modules = connection.execute(
        """SELECT analysis_id FROM analysis_modules
           WHERE status IN ('queued', 'processing')""",
    ).fetchall()
    unexpected = {
        row["analysis_id"] for row in analyses + modules
        if row["analysis_id"] not in allowed_ids
    }
    check(not unexpected,
          "Foram detetados trabalhos pendentes externos ao teste; "
          "não executar o worker global. IDs: "
          + ", ".join(sorted(str(value) for value in unexpected)))


def comparable_fields(extracted_fields):
    # A referência pode ter sido extraída antes dos campos ARP
    # (ot-v2-summary-modbus-6). Numa captura sem ARP, a nova extração
    # só acrescenta esses campos vazios: ignorá-los apenas quando
    # vazios. Um valor ARP real continua a ser comparado.
    return {
        field: value
        for field, value in extracted_fields.items()
        if not (field in ARP_FIELDS and value == [])
    }


def comparable_packets(snapshot):
    return {
        "summaries": [
            {field: row[field] for field in SUMMARY_FIELDS}
            for row in snapshot["summaries"]
        ],
        "details": [
            {
                "packet_number": row["packet_number"],
                "detail_type": row["detail_type"],
                "extracted_fields": comparable_fields(
                    row["extracted_fields"]
                ),
            }
            for row in snapshot["details"]
        ],
    }


def file_digest(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_completed_module(state, *, cycle_id, historical, cycle_attempts):
    check(state["status"] == "completed"
          and state["execution_cycle_id"] == cycle_id
          and state["attempt_count"] == historical
          and state["cycle_attempt_count"] == cycle_attempts
          and state["run_token"] is not None
          and state["completed_at"] is not None
          and state["lease_expires_at"] is None,
          "Estado, ciclo ou contadores incorretos num módulo concluído")


def validate(source_analysis_id):
    # Nenhum processador ou SQL da aplicação é substituído neste teste.
    # main() é global: só usar com API/outros workers parados e filas vazias.
    check(type(worker.MODULE_RETRY_DELAY_SECONDS) is int
          and 1 <= worker.MODULE_RETRY_DELAY_SECONDS <= MAX_RETRY_DELAY_SECONDS,
          "Este teste exige MODULE_RETRY_DELAY_SECONDS entre 1 e 60")
    check(worker.MODULE_MAX_ATTEMPTS >= 2,
          "O teste exige um limite de ciclo de pelo menos duas tentativas")
    check(worker.WORKER_SCHEDULER._module_first is True,
          "Executar o validador num processo Python novo: módulos devem começar")

    recovered_id, ingested_id = uuid4(), uuid4()
    old_cycle, old_token = uuid4(), uuid4()
    test_ids = {recovered_id, ingested_id}
    created_ids = []

    with worker.connect() as connection:
        connection.execute("SET statement_timeout = '10s'")
        connection.execute("SET lock_timeout = '3s'")
        assert_pending_scope(connection, set())
        print("Pré-condição: OK — sem ingestões ou módulos pendentes")

        reference = connection.execute(
            """SELECT a.capture_id, a.packet_count, c.storage_path, c.sha256,
                      (SELECT COUNT(*) FROM packet_summaries p
                       WHERE p.analysis_id = a.analysis_id) AS summaries,
                      (SELECT COUNT(*) FROM packet_details d
                       WHERE d.analysis_id = a.analysis_id) AS details
               FROM analyses a
               JOIN captures c USING (capture_id)
               JOIN analysis_modules m USING (analysis_id)
               WHERE a.analysis_id = %s AND a.status = 'completed'
                 AND m.module_name = 'modbus' AND m.status = 'completed'
                 AND m.module_version = %s""",
            (source_analysis_id, worker.MODBUS_MODULE_VERSION),
        ).fetchone()
        check(reference is not None,
              "Referência inexistente ou sem ingestão/Modbus concluídos na versão atual")
        check(reference["packet_count"] == reference["summaries"] == reference["details"] == 15,
              "Este teste exige a referência sintética FC23 de 15 pacotes")
        check(bool(reference["storage_path"]), "A captura sintética não tem caminho registado")
        path = Path(reference["storage_path"])
        check(path.is_file() and 0 < path.stat().st_size <= MAX_CAPTURE_BYTES,
              "A captura original deve existir e ter no máximo 32 MiB")
        original_hash = file_digest(path)
        if reference["sha256"] is not None:
            check(original_hash == reference["sha256"].lower(),
                  "O SHA256 atual da captura difere do registado")
        reference_ingestion = ingestion_snapshot(connection, source_analysis_id)
        reference_module = module_state(connection, source_analysis_id)
        expected = results(connection, source_analysis_id)
        verify_fc23_fixture(expected)
        source_packets = comparable_packets(reference_ingestion)
        print("Referência e ficheiro sintético: OK — FC23, 15 pacotes e SHA256 de base calculado")

        try:
            with connection.transaction():
                # A: ingestão já concluída; só o módulo será recuperado.
                connection.execute(
                    """INSERT INTO analyses (
                           analysis_id, capture_id, status, schema_version,
                           detail_coverage, packet_count, tshark_version,
                           analysis_config, start_timestamp, end_timestamp,
                           completed_at, attempt_count
                       ) SELECT %s, capture_id, 'completed', schema_version,
                                detail_coverage, packet_count, tshark_version,
                                analysis_config, start_timestamp, end_timestamp,
                                clock_timestamp(), 7
                         FROM analyses WHERE analysis_id = %s""",
                    (recovered_id, source_analysis_id),
                )
                names = ', '.join(SUMMARY_FIELDS)
                connection.execute(
                    f"""INSERT INTO packet_summaries (analysis_id, {names})
                        SELECT %s, {names} FROM packet_summaries
                        WHERE analysis_id = %s""",
                    (recovered_id, source_analysis_id),
                )
                connection.execute(
                    """INSERT INTO packet_details (
                           analysis_id, packet_number, detail_type, extracted_fields
                       ) SELECT %s, packet_number, detail_type, extracted_fields
                         FROM packet_details WHERE analysis_id = %s""",
                    (recovered_id, source_analysis_id),
                )
                connection.execute(
                    """INSERT INTO analysis_modules (
                           analysis_id, module_name, module_version, status,
                           attempt_count, execution_cycle_id, cycle_attempt_count,
                           run_token, worker_id, started_at, heartbeat_at, lease_expires_at
                       ) VALUES (
                           %s, 'modbus', %s, 'processing', 20, %s, 1, %s,
                           'global-validation-expired', clock_timestamp(),
                           clock_timestamp() - interval '120 seconds',
                           clock_timestamp() - interval '60 seconds'
                       )""",
                    (recovered_id, worker.MODBUS_MODULE_VERSION, old_cycle, old_token),
                )
                # B: análise nova, como o endpoint a colocaria na fila.
                # Reutiliza a captura sintética de referência só para leitura.
                connection.execute(
                    """INSERT INTO analyses (
                           analysis_id, capture_id, status, schema_version, detail_coverage
                       ) VALUES (%s, %s, 'queued', 1, 'selected_fields')""",
                    (ingested_id, reference["capture_id"]),
                )
            created_ids = [recovered_id, ingested_id]
            print(f"Análise A — só recuperar módulo: {recovered_id}")
            print(f"Análise B — ingestão real: {ingested_id}")
            original_a = ingestion_snapshot(connection, recovered_id)
            initial_b = ingestion_snapshot(connection, ingested_id)
            check(initial_b["analysis"]["attempt_count"] == 0
                  and not initial_b["summaries"] and not initial_b["details"],
                  "A análise B não começou vazia e sem tentativas")
            check(connection.execute(
                "SELECT 1 FROM analysis_modules WHERE analysis_id = %s", (ingested_id,),
            ).fetchone() is None, "A análise B já tem módulo antes da ingestão")

            def run_pass(number):
                assert_pending_scope(connection, test_ids)
                print(f"Passagem global {number}: a executar worker.main() real", flush=True)
                result = worker.main()
                check(result is True or result is False, "main() não devolveu booleano")
                return result

            # Módulos primeiro: recupera A; depois reserva, disseca e ingere B.
            check(run_pass(1) is True, "A primeira passagem não sinalizou trabalho")
            state_a = module_state(connection, recovered_id)
            state_b = module_state(connection, ingested_id)
            b_after_ingestion = ingestion_snapshot(connection, ingested_id)
            check(b_after_ingestion["analysis"]["status"] == "completed"
                  and b_after_ingestion["analysis"]["attempt_count"] == 1
                  and b_after_ingestion["analysis"]["packet_count"] == 15,
                  "A análise B não foi ingerida numa única tentativa")
            check(comparable_packets(b_after_ingestion) == source_packets,
                  "A nova extração TShark não coincide com os dados da referência")
            check(state_b["status"] == "queued"
                  and state_b["attempt_count"] == 0
                  and state_b["cycle_attempt_count"] == 0
                  and state_b["execution_cycle_id"] is not None
                  and state_b["run_token"] is None,
                  "O módulo B não ficou agendado sem execução imediata")
            new_cycle = state_b["execution_cycle_id"]
            check(state_a["execution_cycle_id"] == old_cycle
                  and state_a["status"] in ("queued", "completed"),
                  "O módulo A não foi recuperado no ciclo original")
            if state_a["status"] == "queued":
                check(state_a["attempt_count"] == 20
                      and state_a["cycle_attempt_count"] == 1
                      and state_a["run_token"] is None
                      and state_a["next_attempt_at"] is not None,
                      "A recuperação A alterou os contadores ou não invalidou a posse")
            else:
                check_completed_module(state_a, cycle_id=old_cycle,
                                       historical=21, cycle_attempts=2)
            print("Primeira passagem: OK — recuperação A e ingestão TShark real de B")
            print("Agendamento B: OK — queued, novo ciclo e zero execuções; sem chamada imediata")

            for number in range(2, MAX_PASSES + 1):
                states = [module_state(connection, value) for value in (recovered_id, ingested_id)]
                if all(state["status"] == "completed" for state in states):
                    break
                check(all(state["status"] in ("queued", "completed") for state in states),
                      "Um módulo ficou num estado inesperado")
                timing = connection.execute(
                    """SELECT COALESCE(MIN(GREATEST(
                           0, EXTRACT(EPOCH FROM (next_attempt_at - clock_timestamp()))
                       )), 0)::double precision AS wait_seconds
                       FROM analysis_modules
                       WHERE analysis_id = ANY(%s::uuid[]) AND status = 'queued'""",
                    (list(test_ids),),
                ).fetchone()["wait_seconds"]
                check(0 <= timing <= MAX_RETRY_DELAY_SECONDS + 1,
                      "Atraso inesperado na fila temporária")
                if timing > 0:
                    print(f"A respeitar next_attempt_at: espera de {timing:.2f} s", flush=True)
                    time.sleep(timing + 0.05)
                run_pass(number)
            else:
                states = [module_state(connection, value) for value in (recovered_id, ingested_id)]
                check(all(state["status"] == "completed" for state in states),
                      "Os módulos não terminaram no limite de passagens")

            final_a = module_state(connection, recovered_id)
            final_b = module_state(connection, ingested_id)
            check_completed_module(final_a, cycle_id=old_cycle, historical=21, cycle_attempts=2)
            check(final_a["run_token"] != old_token, "O módulo A reutilizou o token expirado")
            check_completed_module(final_b, cycle_id=new_cycle, historical=1, cycle_attempts=1)
            check(results(connection, recovered_id) == expected
                  and results(connection, ingested_id) == expected,
                  "Os resultados Modbus diferem da referência")
            print("Módulo A: OK — mesmo ciclo, novo token e histórico 21/ciclo 2")
            print("Módulo B: OK — ciclo agendado preservado e histórico 1/ciclo 1")
            print("Resultados reais: OK — 3 operações FC23 e frame 11 em cada análise")

            check(ingestion_snapshot(connection, recovered_id) == original_a,
                  "A recuperação Modbus alterou a ingestão A")
            check(ingestion_snapshot(connection, ingested_id) == b_after_ingestion,
                  "O consumo de módulos repetiu ou alterou a ingestão B")
            check(run_pass("final, sem trabalho") is False,
                  "A passagem final ainda encontrou trabalho")
            check(module_state(connection, recovered_id) == final_a
                  and module_state(connection, ingested_id) == final_b,
                  "A passagem final alterou um módulo concluído")
            assert_pending_scope(connection, set())
            check(ingestion_snapshot(connection, source_analysis_id) == reference_ingestion
                  and module_state(connection, source_analysis_id) == reference_module
                  and results(connection, source_analysis_id) == expected,
                  "A análise de referência foi alterada")
            check(file_digest(path) == original_hash, "O ficheiro original foi alterado")
            print("Ingestões: OK — A mantém tentativa 7; B mantém uma única tentativa")
            print("Referência e ficheiro original: OK — preservados")
            print("Passagem final: OK — filas vazias e sem repetição")

        finally:
            if created_ids:
                deleted = connection.execute(
                    """DELETE FROM analyses
                       WHERE analysis_id = ANY(%s::uuid[]) AND capture_id = %s""",
                    (created_ids, reference["capture_id"]),
                )
                check(deleted.rowcount == len(created_ids),
                      "Limpeza incompleta das análises temporárias")
                print(f"Análises temporárias removidas: {deleted.rowcount}")

    print("Validação do ciclo global com filas e processamento reais concluída.")
    print("Expiração A injetada por SQL; morte real já pertence a outro teste.")
    print("Não testa --continuous, dois workers globais, concorrência da ingestão ou interrupção de COPY.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Executar worker.main() global com duas análises temporárias FC23. "
            "API e outros workers têm de estar parados; PostgreSQL e TShark disponíveis."
        )
    )
    parser.add_argument("source_analysis_id", type=UUID)
    parser.add_argument("--confirm-exclusive", action="store_true",
                        help="Confirmar que API e outros workers estão parados durante o teste.")
    args = parser.parse_args()
    if not args.confirm_exclusive:
        parser.error("Parar API/outros workers e indicar --confirm-exclusive")
    validate(args.source_analysis_id)
