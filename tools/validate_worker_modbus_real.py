import argparse
from collections import Counter
from unittest.mock import patch
from uuid import UUID, uuid4

from backend import worker
from backend.worker_module_queue import ModuleQueueConsumer


# Campos de resultado escritos por compute_modbus; não comparar operation_id,
# que é deliberadamente gerado de novo em cada cálculo.
OPERATION_FIELDS = (
    "request_packet_number", "response_packet_number", "tcp_stream_id",
    "transaction_id", "unit_id", "client_ip", "server_ip", "client_port",
    "server_port", "function_code", "start_address", "quantity",
    "request_timestamp", "response_timestamp", "response_time_seconds",
    "outcome", "exception_code", "register_values", "bit_values",
    "requested_value_raw", "echoed_value_raw", "correlation_method", "warnings",
    "requested_bit_values", "requested_register_values", "echoed_start_address",
    "echoed_quantity", "requested_and_mask", "requested_or_mask",
    "echoed_mask_address", "echoed_and_mask", "echoed_or_mask",
    "read_start_address", "read_quantity", "write_start_address", "write_quantity",
    "requested_write_register_values", "returned_read_register_values",
)
SUMMARY_FIELDS = (
    "packet_number", "timestamp", "src_mac", "dst_mac", "src_ip", "dst_ip",
    "src_port", "dst_port", "transport", "protocols", "primary_protocol",
    "wire_length", "captured_length", "tcp_stream_id",
)
MAX_FIXTURE_PACKETS = 1000


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def rows(connection, query, analysis_id):
    return [dict(row) for row in connection.execute(query, (analysis_id,)).fetchall()]


def module_state(connection, analysis_id):
    result = connection.execute(
        """SELECT * FROM analysis_modules
           WHERE analysis_id = %s AND module_name = 'modbus'""",
        (analysis_id,),
    ).fetchone()
    check(result is not None, "Módulo Modbus não encontrado")
    return dict(result)


def ingestion_snapshot(connection, analysis_id):
    analysis = connection.execute(
        "SELECT * FROM analyses WHERE analysis_id = %s", (analysis_id,),
    ).fetchone()
    check(analysis is not None, "Análise não encontrada")
    return {
        "analysis": dict(analysis),
        "summaries": rows(connection,
            """SELECT * FROM packet_summaries
               WHERE analysis_id = %s ORDER BY packet_number""", analysis_id),
        "details": rows(connection,
            """SELECT * FROM packet_details
               WHERE analysis_id = %s ORDER BY packet_number""", analysis_id),
    }


def results(connection, analysis_id):
    return {
        "operations": rows(connection,
            f"""SELECT {', '.join(OPERATION_FIELDS)} FROM modbus_operations
                WHERE analysis_id = %s ORDER BY request_packet_number""", analysis_id),
        "unmatched": rows(connection,
            """SELECT packet_number, message_type, reason, diagnostic
               FROM modbus_unmatched_messages
               WHERE analysis_id = %s ORDER BY packet_number""", analysis_id),
    }


def verify_fc23_fixture(snapshot):
    operations = snapshot["operations"]
    check(len(operations) == 3, "A referência não tem três operações FC23")
    check(Counter(row["outcome"] for row in operations) == {
        "normal_response": 1, "exception_response": 1, "ambiguous": 1,
    }, "Resultados da referência FC23 inesperados")
    check([row["request_packet_number"] for row in operations] == [4, 7, 10],
          "Frames de pedidos inesperados na referência FC23")
    for row in operations:
        check(row["function_code"] == 23
              and row["start_address"] is None and row["quantity"] is None
              and row["read_start_address"] == 100 and row["read_quantity"] == 3
              and row["write_start_address"] == 200 and row["write_quantity"] == 2
              and row["requested_write_register_values"] == [11, 65535],
              "Intervalos ou valores solicitados FC23 inesperados")
    normal = operations[0]
    check(normal["outcome"] == "normal_response"
          and normal["response_packet_number"] == 5
          and normal["returned_read_register_values"] == [10, 20, 30],
          "Leitura normal da referência FC23 inesperada")
    check(operations[1]["outcome"] == "exception_response"
          and operations[1]["response_packet_number"] == 8
          and operations[1]["exception_code"] == 2
          and operations[1]["returned_read_register_values"] is None,
          "Exceção da referência FC23 inesperada")
    check(operations[2]["outcome"] == "ambiguous"
          and operations[2]["response_packet_number"] is None
          and operations[2]["returned_read_register_values"] is None,
          "Resposta incompatível da referência FC23 indevidamente aceite")
    check([row["packet_number"] for row in snapshot["unmatched"]] == [11],
          "Esperado apenas o frame 11 para investigação na referência FC23")


def validate(source_analysis_id):
    test_id, cycle_id = uuid4(), uuid4()
    created = False

    def forbidden(*args, **kwargs):
        raise AssertionError("Foi chamada a pipeline de ingestão durante o consumo")

    with worker.connect() as connection:
        reference = connection.execute(
            """SELECT a.capture_id, a.packet_count, a.analysis_config
               FROM analyses a JOIN analysis_modules m USING (analysis_id)
               WHERE a.analysis_id = %s AND a.status = 'completed'
                 AND m.module_name = 'modbus' AND m.status = 'completed'
                 AND m.module_version = %s""",
            (source_analysis_id, worker.MODBUS_MODULE_VERSION),
        ).fetchone()
        if reference is None:
            raise ValueError(
                "A referência deve existir e ter ingestão e Modbus concluídos "
                "na versão atual. Não alterar versões na base para contornar."
            )
        check(0 < reference["packet_count"] <= MAX_FIXTURE_PACKETS,
              "A referência excede o limite de 1000 pacotes ou está vazia")
        counts = connection.execute(
            """SELECT
                 (SELECT COUNT(*) FROM packet_summaries WHERE analysis_id = %s)
                     AS summaries,
                 (SELECT COUNT(*) FROM packet_details WHERE analysis_id = %s)
                     AS details""",
            (source_analysis_id, source_analysis_id),
        ).fetchone()
        check(counts["summaries"] == counts["details"] == reference["packet_count"] == 15,
              "Este teste exige a fixture FC23 de 15 pacotes, com detalhes completos")

        reference_ingestion = ingestion_snapshot(connection, source_analysis_id)
        reference_module = module_state(connection, source_analysis_id)
        expected = results(connection, source_analysis_id)
        verify_fc23_fixture(expected)
        print("Referência sintética FC23: OK — 15 pacotes, 3 operações e frame 11")

        try:
            # Criar uma cópia temporária limitada dos dados já persistidos.
            # Não abrir nem copiar o ficheiro PCAP e não chamar ingest().
            with connection.transaction():
                connection.execute(
                    """
                    INSERT INTO analyses (
                        analysis_id, capture_id, status, schema_version,
                        detail_coverage, packet_count, tshark_version,
                        analysis_config, start_timestamp, end_timestamp,
                        completed_at, attempt_count
                    )
                    SELECT %s, capture_id, 'completed', schema_version,
                           detail_coverage, packet_count, tshark_version,
                           analysis_config, start_timestamp, end_timestamp,
                           clock_timestamp(), 7
                    FROM analyses WHERE analysis_id = %s
                    """,
                    (test_id, source_analysis_id),
                )
                names = ', '.join(SUMMARY_FIELDS)
                connection.execute(
                    f"""INSERT INTO packet_summaries (analysis_id, {names})
                        SELECT %s, {names} FROM packet_summaries
                        WHERE analysis_id = %s""",
                    (test_id, source_analysis_id),
                )
                connection.execute(
                    """INSERT INTO packet_details (
                            analysis_id, packet_number, detail_type, extracted_fields
                        )
                        SELECT %s, packet_number, detail_type, extracted_fields
                        FROM packet_details WHERE analysis_id = %s""",
                    (test_id, source_analysis_id),
                )
                connection.execute(
                    """INSERT INTO analysis_modules (
                            analysis_id, module_name, module_version, status,
                            attempt_count, execution_cycle_id, cycle_attempt_count,
                            next_attempt_at
                        ) VALUES (%s, 'modbus', %s, 'queued', 20, %s, 0,
                                  clock_timestamp())""",
                    (test_id, worker.MODBUS_MODULE_VERSION, cycle_id),
                )
            created = True
            print(f"Análise temporária: {test_id}")
            original_ingestion = ingestion_snapshot(connection, test_id)
            check(results(connection, test_id) == {"operations": [], "unmatched": []},
                  "A cópia temporária já contém resultados Modbus")

            consumer = ModuleQueueConsumer(
                module_version=worker.MODBUS_MODULE_VERSION,
                max_cycle_attempts=3, retry_delay_seconds=0,
            )
            # wraps executa o cálculo real; apenas conta invocações.
            with patch.object(worker, "MODULE_QUEUE_CONSUMER", consumer), \
                 patch.object(worker, "MODULE_MAX_ATTEMPTS", 3), \
                 patch.object(worker, "compute_modbus", wraps=worker.compute_modbus) as compute, \
                 patch.object(worker, "claim_job", forbidden), \
                 patch.object(worker, "extract", forbidden), \
                 patch.object(worker, "ingest", forbidden):

                def consume():
                    return worker.process_module_queue(connection, analysis_ids=[test_id])

                check(consume() is True, "O módulo elegível não foi consumido")
                first = module_state(connection, test_id)
                check(first["status"] == "completed"
                      and first["attempt_count"] == 21
                      and first["cycle_attempt_count"] == 1
                      and first["execution_cycle_id"] == cycle_id
                      and first["lease_expires_at"] is None
                      and compute.call_count == 1,
                      "Primeira execução: estado, contadores ou ciclo incorretos")
                actual = results(connection, test_id)
                verify_fc23_fixture(actual)
                check(actual == expected, "O cálculo real difere dos resultados da referência")
                check(ingestion_snapshot(connection, test_id) == original_ingestion,
                      "A primeira execução alterou a ingestão ou os pacotes")
                print("Cálculo Modbus real: OK — resultados equivalentes à referência")
                print("Primeiro consumo: OK — ciclo original, histórico 21 e tentativa de ciclo 1")

                check(consume() is False and compute.call_count == 1,
                      "Um módulo concluído voltou a executar")
                check(module_state(connection, test_id) == first,
                      "A passagem sem trabalho alterou o módulo")
                print("Módulo concluído: OK — não repetido")

                # Injeção de estado, NÃO uma interrupção real: simular que
                # começou uma segunda tentativa e o processo abandonou a lease.
                connection.execute(
                    """UPDATE analysis_modules
                       SET status = 'processing', attempt_count = attempt_count + 1,
                           cycle_attempt_count = cycle_attempt_count + 1,
                           run_token = %s, worker_id = 'real-modbus-validation-expired',
                           completed_at = NULL,
                           heartbeat_at = clock_timestamp() - interval '120 seconds',
                           lease_expires_at = clock_timestamp() - interval '60 seconds',
                           next_attempt_at = NULL
                       WHERE analysis_id = %s AND module_name = 'modbus'""",
                    (uuid4(), test_id),
                )
                check(consume() is True, "O módulo expirado não foi recuperado e consumido")
                recovered = module_state(connection, test_id)
                check(recovered["status"] == "completed"
                      and recovered["attempt_count"] == 23
                      and recovered["cycle_attempt_count"] == 3
                      and recovered["execution_cycle_id"] == cycle_id
                      and recovered["lease_expires_at"] is None
                      and compute.call_count == 2,
                      "Recuperação: estado, contadores ou ciclo incorretos")
                check(results(connection, test_id) == expected,
                      "O recálculo real produziu resultados diferentes")
                print("Expiração injetada e recálculo real: OK — mesmo ciclo, histórico 23/ciclo 3")

                # No limite, uma lease expirada deve ficar failed sem novo cálculo.
                connection.execute(
                    """UPDATE analysis_modules
                       SET status = 'processing', completed_at = NULL,
                           run_token = %s, worker_id = 'real-modbus-validation-limit',
                           heartbeat_at = clock_timestamp() - interval '120 seconds',
                           lease_expires_at = clock_timestamp() - interval '60 seconds'
                       WHERE analysis_id = %s AND module_name = 'modbus'""",
                    (uuid4(), test_id),
                )
                check(consume() is True, "A recuperação no limite não sinalizou trabalho")
                failed = module_state(connection, test_id)
                check(failed["status"] == "failed"
                      and failed["attempt_count"] == 23
                      and failed["cycle_attempt_count"] == 3
                      and failed["execution_cycle_id"] == cycle_id
                      and failed["run_token"] is None
                      and failed["worker_id"] is None
                      and failed["lease_expires_at"] is None
                      and failed["next_attempt_at"] is None
                      and compute.call_count == 2,
                      "O limite do ciclo não foi respeitado")
                check(results(connection, test_id) == expected,
                      "A recuperação no limite alterou resultados confirmados")
                check(consume() is False and compute.call_count == 2,
                      "O módulo failed voltou a executar")
                check(module_state(connection, test_id) == failed,
                      "O estado terminal foi alterado")
                print("Limite do ciclo: OK — failed, sem novo cálculo e resultados anteriores intactos")

                check(ingestion_snapshot(connection, test_id) == original_ingestion,
                      "O teste alterou a ingestão, os resumos ou os detalhes")
                print("Ingestão: OK — tentativa 7, 15 resumos e 15 detalhes preservados")
                print("TShark e ingestão: OK — não chamados pelo consumidor")

            check(ingestion_snapshot(connection, source_analysis_id) == reference_ingestion
                  and module_state(connection, source_analysis_id) == reference_module
                  and results(connection, source_analysis_id) == expected,
                  "A análise de referência foi alterada durante o teste")
            print("Análise de referência: OK — dados, módulo e resultados preservados")

        finally:
            if created:
                deleted = connection.execute(
                    """DELETE FROM analyses
                       WHERE analysis_id = %s AND capture_id = %s""",
                    (test_id, reference["capture_id"]),
                )
                check(deleted.rowcount == 1, "Limpeza da análise temporária não confirmada")
                print("Análise temporária removida.")

    print("Validação do consumidor com cálculo Modbus real concluída.")
    print("Expiração simulada por SQL; não foi interrompido qualquer processo.")
    print("Concorrência, morte real e ciclo global com filas reais continuam por validar.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Validar cálculo real numa cópia temporária da fixture FC23 de 15 pacotes. "
            "Executar com os workers parados. Não executa TShark."
        )
    )
    parser.add_argument("source_analysis_id", type=UUID)
    args = parser.parse_args()
    validate(args.source_analysis_id)
