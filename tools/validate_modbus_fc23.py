import argparse
from decimal import Decimal
import json
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import urlopen
from uuid import UUID


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def get(base_url, path, analysis_id, **parameters):
    query = urlencode({
        "analysis_ids": str(analysis_id),
        **parameters,
    })

    try:
        with urlopen(
            f"{base_url.rstrip('/')}{path}?{query}",
            timeout=30,
        ) as response:
            return json.load(response)

    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")

        raise RuntimeError(
            f"HTTP {exc.code} em {path}: {body}"
        ) from exc


def get_all_items(base_url, path, analysis_id, **filters):
    items = []
    offset = 0
    seen_offsets = set()

    while True:
        check(
            offset not in seen_offsets,
            f"Offset repetido em {path}",
        )
        seen_offsets.add(offset)

        page = get(
            base_url,
            path,
            analysis_id,
            limit=2,
            offset=offset,
            **filters,
        )

        items.extend(page["items"])

        if not page["has_more"]:
            check(
                page["next_offset"] is None,
                f"Offset final inesperado em {path}",
            )
            return items

        next_offset = page["next_offset"]

        check(
            type(next_offset) is int and next_offset > offset,
            f"Próximo offset inválido em {path}",
        )

        offset = next_offset


def validate(base_url, analysis_id):
    # Resumo
    summary = get(base_url, "/modbus/summary", analysis_id)

    expected = {
        "modbus_packet_count": 6,
        "supported_requests": 3,
        "supported_read_requests": 0,
        "supported_write_requests": 0,
        "read_write_requests": 3,
        "normal_responses": 1,
        "exception_responses": 1,
        "ambiguous_operations": 1,
        "requests_without_correlated_response": 0,
        "unmatched_or_unsupported_frames": 1,
    }

    for field, value in expected.items():
        actual = summary["totals"].get(field)

        check(
            actual == value,
            f"{field}: esperado {value}, obtido {actual}",
        )

    check(
        23 in summary["coverage"]["supported_function_codes"],
        "A cobertura não inclui FC23",
    )

    print("Resumo e cobertura: OK")

    # Operações e paginação
    items = get_all_items(
        base_url,
        "/modbus/operations",
        analysis_id,
    )

    check(len(items) == 3, "Esperadas três operações")

    operations = {
        item["transaction_id"]: item
        for item in items
    }

    check(
        len(operations) == 3
        and set(operations) == {500, 501, 502},
        "Transaction IDs inesperados ou repetidos",
    )

    check(
        [item["request_packet_number"] for item in items]
        == [4, 7, 10],
        "Ordem ou paginação incorreta",
    )

    print("Paginação: OK")

    # Intervalos e valores solicitados
    unrelated_fields = (
        "start_address",
        "quantity",
        "quantity_unit",
        "bit_values",
        "register_values",
        "requested_value_raw",
        "echoed_value_raw",
        "requested_bit_values",
        "requested_register_values",
        "echoed_start_address",
        "echoed_quantity",
        "requested_and_mask",
        "requested_or_mask",
        "echoed_mask_address",
        "echoed_and_mask",
        "echoed_or_mask",
    )

    for tid, operation in operations.items():
        check(
            operation["analysis_id"] == str(analysis_id),
            f"TID {tid}: análise incorreta",
        )

        check(
            operation["function_code"] == 23
            and operation["operation_category"] == "read_write",
            f"TID {tid}: função ou categoria incorreta",
        )

        check(
            operation["read_start_address"] == 100
            and operation["read_quantity"] == 3,
            f"TID {tid}: intervalo de leitura incorreto",
        )

        check(
            operation["write_start_address"] == 200
            and operation["write_quantity"] == 2,
            f"TID {tid}: intervalo de escrita incorreto",
        )

        check(
            operation["requested_write_register_values"]
            == [11, 65535],
            f"TID {tid}: valores solicitados incorretos",
        )

        for field in unrelated_fields:
            check(
                operation[field] is None,
                f"TID {tid}: campo indevido preenchido: {field}",
            )

    print("Intervalos separados e valores solicitados: OK")

    # Resposta normal
    normal = operations[500]

    check(
        normal["request_packet_number"] == 4
        and normal["response_packet_number"] == 5,
        "TID 500: frames incorretos",
    )

    check(
        normal["outcome"] == "normal_response"
        and normal["exception_code"] is None,
        "TID 500: resultado incorreto",
    )

    check(
        normal["returned_read_register_values"] == [10, 20, 30],
        "TID 500: valores lidos incorretos",
    )

    check(
        Decimal(normal["response_time_seconds"]) == Decimal("0.001"),
        "TID 500: tempo incorreto",
    )

    print("Resposta normal e valores lidos: OK")

    # Exceção
    exception = operations[501]

    check(
        exception["request_packet_number"] == 7
        and exception["response_packet_number"] == 8,
        "TID 501: frames incorretos",
    )

    check(
        exception["outcome"] == "exception_response"
        and exception["exception_code"] == 2,
        "TID 501: exceção incorreta",
    )

    check(
        exception["returned_read_register_values"] is None,
        "TID 501: valores de leitura inventados",
    )

    check(
        Decimal(exception["response_time_seconds"])
        == Decimal("0.001"),
        "TID 501: tempo incorreto",
    )

    check(
        exception["correlation_method"] in (
            "unique_exception_transaction_match",
            "tshark_request_frame_validated",
        ),
        "TID 501: método de correlação desconhecido",
    )

    print("Resposta de exceção: OK")

    # Resposta inconsistente
    invalid = operations[502]

    check(
        invalid["outcome"] == "ambiguous",
        "TID 502: resposta incompatível aceite",
    )

    for field in (
        "response_packet_number",
        "response_timestamp",
        "response_time_seconds",
        "returned_read_register_values",
        "correlation_method",
    ):
        check(
            invalid[field] is None,
            f"TID 502: campo validado indevidamente: {field}",
        )

    check(
        any(
            "Byte Count" in warning
            for warning in invalid["warnings"]
        ),
        "TID 502: aviso de Byte Count ausente",
    )

    print("Rejeição da resposta incompatível: OK")

    # Filtros
    filtered = get_all_items(
        base_url,
        "/modbus/operations",
        analysis_id,
        function_code=23,
    )

    check(
        len(filtered) == 3,
        "Filtro da função 23 incorreto",
    )

    for outcome, expected_ids in (
        ("normal_response", {500}),
        ("exception_response", {501}),
        ("ambiguous", {502}),
        ("no_response_observed", set()),
    ):
        filtered = get_all_items(
            base_url,
            "/modbus/operations",
            analysis_id,
            function_code=23,
            outcome=outcome,
        )

        check(
            {item["transaction_id"] for item in filtered}
            == expected_ids
            and len(filtered) == len(expected_ids),
            f"Filtro de resultado incorreto: {outcome}",
        )

    print("Filtros: OK")

    # Evidências
    unmatched = get_all_items(
        base_url,
        "/modbus/unmatched",
        analysis_id,
    )

    check(
        len(unmatched) == 1
        and unmatched[0]["packet_number"] == 11,
        "Esperado apenas o frame 11 na investigação",
    )

    print("Evidências: OK — apenas o frame 11")
    print("Validação da captura FC23 concluída.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Validar os resultados da captura "
            "modbus_fc23_validation.pcap."
        )
    )

    parser.add_argument("analysis_id", type=UUID)

    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8001",
    )

    args = parser.parse_args()

    validate(args.base_url, args.analysis_id)
