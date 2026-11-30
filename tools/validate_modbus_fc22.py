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

    url = f"{base_url.rstrip('/')}{path}?{query}"

    try:
        with urlopen(url, timeout=30) as response:
            return json.load(response)

    except HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")

        raise RuntimeError(
            f"HTTP {exc.code} em {path}: {body}"
        ) from exc


def get_all_items(base_url, path, analysis_id, **filters):
    """Percorrer páginas pequenas para validar a paginação."""

    items = []
    offset = 0
    seen_offsets = set()

    while True:
        check(
            offset not in seen_offsets,
            f"Offset repetido em {path}: {offset}",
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

        check(
            isinstance(page.get("items"), list),
            f"Lista de resultados inválida em {path}",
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
    # --------------------------------------------------------
    # Resumo e cobertura
    # --------------------------------------------------------

    summary = get(
        base_url,
        "/modbus/summary",
        analysis_id,
    )

    expected_totals = {
        "modbus_packet_count": 10,
        "supported_requests": 5,
        "supported_read_requests": 0,
        "supported_write_requests": 5,
        "single_write_requests": 0,
        "multiple_write_requests": 0,
        "mask_write_requests": 5,
        "normal_responses": 1,
        "exception_responses": 1,
        "requests_without_correlated_response": 0,
        "ambiguous_operations": 3,
        "unmatched_or_unsupported_frames": 3,
    }

    for field, expected in expected_totals.items():
        actual = summary["totals"].get(field)

        check(
            actual == expected,
            f"{field}: esperado {expected}, obtido {actual}",
        )

    check(
        22 in summary["coverage"]["supported_function_codes"],
        "A cobertura não inclui a função 22",
    )

    print("Resumo e cobertura: OK")

    # --------------------------------------------------------
    # Operações e paginação
    # --------------------------------------------------------

    items = get_all_items(
        base_url,
        "/modbus/operations",
        analysis_id,
    )

    check(len(items) == 5, "Esperadas cinco operações")

    operations = {
        item["transaction_id"]: item
        for item in items
    }

    check(
        len(operations) == 5
        and set(operations) == {400, 401, 402, 403, 404},
        "Transaction IDs inesperados ou repetidos",
    )

    check(
        [item["request_packet_number"] for item in items]
        == [4, 7, 10, 13, 16],
        "Ordem ou paginação das operações incorreta",
    )

    print("Paginação: OK — cinco operações sem repetições")

    # --------------------------------------------------------
    # Dados solicitados e separação dos campos
    # --------------------------------------------------------

    unrelated_fields = (
        "bit_values",
        "register_values",
        "requested_value_raw",
        "echoed_value_raw",
        "requested_bit_values",
        "requested_register_values",
        "echoed_start_address",
        "echoed_quantity",
    )

    for tid, operation in operations.items():
        check(
            operation["analysis_id"] == str(analysis_id),
            f"TID {tid}: análise incorreta",
        )
        check(
            operation["function_code"] == 22,
            f"TID {tid}: função incorreta",
        )
        check(
            operation["function_name"] == "Mask Write Register",
            f"TID {tid}: nome da função incorreto",
        )
        check(
            operation["operation_category"] == "write",
            f"TID {tid}: categoria incorreta",
        )
        check(
            operation["start_address"] == 100
            and operation["quantity"] == 1
            and operation["quantity_unit"] == "registers",
            f"TID {tid}: endereço, quantidade ou unidade incorretos",
        )
        check(
            operation["requested_and_mask"] == 65280
            and operation["requested_or_mask"] == 85,
            f"TID {tid}: máscaras solicitadas incorretas",
        )

        for field in unrelated_fields:
            check(
                operation[field] is None,
                f"TID {tid}: campo de outra operação preenchido: {field}",
            )

    print("Máscaras solicitadas e separação dos campos: OK")

    # --------------------------------------------------------
    # Resposta normal
    # --------------------------------------------------------

    normal = operations[400]

    check(
        normal["request_packet_number"] == 4
        and normal["response_packet_number"] == 5,
        "TID 400: frames incorretos",
    )
    check(
        normal["outcome"] == "normal_response",
        "TID 400: resposta normal não reconhecida",
    )
    check(
        normal["echoed_mask_address"] == 100
        and normal["echoed_and_mask"] == 65280
        and normal["echoed_or_mask"] == 85,
        "TID 400: eco incorreto",
    )
    check(
        normal["exception_code"] is None,
        "TID 400: exceção inesperada",
    )
    check(
        Decimal(normal["response_time_seconds"]) == Decimal("0.001"),
        "TID 400: tempo de resposta incorreto",
    )
    check(
        normal["correlation_method"]
        == "tshark_request_frame_validated",
        "TID 400: método de correlação incorreto",
    )

    print("Resposta normal e eco das máscaras: OK")

    # --------------------------------------------------------
    # Resposta de exceção
    # --------------------------------------------------------

    exception = operations[401]

    check(
        exception["request_packet_number"] == 7
        and exception["response_packet_number"] == 8,
        "TID 401: frames da exceção incorretos",
    )
    check(
        exception["outcome"] == "exception_response"
        and exception["exception_code"] == 2,
        "TID 401: exceção incorreta",
    )
    check(
        Decimal(exception["response_time_seconds"])
        == Decimal("0.001"),
        "TID 401: tempo de resposta incorreto",
    )
    check(
        exception["correlation_method"] in (
            "unique_exception_transaction_match",
            "tshark_request_frame_validated",
        ),
        "TID 401: método de correlação desconhecido",
    )

    print("Resposta de exceção: OK")

    # --------------------------------------------------------
    # Ecos ausentes em exceções e associações rejeitadas
    # --------------------------------------------------------

    for tid in (401, 402, 403, 404):
        operation = operations[tid]

        check(
            all(
                operation[field] is None
                for field in (
                    "echoed_mask_address",
                    "echoed_and_mask",
                    "echoed_or_mask",
                )
            ),
            f"TID {tid}: eco guardado indevidamente",
        )

    # --------------------------------------------------------
    # Respostas inconsistentes
    # --------------------------------------------------------

    expected_warnings = {
        402: "Endereço ecoado",
        403: "Máscara AND ecoada",
        404: "Máscara OR ecoada",
    }

    for tid, warning_fragment in expected_warnings.items():
        operation = operations[tid]

        check(
            operation["outcome"] == "ambiguous",
            f"TID {tid}: resposta inconsistente aceite",
        )

        for field in (
            "response_packet_number",
            "response_timestamp",
            "response_time_seconds",
            "correlation_method",
        ):
            check(
                operation[field] is None,
                f"TID {tid}: campo validado indevidamente: {field}",
            )

        check(
            any(
                warning_fragment in warning
                for warning in operation["warnings"]
            ),
            f"TID {tid}: aviso esperado ausente",
        )

    print("Rejeição dos três ecos incompatíveis: OK")

    # --------------------------------------------------------
    # Filtros
    # --------------------------------------------------------

    filtered = get_all_items(
        base_url,
        "/modbus/operations",
        analysis_id,
        function_code=22,
    )

    check(
        len(filtered) == 5
        and {item["transaction_id"] for item in filtered}
        == set(operations),
        "Filtro da função 22 incorreto",
    )

    expected_by_outcome = {
        "normal_response": {400},
        "exception_response": {401},
        "ambiguous": {402, 403, 404},
        "no_response_observed": set(),
    }

    for outcome, expected_ids in expected_by_outcome.items():
        filtered = get_all_items(
            base_url,
            "/modbus/operations",
            analysis_id,
            function_code=22,
            outcome=outcome,
        )

        actual_ids = {
            item["transaction_id"]
            for item in filtered
        }

        check(
            actual_ids == expected_ids
            and len(filtered) == len(expected_ids),
            f"Filtro de resultado incorreto: {outcome}",
        )

    print("Filtros por função e resultado: OK")

    # --------------------------------------------------------
    # Evidências para investigação
    # --------------------------------------------------------

    unmatched = get_all_items(
        base_url,
        "/modbus/unmatched",
        analysis_id,
    )

    check(
        len(unmatched) == 3
        and {item["packet_number"] for item in unmatched}
        == {11, 14, 17},
        "Frames de investigação incorretos",
    )

    print("Evidências: OK — frames 11, 14 e 17")
    print("Validação da captura FC22 concluída.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Validar os resultados da captura "
            "modbus_fc22_validation.pcap."
        )
    )

    parser.add_argument("analysis_id", type=UUID)

    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8001",
    )

    args = parser.parse_args()

    validate(args.base_url, args.analysis_id)
