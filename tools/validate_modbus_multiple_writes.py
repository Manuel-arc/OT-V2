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
    """
    Usar páginas pequenas para testar também a paginação.
    """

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

        items.extend(page["items"])

        if not page["has_more"]:
            check(
                page["next_offset"] is None,
                f"Cursor final inesperado em {path}",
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
    # 1. Resumo
    # --------------------------------------------------------

    summary = get(
        base_url,
        "/modbus/summary",
        analysis_id,
    )

    expected_totals = {
        "modbus_packet_count": 12,
        "supported_requests": 6,
        "supported_read_requests": 0,
        "supported_write_requests": 6,
        "single_write_requests": 0,
        "multiple_write_requests": 6,
        "multiple_coil_write_requests": 3,
        "multiple_register_write_requests": 3,
        "normal_responses": 2,
        "exception_responses": 2,
        "requests_without_correlated_response": 0,
        "ambiguous_operations": 2,
        "unmatched_or_unsupported_frames": 2,
    }

    for field, expected in expected_totals.items():
        actual = summary["totals"].get(field)

        check(
            actual == expected,
            f"{field}: esperado {expected}, obtido {actual}",
        )

    supported = summary["coverage"]["supported_function_codes"]

    check(
        {15, 16}.issubset(set(supported)),
        "A cobertura não inclui as funções 15 e 16",
    )

    print("Resumo e cobertura: OK")

    # --------------------------------------------------------
    # 2. Operações e paginação
    # --------------------------------------------------------

    items = get_all_items(
        base_url,
        "/modbus/operations",
        analysis_id,
    )

    check(len(items) == 6, "Esperadas seis operações")

    operations = {
        item["transaction_id"]: item
        for item in items
    }

    check(
        len(operations) == 6
        and set(operations) == set(range(300, 306)),
        "Transaction IDs inesperados ou repetidos",
    )

    check(
        [item["request_packet_number"] for item in items]
        == [4, 7, 10, 13, 16, 19],
        "Ordem ou paginação das operações incorreta",
    )

    print("Paginação: OK — seis operações sem repetições")

    # --------------------------------------------------------
    # 3. Valores solicitados, em todos os resultados
    # --------------------------------------------------------

    for tid, operation in operations.items():
        coil_write = tid in (300, 302, 304)

        expected_function = 15 if coil_write else 16
        expected_address = 20 if coil_write else 100
        expected_quantity = 10 if coil_write else 3

        check(
            operation["function_code"] == expected_function,
            f"TID {tid}: função incorreta",
        )

        check(
            operation["operation_category"] == "write",
            f"TID {tid}: categoria incorreta",
        )

        check(
            operation["start_address"] == expected_address,
            f"TID {tid}: endereço solicitado incorreto",
        )

        check(
            operation["quantity"] == expected_quantity,
            f"TID {tid}: quantidade solicitada incorreta",
        )

        check(
            operation["quantity_unit"]
            == ("bits" if coil_write else "registers"),
            f"TID {tid}: unidade incorreta",
        )

        if coil_write:
            states = operation["requested_bit_values"]

            check(
                states == [True, False] * 5
                and all(type(value) is bool for value in states),
                f"TID {tid}: estados dos coils incorretos",
            )

            check(
                operation["requested_register_values"] is None,
                f"TID {tid}: registos inesperados",
            )

        else:
            check(
                operation["requested_register_values"]
                == [0, 11, 65535],
                f"TID {tid}: valores dos registos incorretos",
            )

            check(
                operation["requested_bit_values"] is None,
                f"TID {tid}: estados de coils inesperados",
            )

        # Escritas múltiplas não utilizam campos de leitura
        # ou os valores escalares de FC5/FC6.
        for field in (
            "bit_values",
            "register_values",
            "requested_value_raw",
            "echoed_value_raw",
        ):
            check(
                operation[field] is None,
                f"TID {tid}: campo indevido preenchido: {field}",
            )

    print("Valores solicitados e separação dos campos: OK")

    # --------------------------------------------------------
    # 4. Respostas normais
    # --------------------------------------------------------

    for tid, request_frame, response_frame in (
        (300, 4, 5),
        (301, 7, 8),
    ):
        operation = operations[tid]

        check(
            operation["request_packet_number"] == request_frame
            and operation["response_packet_number"] == response_frame,
            f"TID {tid}: frames incorretos",
        )

        check(
            operation["outcome"] == "normal_response",
            f"TID {tid}: resultado incorreto",
        )

        check(
            operation["echoed_start_address"]
            == operation["start_address"],
            f"TID {tid}: endereço ecoado incorreto",
        )

        check(
            operation["echoed_quantity"] == operation["quantity"],
            f"TID {tid}: quantidade ecoada incorreta",
        )

        check(
            operation["exception_code"] is None,
            f"TID {tid}: exceção inesperada",
        )

        check(
            Decimal(operation["response_time_seconds"])
            == Decimal("0.001"),
            f"TID {tid}: latência incorreta",
        )

    print("Respostas normais e ecos: OK")

    # --------------------------------------------------------
    # 5. Respostas de exceção
    # --------------------------------------------------------

    for tid, request_frame, response_frame in (
        (302, 10, 11),
        (303, 13, 14),
    ):
        operation = operations[tid]

        check(
            operation["request_packet_number"] == request_frame
            and operation["response_packet_number"] == response_frame,
            f"TID {tid}: frames da exceção incorretos",
        )

        check(
            operation["outcome"] == "exception_response"
            and operation["exception_code"] == 2,
            f"TID {tid}: exceção incorreta",
        )

        check(
            operation["echoed_start_address"] is None
            and operation["echoed_quantity"] is None,
            f"TID {tid}: eco inventado numa exceção",
        )

        check(
            Decimal(operation["response_time_seconds"])
            == Decimal("0.001"),
            f"TID {tid}: latência da exceção incorreta",
        )

    print("Exceções e preservação dos pedidos: OK")

    # --------------------------------------------------------
    # 6. Ecos inconsistentes
    # --------------------------------------------------------

    for tid, warning_fragment in (
        (304, "Endereço ecoado"),
        (305, "Quantidade ecoada"),
    ):
        operation = operations[tid]

        check(
            operation["outcome"] == "ambiguous",
            f"TID {tid}: resposta inconsistente aceite",
        )

        for field in (
            "response_packet_number",
            "response_timestamp",
            "response_time_seconds",
            "echoed_start_address",
            "echoed_quantity",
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

    print("Rejeição de ecos inconsistentes: OK")

    # --------------------------------------------------------
    # 7. Filtros
    # --------------------------------------------------------

    for function_code, expected_ids in (
        (15, {300, 302, 304}),
        (16, {301, 303, 305}),
    ):
        filtered = get_all_items(
            base_url,
            "/modbus/operations",
            analysis_id,
            function_code=function_code,
        )

        check(
            len(filtered) == 3
            and {
                item["transaction_id"]
                for item in filtered
            } == expected_ids,
            f"Filtro da função {function_code} incorreto",
        )

    print("Filtros por função: OK")

    # --------------------------------------------------------
    # 8. Evidências não associadas
    # --------------------------------------------------------

    unmatched = get_all_items(
        base_url,
        "/modbus/unmatched",
        analysis_id,
    )

    check(
        len(unmatched) == 2
        and {
            item["packet_number"] for item in unmatched
        } == {17, 20},
        "Frames de investigação incorretos",
    )

    print("Evidências: OK — frames 17 e 20")
    print("Validação das funções 15/16 concluída.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Validar os resultados da captura "
            "modbus_multiple_writes_validation.pcap."
        )
    )

    parser.add_argument("analysis_id", type=UUID)

    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8001",
    )

    args = parser.parse_args()

    validate(args.base_url, args.analysis_id)
