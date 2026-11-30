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


def validate(base_url, analysis_id):
    # --------------------------------------------------------
    # Resumo
    # --------------------------------------------------------

    summary = get(
        base_url,
        "/modbus/summary",
        analysis_id,
    )

    expected_totals = {
        "modbus_packet_count": 16,
        "supported_requests": 7,
        "supported_read_requests": 0,
        "single_write_requests": 7,
        "single_coil_write_requests": 4,
        "single_register_write_requests": 3,
        "normal_responses": 3,
        "exception_responses": 2,
        "requests_without_correlated_response": 0,
        "ambiguous_operations": 2,
        "unmatched_or_unsupported_frames": 4,
    }

    for field, expected in expected_totals.items():
        actual = summary["totals"].get(field)

        check(
            actual == expected,
            f"{field}: esperado {expected}, obtido {actual}",
        )

    print("Resumo: OK")

    # --------------------------------------------------------
    # Operações
    # --------------------------------------------------------

    page = get(
        base_url,
        "/modbus/operations",
        analysis_id,
        limit=100,
    )

    check(not page["has_more"], "Operações adicionais inesperadas")
    check(len(page["items"]) == 7, "Esperadas sete operações")

    operations = {
        operation["transaction_id"]: operation
        for operation in page["items"]
    }

    check(
        set(operations) == set(range(100, 107)),
        "Transaction IDs inesperados ou repetidos",
    )

    # Normal: TID, função, pedido, resposta, endereço, valor.
    normal_cases = [
        (100, 5, 4, 5, 10, 65280),
        (101, 5, 7, 8, 11, 0),
        (102, 6, 10, 11, 20, 65535),
    ]

    for tid, function, request, response, address, value in normal_cases:
        operation = operations[tid]

        check(operation["function_code"] == function, f"TID {tid}: função")
        check(
            operation["request_packet_number"] == request,
            f"TID {tid}: frame do pedido",
        )
        check(
            operation["response_packet_number"] == response,
            f"TID {tid}: frame da resposta",
        )
        check(
            operation["start_address"] == address,
            f"TID {tid}: endereço",
        )
        check(operation["quantity"] == 1, f"TID {tid}: quantidade")
        check(
            operation["outcome"] == "normal_response",
            f"TID {tid}: resultado",
        )
        check(
            operation["requested_value_raw"] == value,
            f"TID {tid}: valor solicitado",
        )
        check(
            operation["echoed_value_raw"] == value,
            f"TID {tid}: valor ecoado",
        )
        check(
            Decimal(operation["response_time_seconds"]) == Decimal("0.001"),
            f"TID {tid}: latência",
        )

    check(
        operations[100]["requested_coil_state"] is True
        and operations[100]["echoed_coil_state"] is True,
        "TID 100: estado ON incorreto",
    )

    check(
        operations[101]["requested_coil_state"] is False
        and operations[101]["echoed_coil_state"] is False,
        "TID 101: estado OFF incorreto",
    )

    print("Escritas ON, OFF e UINT16 máximo: OK")

    # Exceções.
    for tid, request, response, requested_value in (
        (103, 13, 14, 65280),
        (104, 16, 17, 11),
    ):
        operation = operations[tid]

        check(
            operation["request_packet_number"] == request
            and operation["response_packet_number"] == response,
            f"TID {tid}: associação da exceção",
        )
        check(
            operation["outcome"] == "exception_response",
            f"TID {tid}: exceção não reconhecida",
        )
        check(operation["exception_code"] == 2, f"TID {tid}: código")
        check(
            operation["requested_value_raw"] == requested_value,
            f"TID {tid}: valor solicitado perdido",
        )
        check(
            operation["echoed_value_raw"] is None,
            f"TID {tid}: eco inventado",
        )
        check(
            Decimal(operation["response_time_seconds"]) == Decimal("0.001"),
            f"TID {tid}: latência da exceção",
        )

    print("Exceções FC5 e FC6: OK")

    # Ecos inconsistentes.
    for tid, warning_fragment, requested_value in (
        (105, "Endereço ecoado", 11),
        (106, "Valor ecoado", 65280),
    ):
        operation = operations[tid]

        check(
            operation["outcome"] == "ambiguous",
            f"TID {tid}: eco incompatível aceite",
        )
        check(
            operation["requested_value_raw"] == requested_value,
            f"TID {tid}: valor solicitado perdido",
        )
        check(
            operation["response_packet_number"] is None
            and operation["response_time_seconds"] is None
            and operation["echoed_value_raw"] is None,
            f"TID {tid}: resposta rejeitada recebeu dados validados",
        )
        check(
            any(
                warning_fragment in warning
                for warning in operation["warnings"]
            ),
            f"TID {tid}: aviso esperado ausente",
        )

    print("Rejeição de ecos incompatíveis: OK")

    # Escritas não devem preencher resultados de leitura.
    for operation in operations.values():
        check(
            operation["register_values"] is None
            and operation["bit_values"] is None,
            "Escrita com valores guardados nos campos de leitura",
        )

    # --------------------------------------------------------
    # Mensagens para investigação
    # --------------------------------------------------------

    unmatched = get(
        base_url,
        "/modbus/unmatched",
        analysis_id,
        limit=100,
    )

    check(not unmatched["has_more"], "Diagnósticos adicionais inesperados")

    frames = {
        item["packet_number"]
        for item in unmatched["items"]
    }

    check(
        len(unmatched["items"]) == 4
        and frames == {20, 23, 25, 26},
        f"Frames de investigação inesperados: {frames}",
    )

    print("Evidências e valor FC5 inválido: OK")
    print("Validação da captura de escritas concluída.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument("analysis_id", type=UUID)

    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8001",
    )

    args = parser.parse_args()

    validate(args.base_url, args.analysis_id)
