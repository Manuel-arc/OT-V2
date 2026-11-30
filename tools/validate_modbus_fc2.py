from decimal import Decimal
import json
from urllib.parse import urlencode
from urllib.request import urlopen


BASE_URL = "http://127.0.0.1:8001"

ANALYSIS_ID = "9321ba20-091e-43fb-bec7-6f6a388c847a"


def get(path, **parameters):
    query = urlencode({
        "analysis_ids": ANALYSIS_ID,
        **parameters,
    })

    with urlopen(
        f"{BASE_URL}{path}?{query}",
        timeout=30,
    ) as response:
        return json.load(response)


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


# 1. Resumo
summary = get("/modbus/summary")
totals = summary["totals"]

expected_totals = {
    "modbus_packet_count": 6,
    "supported_read_requests": 3,
    "bit_read_requests": 3,
    "register_read_requests": 0,
    "normal_responses": 1,
    "exception_responses": 1,
    "requests_without_correlated_response": 0,
    "ambiguous_operations": 1,
    "unmatched_or_unsupported_frames": 1,
}

for field, expected in expected_totals.items():
    check(
        totals.get(field) == expected,
        f"{field}: esperado {expected}, obtido {totals.get(field)}",
    )

print("Resumo: OK")


# 2. Operações
page = get(
    "/modbus/operations",
    function_code=2,
    limit=100,
)

check(not page["has_more"], "Existem operações adicionais inesperadas")
check(len(page["items"]) == 3, "Esperadas três operações")

operations = {
    item["transaction_id"]: item
    for item in page["items"]
}

check(
    set(operations) == {100, 101, 102},
    "Transaction IDs inesperados",
)


# Caso normal
normal = operations[100]

check(normal["request_packet_number"] == 4, "Pedido normal incorreto")
check(normal["response_packet_number"] == 5, "Resposta normal incorreta")
check(normal["outcome"] == "normal_response", "Resultado normal incorreto")
check(normal["start_address"] == 20, "Endereço inicial incorreto")
check(normal["quantity"] == 10, "Quantidade incorreta")
check(normal["quantity_unit"] == "bits", "Unidade incorreta")

check(
    normal["bit_values"] == [True, False] * 5,
    "Estados dos bits ou ordem incorretos",
)

check(
    Decimal(normal["response_time_seconds"]) == Decimal("0.001"),
    "Tempo de resposta normal incorreto",
)

check(
    normal["register_values"] is None,
    "Uma leitura de bits não deve ter valores de registos",
)

print("Leitura normal e exclusão de preenchimento: OK")


# Caso de exceção
exception = operations[101]

check(exception["request_packet_number"] == 7, "Pedido da exceção incorreto")
check(exception["response_packet_number"] == 8, "Resposta de exceção incorreta")
check(
    exception["outcome"] == "exception_response",
    "A exceção não foi reconhecida",
)
check(exception["exception_code"] == 2, "Código de exceção incorreto")
check(exception["bit_values"] is None, "Exceção com estados inventados")
check(exception["register_values"] is None, "Exceção com valores inventados")

check(
    exception["correlation_method"]
    == "unique_exception_transaction_match",
    "Método de correlação incorreto",
)

check(
    Decimal(exception["response_time_seconds"]) == Decimal("0.001"),
    "Tempo da exceção incorreto",
)

print("Resposta de exceção e correlação alternativa: OK")


# Caso inconsistente
invalid = operations[102]

check(invalid["outcome"] == "ambiguous", "Resposta inválida aceite")
check(invalid["response_packet_number"] is None, "Resposta inválida associada")
check(invalid["response_time_seconds"] is None, "Latência inválida atribuída")
check(invalid["bit_values"] is None, "Valores inválidos apresentados")

check(
    any("Byte Count" in warning for warning in invalid["warnings"]),
    "Falta o aviso de Byte Count",
)

print("Rejeição da resposta inconsistente: OK")


# 3. Evidências não associadas
unmatched = get("/modbus/unmatched", limit=100)

check(not unmatched["has_more"], "Existem mais diagnósticos inesperados")

frames = {
    item["packet_number"]
    for item in unmatched["items"]
}

check(
    frames == {11},
    f"Frames de investigação inesperados: {frames}",
)

print("Evidências: OK — apenas o frame 11")
print("Validação da captura sintética FC2 concluída.")
