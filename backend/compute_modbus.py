import argparse
from collections import Counter, defaultdict
from decimal import Decimal
import os
from pathlib import Path
import time
from uuid import UUID, uuid4
from contextlib import nullcontext

from dotenv import load_dotenv
import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .module_runner import run_module


PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

MODULE_VERSION = "read-write-functions-1-6-15-16-22-23-v1"

SUPPORTED_FUNCTIONS = {1, 2, 3, 4, 5, 6, 15, 16, 22, 23}

REQUIRED_FIELDS = [
    "mbtcp.trans_id",
    "mbtcp.unit_id",
    "modbus.func_code",
    "modbus.exception",
    "modbus.exception_code",
    "modbus.reference_num",
    "modbus.word_cnt",
    "modbus.bit_cnt",
    "modbus.byte_cnt",
    "modbus.request_frame",
    "modbus.response_time",
    "modbus.regval_uint16",
    "modbus.bitnum",
    "modbus.bitval",
    "modbus.data",
    "modbus.and_mask",
    "modbus.or_mask",  
    "modbus.read_reference_num",
    "modbus.read_word_cnt",
    "modbus.write_reference_num",
    "modbus.write_word_cnt",  
]


def connect():
    return psycopg.connect(
        host=os.getenv("PGHOST", "127.0.0.1"),
        port=int(os.getenv("PGPORT", "5432")),
        dbname=os.getenv("POSTGRES_DB", "ot_pcap"),
        user=os.getenv("POSTGRES_USER", "ot_app"),
        password=os.environ["POSTGRES_PASSWORD"],
        connect_timeout=5,
        row_factory=dict_row,
    )


def values(fields, name):
    result = fields.get(name, [])

    if not isinstance(result, list):
        raise ValueError(f"{name}: formato inválido")

    return result


def single(fields, name, required=False):
    occurrences = values(fields, name)

    if len(occurrences) > 1:
        raise ValueError(f"Múltiplas ocorrências de {name}")

    if not occurrences:
        if required:
            raise ValueError(f"Campo obrigatório ausente: {name}")
        return None

    return occurrences[0]


def as_int(fields, name, required=False):
    value = single(fields, name, required)
    return int(value) if value is not None else None


def as_bool(value):
    normalized = str(value).strip().lower()

    if normalized in ("true", "1"):
        return True

    if normalized in ("false", "0"):
        return False

    raise ValueError(f"Valor booleano inválido: {value!r}")

def parse_single_write_fields(fields, function_code):
    """
    Extrair endereço e valor de uma escrita simples.

    Não determina se a mensagem é pedido ou resposta.
    Essa identificação será feita na correlação.
    """

    if function_code not in (5, 6):
        raise ValueError("A função não é uma escrita simples")

    address = as_int(
        fields,
        "modbus.reference_num",
        required=True,
    )

    if not 0 <= address <= 65535:
        raise ValueError("Endereço de escrita inválido")

    if function_code == 5:
        raw_text = single(
            fields,
            "modbus.data",
            required=True,
        )

        # FT_BYTES pode ser apresentado como 0000 ou 00:00.
        normalized = raw_text.replace(":", "")

        if (
            len(normalized) != 4
            or any(
                character not in "0123456789abcdefABCDEF"
                for character in normalized
            )
        ):
            raise ValueError(
                "A função 5 exige exatamente dois bytes de valor"
            )

        raw_value = int(normalized, 16)

        if raw_value not in (0x0000, 0xFF00):
            raise ValueError(
                "Valor inválido para Write Single Coil: "
                f"0x{raw_value:04X}"
            )

    else:
        raw_value = as_int(
            fields,
            "modbus.regval_uint16",
            required=True,
        )

        if not 0 <= raw_value <= 65535:
            raise ValueError(
                "Valor de escrita fora do intervalo UINT16"
            )

    return {
        "start_address": address,
        "quantity": 1,
        "write_value_raw": raw_value,
    }


def validate_single_write_echo(request, response):
    """
    Comparar apenas endereço e valor ecoados.

    A validação de fluxo, endpoints, identificadores e tempo
    continuará a ser necessária na integração.
    """

    reasons = []

    if request["start_address"] != response["start_address"]:
        reasons.append(
            "Endereço ecoado diferente do endereço solicitado"
        )

    if request["write_value_raw"] != response["write_value_raw"]:
        reasons.append(
            "Valor ecoado diferente do valor solicitado"
        )

    return reasons

def parse_multiple_write_fields(fields, function_code):
    """
    Interpretar um pedido normal ou resposta normal de FC15/FC16.

    A presença de Byte Count distingue o formato de pedido.
    A correlação continuará a validar direção e identificadores.
    """

    if function_code not in (15, 16):
        raise ValueError("A função não é uma escrita múltipla")

    address = as_int(
        fields,
        "modbus.reference_num",
        required=True,
    )

    quantity_field = (
        "modbus.bit_cnt"
        if function_code == 15
        else "modbus.word_cnt"
    )

    other_quantity_field = (
        "modbus.word_cnt"
        if function_code == 15
        else "modbus.bit_cnt"
    )

    quantity = as_int(
        fields,
        quantity_field,
        required=True,
    )

    if as_int(fields, other_quantity_field) is not None:
        raise ValueError("Campo de quantidade inesperado")

    maximum = 1968 if function_code == 15 else 123

    if not 0 <= address <= 65535:
        raise ValueError("Endereço inicial inválido")

    if not 1 <= quantity <= maximum:
        raise ValueError("Quantidade inválida para a função")

    if address + quantity > 65536:
        raise ValueError("Intervalo de endereços inválido")

    byte_count = as_int(fields, "modbus.byte_cnt")

    result = {
        "start_address": address,
        "quantity": quantity,
        "requested_bit_values": None,
        "requested_register_values": None,
        "value_warnings": [],
    }

    # Resposta normal: apenas eco do endereço e quantidade.
    if byte_count is None:
        if any(
            values(fields, name)
            for name in (
                "modbus.bitnum",
                "modbus.bitval",
                "modbus.regval_uint16",
            )
        ):
            raise ValueError(
                "Resposta de escrita múltipla com valores inesperados"
            )

        result["message_shape"] = "response"
        return result

    # Pedido: quantidade, Byte Count e valores.
    expected_bytes = (
        (quantity + 7) // 8
        if function_code == 15
        else quantity * 2
    )

    if byte_count != expected_bytes:
        raise ValueError(
            "Byte Count incompatível com a quantidade solicitada"
        )

    result["message_shape"] = "request"

    if function_code == 16:
        if values(fields, "modbus.bitnum") or values(
            fields, "modbus.bitval"
        ):
            raise ValueError(
                "Pedido de registos com campos de bits inesperados"
            )

        registers = [
            int(value)
            for value in values(fields, "modbus.regval_uint16")
        ]

        if len(registers) != quantity:
            raise ValueError(
                "Quantidade de valores de registos incompatível"
            )

        if any(not 0 <= value <= 65535 for value in registers):
            raise ValueError("Valor de registo fora do intervalo UINT16")

        result["requested_register_values"] = registers
        return result

    if values(fields, "modbus.regval_uint16"):
        raise ValueError(
            "Pedido de coils com valores de registos inesperados"
        )

    numbers = [
        int(value)
        for value in values(fields, "modbus.bitnum")
    ]

    states = [
        as_bool(value)
        for value in values(fields, "modbus.bitval")
    ]

    if len(numbers) != len(states):
        raise ValueError(
            "Quantidades de endereços e estados dos bits diferem"
        )

    padded_quantity = expected_bytes * 8

    if len(states) not in (quantity, padded_quantity):
        raise ValueError(
            "Quantidade de estados dos bits incompatível"
        )

    expected_numbers = list(
        range(address, address + len(numbers))
    )

    if numbers != expected_numbers:
        raise ValueError(
            "Endereços dos bits não correspondem à sequência esperada"
        )

    if len(states) > quantity:
        if any(states[quantity:]):
            result["value_warnings"].append(
                "Foram observados bits de preenchimento não nulos"
            )

        result["value_warnings"].append(
            "Bits de preenchimento excluídos dos valores solicitados"
        )

    result["requested_bit_values"] = states[:quantity]

    return result


def validate_multiple_write_echo(request, response):
    """
    Comparar o endereço e a quantidade ecoados.

    Não substitui as validações de fluxo, endpoints,
    identificadores e tempo.
    """

    reasons = []

    if request["start_address"] != response["start_address"]:
        reasons.append(
            "Endereço ecoado diferente do endereço solicitado"
        )

    if request["quantity"] != response["quantity"]:
        reasons.append(
            "Quantidade ecoada diferente da quantidade solicitada"
        )

    return reasons

def parse_uint16_mask(fields, field_name):
    """
    Converter uma máscara extraída pelo TShark.

    Aceita hexadecimal com prefixo 0x ou representação decimal.
    Não interpreta uma string ambígua como hexadecimal sem prefixo.
    """

    raw_value = single(
        fields,
        field_name,
        required=True,
    )

    text = str(raw_value).strip()

    if text.lower().startswith("0x"):
        digits = text[2:]

        if (
            not digits
            or any(
                character not in "0123456789abcdefABCDEF"
                for character in digits
            )
        ):
            raise ValueError(
                f"Máscara hexadecimal inválida: {field_name}"
            )

        value = int(digits, 16)

    else:
        if not text or any(
            character not in "0123456789"
            for character in text
        ):
            raise ValueError(
                f"Máscara decimal inválida: {field_name}"
            )

        value = int(text, 10)

    if not 0 <= value <= 65535:
        raise ValueError(
            f"Máscara fora do intervalo UINT16: {field_name}"
        )

    return value


def parse_mask_write_fields(fields):
    """
    Interpretar os campos de um pedido ou resposta normal FC22.

    Não determina a direção nem calcula o valor final do registo.
    """

    address = as_int(
        fields,
        "modbus.reference_num",
        required=True,
    )

    if not 0 <= address <= 65535:
        raise ValueError("Endereço de Mask Write Register inválido")

    return {
        "start_address": address,
        "quantity": 1,
        "and_mask": parse_uint16_mask(
            fields,
            "modbus.and_mask",
        ),
        "or_mask": parse_uint16_mask(
            fields,
            "modbus.or_mask",
        ),
    }


def validate_mask_write_echo(request, response):
    """
    Comparar endereço e máscaras ecoados.

    Não substitui as validações de fluxo, endpoints,
    identificadores e tempo.
    """

    reasons = []

    if request["start_address"] != response["start_address"]:
        reasons.append(
            "Endereço ecoado diferente do endereço solicitado"
        )

    if request["and_mask"] != response["and_mask"]:
        reasons.append(
            "Máscara AND ecoada diferente da solicitada"
        )

    if request["or_mask"] != response["or_mask"]:
        reasons.append(
            "Máscara OR ecoada diferente da solicitada"
        )

    return reasons

def decode_raw_uint16_values(fields, expected_quantity):
    """
    Converter modbus.data numa lista de registos big-endian.

    Exige uma única ocorrência de dados e comprimento exato.
    """

    raw_value = single(
        fields,
        "modbus.data",
        required=True,
    )

    if not isinstance(raw_value, str):
        raise ValueError("Dados dos registos com formato inválido")

    # O TShark pode apresentar bytes com ou sem separador ':'.
    normalized = raw_value.strip().replace(":", "")

    expected_hex_length = expected_quantity * 4

    if (
        len(normalized) != expected_hex_length
        or any(
            character not in "0123456789abcdefABCDEF"
            for character in normalized
        )
    ):
        raise ValueError(
            "Dados dos registos inválidos ou com "
            "comprimento incompatível"
        )

    data = bytes.fromhex(normalized)

    return [
        int.from_bytes(
            data[position:position + 2],
            byteorder="big",
        )
        for position in range(0, len(data), 2)
    ]


def parse_read_write_request_fields(fields):
    """
    Interpretar os intervalos e valores de um pedido FC23.

    Não determina direção nem faz correlação.
    """

    read_address = as_int(
        fields,
        "modbus.read_reference_num",
        required=True,
    )
    read_quantity = as_int(
        fields,
        "modbus.read_word_cnt",
        required=True,
    )

    write_address = as_int(
        fields,
        "modbus.write_reference_num",
        required=True,
    )
    write_quantity = as_int(
        fields,
        "modbus.write_word_cnt",
        required=True,
    )

    byte_count = as_int(
        fields,
        "modbus.byte_cnt",
        required=True,
    )

    if not 0 <= read_address <= 65535:
        raise ValueError("Endereço inicial de leitura FC23 inválido")

    if not 0 <= write_address <= 65535:
        raise ValueError("Endereço inicial de escrita FC23 inválido")

    if not 1 <= read_quantity <= 125:
        raise ValueError("Quantidade de leitura FC23 inválida")

    if not 1 <= write_quantity <= 121:
        raise ValueError("Quantidade de escrita FC23 inválida")

    if read_address + read_quantity > 65536:
        raise ValueError("Intervalo de leitura FC23 inválido")

    if write_address + write_quantity > 65536:
        raise ValueError("Intervalo de escrita FC23 inválido")

    if byte_count != write_quantity * 2:
        raise ValueError(
            "Byte Count do pedido FC23 incompatível "
            "com a quantidade de escrita"
        )

    requested_values = decode_raw_uint16_values(
        fields,
        write_quantity,
    )

    return {
        # FC23 não utiliza um único intervalo genérico.
        "start_address": None,
        "quantity": None,

        "read_start_address": read_address,
        "read_quantity": read_quantity,

        "write_start_address": write_address,
        "write_quantity": write_quantity,

        "requested_write_register_values": requested_values,
    }


def decode_read_write_response_values(request, response_fields):
    """
    Validar uma resposta normal FC23 com base no pedido.

    Não aplicar a respostas de exceção.
    Não comparar os valores lidos com os valores escritos.
    """

    read_quantity = request["read_quantity"]

    byte_count = as_int(
        response_fields,
        "modbus.byte_cnt",
        required=True,
    )

    if byte_count != read_quantity * 2:
        raise ValueError(
            "Byte Count da resposta FC23 incompatível "
            "com a quantidade de leitura"
        )

    return decode_raw_uint16_values(
        response_fields,
        read_quantity,
    )

def parse_message(row):
    fields = row["extracted_fields"]

    function_code = as_int(
        fields, "modbus.func_code", required=True
    )

    if function_code not in SUPPORTED_FUNCTIONS:
        raise ValueError(
            "Função fora do âmbito atual: funções 1 a 6, 15, 16, 22 e 23"
        )

    # Não simplificar silenciosamente múltiplos endpoints.
    for field in (
        "ip.src",
        "ip.dst",
        "ipv6.src",
        "ipv6.dst",
        "tcp.srcport",
        "tcp.dstport",
        "tcp.stream",
    ):
        single(fields, field)

    if row["tcp_stream_id"] is None:
        raise ValueError("Fluxo TCP ausente")

    for name in ("src_ip", "dst_ip", "src_port", "dst_port"):
        if row[name] is None:
            raise ValueError("Endpoint TCP incompleto")

    exception_value = single(
        fields, "modbus.exception", required=True
    )

    message = {
        **row,
        "function_code": function_code,
        "transaction_id": as_int(
            fields, "mbtcp.trans_id", required=True
        ),
        "unit_id": as_int(
            fields, "mbtcp.unit_id", required=True
        ),
        "request_frame": as_int(
            fields, "modbus.request_frame"
        ),
        "start_address": as_int(
            fields, "modbus.reference_num"
        ),
        "word_count": as_int(
            fields, "modbus.word_cnt"
        ),
        "bit_count": as_int(
            fields, "modbus.bit_cnt"
        ),
        "byte_count": as_int(
            fields, "modbus.byte_cnt"
        ),
        "exception_code": as_int(
            fields, "modbus.exception_code"
        ),
        "is_exception": as_bool(exception_value),
    }

    if not 0 <= message["transaction_id"] <= 65535:
        raise ValueError("Transaction ID inválido")

    if not 0 <= message["unit_id"] <= 255:
        raise ValueError("Unit ID inválido")
        
    # FC23 tem intervalos de leitura e escrita separados.
    if function_code == 23 and not message["is_exception"]:
        if message["exception_code"] is not None:
            raise ValueError(
                "Código de exceção numa mensagem normal FC23"
            )

        if (
            message["start_address"] is not None
            or message["word_count"] is not None
            or message["bit_count"] is not None
        ):
            raise ValueError(
                "Campos genéricos de intervalo inesperados em FC23"
            )

        interval_fields = (
            "modbus.read_reference_num",
            "modbus.read_word_cnt",
            "modbus.write_reference_num",
            "modbus.write_word_cnt",
        )

        has_intervals = any(
            values(fields, name)
            for name in interval_fields
        )

        if has_intervals:
            # A função auxiliar exige os quatro campos completos.
            if message["request_frame"] is not None:
                raise ValueError(
                    "Pedido FC23 com referência inesperada a outro pedido"
                )

            if not (
                message["dst_port"] == 502
                and message["src_port"] != 502
            ):
                raise ValueError(
                    "Pedido FC23 fora da direção suportada: "
                    "destino TCP 502"
                )

            message.update(
                parse_read_write_request_fields(fields)
            )

            message["kind"] = "request"

        else:
            # Resposta normal: Byte Count e dados de leitura.
            # A quantidade será validada depois de encontrar o pedido.
            if message["byte_count"] is None:
                raise ValueError(
                    "Resposta normal FC23 sem Byte Count"
                )

            if not (
                2 <= message["byte_count"] <= 250
                and message["byte_count"] % 2 == 0
            ):
                raise ValueError(
                    "Byte Count estruturalmente inválido em FC23"
                )

            single(
                fields,
                "modbus.data",
                required=True,
            )

            if message["request_frame"] is None and not (
                message["src_port"] == 502
                and message["dst_port"] != 502
            ):
                raise ValueError(
                    "Resposta FC23 sem referência e sem "
                    "direção TCP 502 reconhecida"
                )

            message["quantity"] = None
            message["kind"] = "response"

        return message
        
    # FC22: pedido e resposta normal têm estrutura semelhante.
    if function_code == 22 and not message["is_exception"]:
        if message["exception_code"] is not None:
            raise ValueError(
                "Código de exceção numa mensagem normal FC22"
            )

        if (
            message["word_count"] is not None
            or message["bit_count"] is not None
            or message["byte_count"] is not None
        ):
            raise ValueError(
                "Campos de quantidade inesperados numa mensagem FC22"
            )

        if any(
            values(fields, name)
            for name in (
                "modbus.bitnum",
                "modbus.bitval",
                "modbus.regval_uint16",
            )
        ):
            raise ValueError(
                "Valores de leitura inesperados numa mensagem FC22"
            )

        message.update(
            parse_mask_write_fields(fields)
        )

        if message["request_frame"] is not None:
            message["kind"] = "response"

        elif (
            message["dst_port"] == 502
            and message["src_port"] != 502
        ):
            message["kind"] = "request"

        elif (
            message["src_port"] == 502
            and message["dst_port"] != 502
        ):
            message["kind"] = "response"

        else:
            raise ValueError(
                "Não foi possível determinar a direção de FC22. "
                "Sem referência explícita, esta versão exige "
                "um único endpoint na porta TCP 502."
            )

        return message
    
    # Escritas múltiplas: o pedido contém Byte Count e valores.
    # A resposta normal contém apenas endereço e quantidade.
    if function_code in (15, 16) and not message["is_exception"]:
        if message["exception_code"] is not None:
            raise ValueError(
                "Código de exceção numa escrita múltipla normal"
            )

        multiple_fields = parse_multiple_write_fields(
            fields,
            function_code,
        )

        message.update(multiple_fields)

        if multiple_fields["message_shape"] == "request":
            if message["request_frame"] is not None:
                raise ValueError(
                    "Formato de pedido com referência inesperada "
                    "a outro pedido"
                )

            # Limitação conservadora desta primeira integração.
            if not (
                message["dst_port"] == 502
                and message["src_port"] != 502
            ):
                raise ValueError(
                    "Pedido de escrita múltipla fora da direção "
                    "suportada: destino TCP 502"
                )

            message["kind"] = "request"

        else:
            if message["request_frame"] is None and not (
                message["src_port"] == 502
                and message["dst_port"] != 502
            ):
                raise ValueError(
                    "Resposta de escrita múltipla sem referência "
                    "e sem direção TCP 502 reconhecida"
                )

            message["kind"] = "response"

        return message
    
    # Escritas simples: o pedido e a resposta normal
    # transportam endereço e valor com estrutura semelhante.
    if function_code in (5, 6) and not message["is_exception"]:
        if message["exception_code"] is not None:
            raise ValueError(
                "Código de exceção numa escrita normal"
            )

        if (
            message["word_count"] is not None
            or message["bit_count"] is not None
            or message["byte_count"] is not None
        ):
            raise ValueError(
                "Campos de quantidade inesperados numa escrita simples"
            )

        write_fields = parse_single_write_fields(
            fields,
            function_code,
        )

        message.update(write_fields)

        if message["request_frame"] is not None:
            message["kind"] = "response"

        elif (
            message["dst_port"] == 502
            and message["src_port"] != 502
        ):
            message["kind"] = "request"

        elif (
            message["src_port"] == 502
            and message["dst_port"] != 502
        ):
            message["kind"] = "response"

        else:
            raise ValueError(
                "Não foi possível determinar a direção da escrita. "
                "Sem referência explícita, esta versão exige "
                "um único endpoint na porta TCP 502."
            )

        return message
    
    quantity_field = (
        "bit_count"
        if function_code in (1, 2)
        else "word_count"
    )

    other_quantity_field = (
        "word_count"
        if function_code in (1, 2)
        else "bit_count"
    )

    quantity = message[quantity_field]

    request_shape = (
        message["start_address"] is not None
        and quantity is not None
        and message[other_quantity_field] is None
        and message["byte_count"] is None
        and message["request_frame"] is None
        and not message["is_exception"]
        and message["exception_code"] is None
    )

    response_shape = (
        message["start_address"] is None
        and message["word_count"] is None
        and message["bit_count"] is None
        and (
            message["byte_count"] is not None
            or message["is_exception"]
        )
    )

    if request_shape:
        maximum = 2000 if function_code in (1, 2) else 125

        if not 0 <= message["start_address"] <= 65535:
            raise ValueError("Endereço inicial inválido")

        if not 1 <= quantity <= maximum:
            raise ValueError("Quantidade inválida para a função")

        if message["start_address"] + quantity > 65536:
            raise ValueError("Intervalo de endereços inválido")

        message["quantity"] = quantity
        message["kind"] = "request"

    elif response_shape:
        message["quantity"] = None
        message["kind"] = "response"

    else:
        raise ValueError("Estrutura não suportada ou ambígua")

    return message


def validate_pair(request, response):
    reasons = []

    for field in (
        "tcp_stream_id",
        "transaction_id",
        "unit_id",
        "function_code",
    ):
        if request[field] != response[field]:
            reasons.append(f"Incompatibilidade de {field}")

    if (
        request["src_ip"] != response["dst_ip"]
        or request["dst_ip"] != response["src_ip"]
        or request["src_port"] != response["dst_port"]
        or request["dst_port"] != response["src_port"]
    ):
        reasons.append("Endpoints não correspondem à direção inversa")

    if response["timestamp"] < request["timestamp"]:
        reasons.append("Resposta anterior ao pedido")

    if response["is_exception"]:
        code = response["exception_code"]

        if code is None or not 0 <= code <= 255:
            reasons.append("Código de exceção ausente ou inválido")

    else:
        if response["exception_code"] is not None:
            reasons.append(
                "Código de exceção numa resposta normal"
            )

        if request["function_code"] in (5, 6):
            reasons.extend(
                validate_single_write_echo(
                    request,
                    response,
                )
            )

        elif request["function_code"] in (15, 16):
            reasons.extend(
                validate_multiple_write_echo(
                    request,
                    response,
                )
            )
            
        elif request["function_code"] == 22:
            reasons.extend(
                validate_mask_write_echo(
                    request,
                    response,
                )
            )
        
        elif request["function_code"] == 23:
            if (
                response["byte_count"]
                != request["read_quantity"] * 2
            ):
                reasons.append(
                    "Byte Count da resposta FC23 incompatível "
                    "com a quantidade de leitura"
                ) 

        else:
            expected_bytes = (
                (request["quantity"] + 7) // 8
                if request["function_code"] in (1, 2)
                else request["quantity"] * 2
            )

            if response["byte_count"] != expected_bytes:
                reasons.append(
                    "Byte Count incompatível com a quantidade solicitada"
                )

    return reasons


def decode_response_values(request, response):
    """
    Validar valores apenas depois de correlacionar a resposta.

    Não associar listas de mensagens diferentes pela posição.
    Este módulo continua limitado ao formato de uma mensagem
    suportada por frame.
    """

    fields = response["extracted_fields"]
    quantity = request["quantity"]

    if request["function_code"] in (3, 4):
        registers = [
            int(value)
            for value in values(fields, "modbus.regval_uint16")
        ]

        if len(registers) != quantity:
            raise ValueError(
                "Quantidade de valores de registos incompatível"
            )

        if any(not 0 <= value <= 65535 for value in registers):
            raise ValueError("Valor de registo fora do intervalo UINT16")

        return registers, None, []

    numbers = [
        int(value)
        for value in values(fields, "modbus.bitnum")
    ]

    states = [
        as_bool(value)
        for value in values(fields, "modbus.bitval")
    ]

    if len(numbers) != len(states):
        raise ValueError(
            "Quantidades de endereços e estados dos bits diferem"
        )

    # O dissector pode apresentar apenas os bits solicitados
    # ou também o preenchimento do último byte.
    padded_quantity = ((quantity + 7) // 8) * 8

    if len(states) not in (quantity, padded_quantity):
        raise ValueError(
            "Quantidade de estados dos bits incompatível"
        )

    expected_numbers = list(
        range(
            request["start_address"],
            request["start_address"] + len(numbers),
        )
    )

    if numbers != expected_numbers:
        raise ValueError(
            "Endereços dos bits não correspondem "
            "à sequência esperada"
        )

    warnings = []

    if len(states) > quantity:
        padding = states[quantity:]

        if any(padding):
            warnings.append(
                "Foram observados bits de preenchimento não nulos"
            )

        warnings.append(
            "Bits de preenchimento excluídos dos estados apresentados"
        )

    return None, states[:quantity], warnings

def find_exception_request(response, requests):
    """
    Procurar um único pedido compatível para uma exceção
    sem referência explícita do TShark.

    Não escolher o pedido mais próximo quando existem
    vários candidatos.
    """

    candidates = []

    for request in requests.values():
        if request["packet_number"] >= response["packet_number"]:
            continue

        if request["timestamp"] > response["timestamp"]:
            continue

        same_identifiers = all(
            request[field] == response[field]
            for field in (
                "tcp_stream_id",
                "transaction_id",
                "unit_id",
                "function_code",
            )
        )

        reverse_endpoints = (
            request["src_ip"] == response["dst_ip"]
            and request["dst_ip"] == response["src_ip"]
            and request["src_port"] == response["dst_port"]
            and request["dst_port"] == response["src_port"]
        )

        if same_identifiers and reverse_endpoints:
            candidates.append(request)

    return candidates

def compute(analysis_id, connection=None):
    started = time.perf_counter()

    # Quando o gestor fornece a ligação, não a fechamos
    # nem confirmamos a transação dentro desta função.
    connection_context = (
        connect()
        if connection is None
        else nullcontext(connection)
    )

    with connection_context as connection:
        analysis = connection.execute(
            """
            SELECT status, analysis_config
            FROM analyses
            WHERE analysis_id = %s
            FOR UPDATE
            """,
            (analysis_id,),
        ).fetchone()

        if analysis is None or analysis["status"] != "completed":
            raise ValueError(
                "Análise inexistente ou ingestão não concluída"
            )

        available_fields = set(
            (analysis["analysis_config"] or {}).get("fields", [])
        )

        missing = sorted(set(REQUIRED_FIELDS) - available_fields)

        if missing:
            raise ValueError(
                "É necessária uma extração atualizada. "
                "Campos ausentes: " + ", ".join(missing)
            )

        rows = connection.execute(
            """
            SELECT
                p.packet_number,
                p.timestamp,
                host(p.src_ip) AS src_ip,
                host(p.dst_ip) AS dst_ip,
                p.src_port,
                p.dst_port,
                p.tcp_stream_id,
                d.extracted_fields

            FROM packet_summaries p

            JOIN packet_details d
              USING (analysis_id, packet_number)

            WHERE p.analysis_id = %s
              AND 'modbus' = ANY(p.protocols)

            ORDER BY p.packet_number
            """,
            (analysis_id,),
        ).fetchall()

        requests = {}
        responses = []
        diagnostics = {}

        for row in rows:
            try:
                message = parse_message(row)

                if message["kind"] == "request":
                    requests[message["packet_number"]] = message
                else:
                    responses.append(message)

            except (ValueError, TypeError) as exc:
                diagnostics[row["packet_number"]] = (
                    "unsupported",
                    str(exc),
                    {},
                )

        references = defaultdict(list)
        responses_without_reference = []

        # Primeiro reservar todas as referências explícitas.
        for response in responses:
            reference = response["request_frame"]

            if reference is None:
                responses_without_reference.append(response)
                continue

            if reference not in requests:
                diagnostics[response["packet_number"]] = (
                    "response",
                    "Pedido referenciado ausente ou não suportado",
                    {"request_frame": reference},
                )
                continue

            response["correlation_method"] = (
                "tshark_request_frame_validated"
            )

            references[reference].append(response)

        # Depois tratar exceções sem referência explícita.
        for response in responses_without_reference:
            if not response["is_exception"]:
                diagnostics[response["packet_number"]] = (
                    "response",
                    "Sem referência explícita ao pedido",
                    {"transaction_id": response["transaction_id"]},
                )
                continue

            candidates = find_exception_request(
                response,
                requests,
            )

            if len(candidates) != 1:
                diagnostics[response["packet_number"]] = (
                    "response",
                    (
                        "Exceção sem pedido candidato"
                        if not candidates
                        else "Exceção com vários pedidos candidatos"
                    ),
                    {
                        "transaction_id": response["transaction_id"],
                        "candidate_request_frames": [
                            candidate["packet_number"]
                            for candidate in candidates
                        ],
                    },
                )
                continue

            request = candidates[0]
            request_frame = request["packet_number"]

            if references.get(request_frame):
                diagnostics[response["packet_number"]] = (
                    "response",
                    "Exceção para pedido com resposta já candidata",
                    {"request_frame": request_frame},
                )
                continue

            # validate_pair() continuará a executar as validações
            # antes de confirmar e guardar a operação.
            response["correlation_method"] = (
                "unique_exception_transaction_match"
            )

            references[request_frame].append(response)

        connection.execute(
            "DELETE FROM modbus_operations WHERE analysis_id = %s",
            (analysis_id,),
        )

        connection.execute(
            """
            DELETE FROM modbus_unmatched_messages
            WHERE analysis_id = %s
            """,
            (analysis_id,),
        )

        outcomes = Counter()
        functions = Counter()

        for frame, request in requests.items():
            candidates = references.get(frame, [])

            response = None
            warnings = list(
                request.get("value_warnings", [])
            )
            registers = None
            bits = None
            elapsed = None
            returned_read_value = None

            outcome = "no_response_observed"

            if len(candidates) > 1:
                outcome = "ambiguous"
                warnings.append(
                    "Várias respostas referenciam o pedido"
                )

                for candidate in candidates:
                    diagnostics[candidate["packet_number"]] = (
                        "response",
                        "Várias respostas para o mesmo pedido",
                        {"request_frame": frame},
                    )

            elif len(candidates) == 1:
                candidate = candidates[0]
                reasons = validate_pair(request, candidate)

                if not reasons and not candidate["is_exception"]:
                    try:
                        if request["function_code"] in (1, 2, 3, 4):
                            registers, bits, value_warnings = (
                                decode_response_values(
                                    request,
                                    candidate,
                                )
                            )

                            warnings.extend(value_warnings)

                        elif request["function_code"] == 23:
                            returned_read_values = (
                                decode_read_write_response_values(
                                    request,
                                    candidate["extracted_fields"],
                                )
                            )

                    except (ValueError, TypeError) as exc:
                        reasons.append(str(exc))

                if reasons:
                    outcome = "ambiguous"
                    warnings.extend(reasons)

                    diagnostics[candidate["packet_number"]] = (
                        "response",
                        "A referência ao pedido falhou a validação",
                        {
                            "request_frame": frame,
                            "reasons": reasons,
                        },
                    )

                else:
                    response = candidate

                    outcome = (
                        "exception_response"
                        if response["is_exception"]
                        else "normal_response"
                    )

                    elapsed = (
                        response["timestamp"] - request["timestamp"]
                    )

                    reported = single(
                        response["extracted_fields"],
                        "modbus.response_time",
                    )

                    if reported is not None:
                        try:
                            if Decimal(reported) != elapsed:
                                warnings.append(
                                    "Tempo do dissector difere da "
                                    "diferença entre timestamps"
                                )
                        except ArithmeticError:
                            warnings.append(
                                "Tempo de resposta do dissector inválido"
                            )

            is_write = request["function_code"] in (5, 6)

            requested_value = (
                request["write_value_raw"]
                if is_write
                else None
            )

            echoed_value = (
                response["write_value_raw"]
                if (
                    is_write
                    and response is not None
                    and outcome == "normal_response"
                )
                else None
            )

            connection.execute(
                """
                INSERT INTO modbus_operations (
                    operation_id,
                    analysis_id,
                    request_packet_number,
                    response_packet_number,
                    tcp_stream_id,
                    transaction_id,
                    unit_id,
                    client_ip,
                    server_ip,
                    client_port,
                    server_port,
                    function_code,
                    start_address,
                    quantity,
                    request_timestamp,
                    response_timestamp,
                    response_time_seconds,
                    outcome,
                    exception_code,
                    register_values,
                    bit_values,
                    requested_value_raw,
                    echoed_value_raw,
                    correlation_method,
                    warnings,
                    requested_bit_values,
                    requested_register_values,
                    echoed_start_address,
                    echoed_quantity,
                    requested_and_mask,
                    requested_or_mask,
                    echoed_mask_address,
                    echoed_and_mask,
                    echoed_or_mask,
                    read_start_address,
                    read_quantity,
                    write_start_address,
                    write_quantity,
                    requested_write_register_values,
                    returned_read_register_values
                )
                VALUES (
                    %(operation_id)s,
                    %(analysis_id)s,
                    %(request_packet_number)s,
                    %(response_packet_number)s,
                    %(tcp_stream_id)s,
                    %(transaction_id)s,
                    %(unit_id)s,
                    %(client_ip)s,
                    %(server_ip)s,
                    %(client_port)s,
                    %(server_port)s,
                    %(function_code)s,
                    %(start_address)s,
                    %(quantity)s,
                    %(request_timestamp)s,
                    %(response_timestamp)s,
                    %(response_time_seconds)s,
                    %(outcome)s,
                    %(exception_code)s,
                    %(register_values)s,
                    %(bit_values)s,
                    %(requested_value_raw)s,
                    %(echoed_value_raw)s,
                    %(correlation_method)s,
                    %(warnings)s,
                    %(requested_bit_values)s,
                    %(requested_register_values)s,
                    %(echoed_start_address)s,
                    %(echoed_quantity)s,
                    %(requested_and_mask)s,
                    %(requested_or_mask)s,
                    %(echoed_mask_address)s,
                    %(echoed_and_mask)s,
                    %(echoed_or_mask)s,
                    %(read_start_address)s,
                    %(read_quantity)s,
                    %(write_start_address)s,
                    %(write_quantity)s,
                    %(requested_write_register_values)s,
                    %(returned_read_register_values)s
                )
                """,
                {
                    "operation_id": uuid4(),
                    "analysis_id": analysis_id,
                    "request_packet_number": frame,
                    "response_packet_number": (
                        response["packet_number"]
                        if response else None
                    ),
                    "tcp_stream_id": request["tcp_stream_id"],
                    "transaction_id": request["transaction_id"],
                    "unit_id": request["unit_id"],
                    "client_ip": request["src_ip"],
                    "server_ip": request["dst_ip"],
                    "client_port": request["src_port"],
                    "server_port": request["dst_port"],
                    "function_code": request["function_code"],
                    "start_address": request["start_address"],
                    "quantity": request["quantity"],
                    "request_timestamp": request["timestamp"],
                    "response_timestamp": (
                        response["timestamp"]
                        if response else None
                    ),
                    "response_time_seconds": elapsed,
                    "outcome": outcome,
                    "exception_code": (
                        response["exception_code"]
                        if response else None
                    ),
                    "register_values": (
                        Jsonb(registers)
                        if registers is not None else None
                    ),
                    "bit_values": (
                        Jsonb(bits)
                        if bits is not None else None
                    ),
                    "requested_value_raw": requested_value,
                    "echoed_value_raw": echoed_value,
                    "correlation_method": (
                        response["correlation_method"]
                        if response else None
                    ),
                    "warnings": Jsonb(warnings),
                    "requested_bit_values": (
                        Jsonb(request["requested_bit_values"])
                        if request["function_code"] == 15
                        else None
                    ),
                    "requested_register_values": (
                        Jsonb(request["requested_register_values"])
                        if request["function_code"] == 16
                        else None
                    ),
                    "echoed_start_address": (
                        response["start_address"]
                        if (
                            request["function_code"] in (15, 16)
                            and response is not None
                            and outcome == "normal_response"
                        )
                        else None
                    ),
                    "echoed_quantity": (
                        response["quantity"]
                        if (
                            request["function_code"] in (15, 16)
                            and response is not None
                            and outcome == "normal_response"
                        )
                        else None
                    ),
                    "requested_and_mask": (
                        request["and_mask"]
                        if request["function_code"] == 22
                        else None
                    ),
                    "requested_or_mask": (
                        request["or_mask"]
                        if request["function_code"] == 22
                        else None
                    ),
                    "echoed_mask_address": (
                        response["start_address"]
                        if (
                            request["function_code"] == 22
                            and response is not None
                            and outcome == "normal_response"
                        )
                        else None
                    ),
                    "echoed_and_mask": (
                        response["and_mask"]
                        if (
                            request["function_code"] == 22
                            and response is not None
                            and outcome == "normal_response"
                        )
                        else None
                    ),
                    "echoed_or_mask": (
                        response["or_mask"]
                        if (
                            request["function_code"] == 22
                            and response is not None
                            and outcome == "normal_response"
                        )
                        else None
                    ),
                    "read_start_address": (
                        request["read_start_address"]
                        if request["function_code"] == 23
                        else None
                    ),
                    "read_quantity": (
                        request["read_quantity"]
                        if request["function_code"] == 23
                        else None
                    ),
                    "write_start_address": (
                        request["write_start_address"]
                        if request["function_code"] == 23
                        else None
                    ),
                    "write_quantity": (
                        request["write_quantity"]
                        if request["function_code"] == 23
                        else None
                    ),
                    "requested_write_register_values": (
                        Jsonb(
                            request["requested_write_register_values"]
                        )
                        if request["function_code"] == 23
                        else None
                    ),
                    "returned_read_register_values": (
                        Jsonb(returned_read_values)
                        if (
                            request["function_code"] == 23
                            and outcome == "normal_response"
                            and response is not None
                            and returned_read_values is not None
                        )
                        else None
                    ),
                },
            )

            outcomes[outcome] += 1
            functions[request["function_code"]] += 1

        for frame, (kind, reason, diagnostic) in diagnostics.items():
            connection.execute(
                """
                INSERT INTO modbus_unmatched_messages (
                    analysis_id,
                    packet_number,
                    message_type,
                    reason,
                    diagnostic
                )
                VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    analysis_id,
                    frame,
                    kind,
                    reason,
                    Jsonb(diagnostic),
                ),
            )

    print(f"Analysis ID: {analysis_id}")
    print(f"Versão do módulo: {MODULE_VERSION}")
    print(f"Operações guardadas: {sum(outcomes.values())}")

    for function_code, count in sorted(functions.items()):
        print(f"  Função {function_code}: {count}")

    for outcome, count in sorted(outcomes.items()):
        print(f"  {outcome}: {count}")

    print(
        "Frames não associados/não suportados: "
        f"{len(diagnostics)}"
    )
    print(f"Tempo: {time.perf_counter() - started:.3f} s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("analysis_id", type=UUID)
    args = parser.parse_args()

    run_module(
        analysis_id=args.analysis_id,
        module_name="modbus",
        module_version=MODULE_VERSION,
        task=lambda connection: compute(
            args.analysis_id,
            connection=connection,
        ),
    )
