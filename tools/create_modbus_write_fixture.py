from decimal import Decimal
from pathlib import Path
import struct

from scapy.all import Ether, IP, TCP, Raw, wrpcap


OUTPUT = (
    Path(__file__).resolve().parent.parent
    / "tests"
    / "fixtures"
    / "modbus_single_writes_test.pcap"
)

CLIENT_IP = "192.0.2.10"
SERVER_IP = "192.0.2.20"

CLIENT_MAC = "02:00:00:00:00:10"
SERVER_MAC = "02:00:00:00:00:20"

CLIENT_PORT = 40000
SERVER_PORT = 502
UNIT_ID = 1

packets = []
cases = []

base_time = Decimal("1700100000")
client_seq = 1001
server_seq = 5001


def add_packet(from_client, flags, seq, ack, payload=None):
    if from_client:
        src_ip, dst_ip = CLIENT_IP, SERVER_IP
        src_mac, dst_mac = CLIENT_MAC, SERVER_MAC
        sport, dport = CLIENT_PORT, SERVER_PORT
    else:
        src_ip, dst_ip = SERVER_IP, CLIENT_IP
        src_mac, dst_mac = SERVER_MAC, CLIENT_MAC
        sport, dport = SERVER_PORT, CLIENT_PORT

    packet = (
        Ether(src=src_mac, dst=dst_mac)
        / IP(src=src_ip, dst=dst_ip)
        / TCP(
            sport=sport,
            dport=dport,
            flags=flags,
            seq=seq,
            ack=ack,
        )
    )

    if payload is not None:
        packet = packet / Raw(load=payload)

    packet.time = (
        base_time
        + Decimal(len(packets)) / Decimal("1000")
    )

    packets.append(packet)


def modbus_message(transaction_id, pdu):
    return (
        struct.pack(
            "!HHHB",
            transaction_id,
            0,
            len(pdu) + 1,
            UNIT_ID,
        )
        + pdu
    )


def write_pdu(function_code, address, value):
    return struct.pack(
        "!BHH",
        function_code,
        address,
        value,
    )


def exception_pdu(function_code, exception_code=2):
    return bytes([
        function_code | 0x80,
        exception_code,
    ])


def exchange(transaction_id, description, request_pdu, response_pdu):
    global client_seq, server_seq

    request_frame = len(packets) + 1

    request = modbus_message(transaction_id, request_pdu)

    add_packet(
        True,
        "PA",
        client_seq,
        server_seq,
        request,
    )
    client_seq += len(request)

    response_frame = len(packets) + 1

    response = modbus_message(transaction_id, response_pdu)

    add_packet(
        False,
        "PA",
        server_seq,
        client_seq,
        response,
    )
    server_seq += len(response)

    add_packet(
        True,
        "A",
        client_seq,
        server_seq,
    )

    cases.append((
        transaction_id,
        request_frame,
        response_frame,
        description,
    ))


# Handshake TCP.
add_packet(True, "S", 1000, 0)
add_packet(False, "SA", 5000, 1001)
add_packet(True, "A", client_seq, server_seq)


# 100: função 5, ON.
exchange(
    100,
    "FC5 ON com eco correto",
    write_pdu(5, 10, 0xFF00),
    write_pdu(5, 10, 0xFF00),
)

# 101: função 5, OFF.
exchange(
    101,
    "FC5 OFF com eco correto",
    write_pdu(5, 11, 0x0000),
    write_pdu(5, 11, 0x0000),
)

# 102: função 6, valor máximo UINT16.
exchange(
    102,
    "FC6 valor 65535 com eco correto",
    write_pdu(6, 20, 65535),
    write_pdu(6, 20, 65535),
)

# 103: exceção da função 5.
exchange(
    103,
    "FC5 excecao Illegal Data Address",
    write_pdu(5, 100, 0xFF00),
    exception_pdu(5),
)

# 104: exceção da função 6.
exchange(
    104,
    "FC6 excecao Illegal Data Address",
    write_pdu(6, 101, 11),
    exception_pdu(6),
)

# 105: eco com endereço diferente.
exchange(
    105,
    "FC6 eco com endereco diferente",
    write_pdu(6, 30, 11),
    write_pdu(6, 31, 11),
)

# 106: eco com valor diferente, mas válido para FC5.
exchange(
    106,
    "FC5 eco OFF para pedido ON",
    write_pdu(5, 40, 0xFF00),
    write_pdu(5, 40, 0x0000),
)

# 107: valor não permitido pela função 5.
exchange(
    107,
    "FC5 valor invalido 0x0001",
    write_pdu(5, 50, 0x0001),
    write_pdu(5, 50, 0x0001),
)


# Fecho TCP.
add_packet(True, "FA", client_seq, server_seq)
client_seq += 1

add_packet(False, "FA", server_seq, client_seq)
server_seq += 1

add_packet(True, "A", client_seq, server_seq)


OUTPUT.parent.mkdir(parents=True, exist_ok=True)
wrpcap(str(OUTPUT), packets)

print(f"Captura criada: {OUTPUT}")
print(f"Frames: {len(packets)}")
print()

for transaction_id, request, response, description in cases:
    print(
        f"TID {transaction_id}: "
        f"frames {request} -> {response}: {description}"
    )

print()
print("Nenhum pacote foi enviado à rede.")
