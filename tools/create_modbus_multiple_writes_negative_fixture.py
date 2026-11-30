from decimal import Decimal
from pathlib import Path
import struct

from scapy.all import Ether, IP, TCP, Raw, wrpcap


OUTPUT = (
    Path(__file__).resolve().parent.parent
    / "tests"
    / "fixtures"
    / "modbus_multiple_writes_validation.pcap"
)

CLIENT_IP = "192.0.2.10"
SERVER_IP = "192.0.2.20"

CLIENT_MAC = "02:00:00:00:00:10"
SERVER_MAC = "02:00:00:00:00:20"

CLIENT_PORT = 40000
SERVER_PORT = 502
UNIT_ID = 1

packets = []
base_time = Decimal("1700300000")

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


def mbap(transaction_id, pdu):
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


def coil_request(address=20):
    # Dez estados alternados, com preenchimento final a zero.
    data = bytes([0x55, 0x01])

    return (
        struct.pack("!BHHB", 15, address, 10, len(data))
        + data
    )


def register_request(address=100):
    values = [0, 11, 65535]

    data = b"".join(
        struct.pack("!H", value)
        for value in values
    )

    return (
        struct.pack("!BHHB", 16, address, len(values), len(data))
        + data
    )


def normal_response(function_code, address, quantity):
    return struct.pack(
        "!BHH",
        function_code,
        address,
        quantity,
    )


def exception_response(function_code):
    return bytes([function_code | 0x80, 2])


def exchange(transaction_id, description, request_pdu, response_pdu):
    global client_seq, server_seq

    request_frame = len(packets) + 1
    request = mbap(transaction_id, request_pdu)

    add_packet(
        True, "PA", client_seq, server_seq, request
    )
    client_seq += len(request)

    response_frame = len(packets) + 1
    response = mbap(transaction_id, response_pdu)

    add_packet(
        False, "PA", server_seq, client_seq, response
    )
    server_seq += len(response)

    add_packet(True, "A", client_seq, server_seq)

    print(
        f"TID {transaction_id}: "
        f"frames {request_frame} -> {response_frame}: "
        f"{description}"
    )


# Handshake.
add_packet(True, "S", 1000, 0)
add_packet(False, "SA", 5000, 1001)
add_packet(True, "A", client_seq, server_seq)

exchange(
    300,
    "FC15 normal",
    coil_request(),
    normal_response(15, 20, 10),
)

exchange(
    301,
    "FC16 normal",
    register_request(),
    normal_response(16, 100, 3),
)

exchange(
    302,
    "FC15 excecao",
    coil_request(),
    exception_response(15),
)

exchange(
    303,
    "FC16 excecao",
    register_request(),
    exception_response(16),
)

exchange(
    304,
    "FC15 endereco ecoado diferente",
    coil_request(),
    normal_response(15, 21, 10),
)

exchange(
    305,
    "FC16 quantidade ecoada diferente",
    register_request(),
    normal_response(16, 100, 2),
)

# Fecho.
add_packet(True, "FA", client_seq, server_seq)
client_seq += 1

add_packet(False, "FA", server_seq, client_seq)
server_seq += 1

add_packet(True, "A", client_seq, server_seq)

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
wrpcap(str(OUTPUT), packets)

print(f"\nCaptura criada: {OUTPUT}")
print(f"Frames: {len(packets)}")
print("Nenhum pacote foi enviado à rede.")
