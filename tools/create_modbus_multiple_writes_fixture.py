from decimal import Decimal
from pathlib import Path
import struct

from scapy.all import Ether, IP, TCP, Raw, wrpcap


OUTPUT = (
    Path(__file__).resolve().parent.parent
    / "tests"
    / "fixtures"
    / "modbus_multiple_writes_test.pcap"
)

CLIENT_IP = "192.0.2.10"
SERVER_IP = "192.0.2.20"

CLIENT_MAC = "02:00:00:00:00:10"
SERVER_MAC = "02:00:00:00:00:20"

CLIENT_PORT = 40000
SERVER_PORT = 502
UNIT_ID = 1

packets = []
base_time = Decimal("1700200000")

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


def exchange(transaction_id, request_pdu, response_pdu):
    global client_seq, server_seq

    request_frame = len(packets) + 1
    request = modbus_message(transaction_id, request_pdu)

    add_packet(
        True, "PA", client_seq, server_seq, request
    )
    client_seq += len(request)

    response_frame = len(packets) + 1
    response = modbus_message(transaction_id, response_pdu)

    add_packet(
        False, "PA", server_seq, client_seq, response
    )
    server_seq += len(response)

    add_packet(True, "A", client_seq, server_seq)

    print(
        f"Transaction ID {transaction_id}: "
        f"frames {request_frame} -> {response_frame}"
    )


# Handshake TCP.
add_packet(True, "S", 1000, 0)
add_packet(False, "SA", 5000, 1001)
add_packet(True, "A", client_seq, server_seq)


# FC15:
# Dez coils a partir do endereço 20.
# Estados: true, false, true, false, true,
#          false, true, false, true, false.
#
# Ordem dos bits: menos significativo primeiro em cada byte.
coil_bytes = bytes([0x55, 0x01])

fc15_request = (
    struct.pack(
        "!BHHB",
        15,                 # Código da função
        20,                 # Endereço inicial
        10,                 # Quantidade de coils
        len(coil_bytes),    # Byte Count
    )
    + coil_bytes
)

fc15_response = struct.pack(
    "!BHH",
    15,
    20,
    10,
)

exchange(
    200,
    fc15_request,
    fc15_response,
)


# FC16:
# Três registos a partir do endereço 100.
register_values = [0, 11, 65535]

register_bytes = b"".join(
    struct.pack("!H", value)
    for value in register_values
)

fc16_request = (
    struct.pack(
        "!BHHB",
        16,
        100,
        len(register_values),
        len(register_bytes),
    )
    + register_bytes
)

fc16_response = struct.pack(
    "!BHH",
    16,
    100,
    len(register_values),
)

exchange(
    201,
    fc16_request,
    fc16_response,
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
print("Nenhum pacote foi enviado à rede.")
