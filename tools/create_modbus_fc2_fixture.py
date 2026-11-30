from decimal import Decimal
from pathlib import Path
import struct

from scapy.all import Ether, IP, TCP, Raw, wrpcap


OUTPUT = (
    Path(__file__).resolve().parent.parent
    / "tests"
    / "fixtures"
    / "modbus_fc2_test.pcap"
)

CLIENT_IP = "192.0.2.10"
SERVER_IP = "192.0.2.20"

CLIENT_MAC = "02:00:00:00:00:10"
SERVER_MAC = "02:00:00:00:00:20"

CLIENT_PORT = 40000
SERVER_PORT = 502
UNIT_ID = 1

packets = []
base_time = Decimal("1700000000")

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

    request = modbus_message(transaction_id, request_pdu)

    add_packet(
        True, "PA", client_seq, server_seq, request
    )
    client_seq += len(request)

    response = modbus_message(transaction_id, response_pdu)

    add_packet(
        False, "PA", server_seq, client_seq, response
    )
    server_seq += len(response)

    add_packet(True, "A", client_seq, server_seq)


# Handshake TCP.
add_packet(True, "S", 1000, 0)
add_packet(False, "SA", 5000, 1001)
add_packet(True, "A", client_seq, server_seq)

# Caso 1: dez entradas, endereços 20 a 29.
# Ordem dos bits: menos significativo primeiro em cada byte.
# Estados: true, false, true, false, true, false,
#          true, false, true, false.
exchange(
    100,
    struct.pack("!BHH", 2, 20, 10),
    bytes([2, 2, 0x55, 0x01]),
)

# Caso 2: resposta de exceção.
# 0x82 = função 2 com indicador de exceção.
# Código 2 = Illegal Data Address.
exchange(
    101,
    struct.pack("!BHH", 2, 100, 1),
    bytes([0x82, 2]),
)

# Caso 3: resposta incompatível com o pedido.
# Dez bits exigem dois bytes, mas são devolvidos três.
exchange(
    102,
    struct.pack("!BHH", 2, 40, 10),
    bytes([2, 3, 0x55, 0x01, 0x00]),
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
print("Operações Modbus: 3")
print("Nenhum pacote foi enviado à rede.")
