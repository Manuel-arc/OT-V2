from decimal import Decimal
from pathlib import Path
import struct

from scapy.all import Ether, IP, TCP, Raw, wrpcap


OUTPUT = (
    Path(__file__).resolve().parent.parent
    / "tests"
    / "fixtures"
    / "modbus_fc23_validation.pcap"
)

CLIENT_IP = "192.0.2.10"
SERVER_IP = "192.0.2.20"

CLIENT_MAC = "02:00:00:00:00:10"
SERVER_MAC = "02:00:00:00:00:20"

CLIENT_PORT = 40000
SERVER_PORT = 502

packets = []
base_time = Decimal("1700700000")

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


def register_bytes(values):
    return b"".join(
        struct.pack("!H", value)
        for value in values
    )


def request_pdu():
    write_values = [11, 65535]
    data = register_bytes(write_values)

    return (
        struct.pack(
            "!BHHHHB",
            23,
            100,                 # Endereço de leitura
            3,                   # Quantidade de leitura
            200,                 # Endereço de escrita
            len(write_values),   # Quantidade de escrita
            len(data),           # Byte Count da escrita
        )
        + data
    )


def normal_response_pdu(read_values):
    data = register_bytes(read_values)

    return (
        struct.pack("!BB", 23, len(data))
        + data
    )


def modbus_message(transaction_id, pdu):
    return (
        struct.pack(
            "!HHHB",
            transaction_id,
            0,
            len(pdu) + 1,
            1,
        )
        + pdu
    )


def exchange(transaction_id, description, response_pdu):
    global client_seq, server_seq

    request_frame = len(packets) + 1
    request = modbus_message(transaction_id, request_pdu())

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
        f"TID {transaction_id}: "
        f"frames {request_frame} -> {response_frame}: "
        f"{description}"
    )


# Handshake.
add_packet(True, "S", 1000, 0)
add_packet(False, "SA", 5000, 1001)
add_packet(True, "A", client_seq, server_seq)

# Resposta normal: três registos lidos.
exchange(
    500,
    "Resposta normal",
    normal_response_pdu([10, 20, 30]),
)

# Exceção FC23: Illegal Data Address.
exchange(
    501,
    "Excecao Illegal Data Address",
    bytes([23 | 0x80, 2]),
)

# Resposta internamente consistente, mas incompatível
# com a quantidade de leitura pedida: dois em vez de três.
exchange(
    502,
    "Quantidade devolvida inferior a solicitada",
    normal_response_pdu([10, 20]),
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
print("Mensagens Modbus construidas: 6")
print("Nenhum pacote foi enviado a rede.")
