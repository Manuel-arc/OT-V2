from decimal import Decimal
from pathlib import Path
import struct

from scapy.all import Ether, IP, TCP, Raw, wrpcap


OUTPUT = (
    Path(__file__).resolve().parent.parent
    / "tests"
    / "fixtures"
    / "modbus_fc22_validation.pcap"
)

CLIENT_IP = "192.0.2.10"
SERVER_IP = "192.0.2.20"

CLIENT_MAC = "02:00:00:00:00:10"
SERVER_MAC = "02:00:00:00:00:20"

CLIENT_PORT = 40000
SERVER_PORT = 502

packets = []
base_time = Decimal("1700500000")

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


def mask_pdu(address=100, and_mask=0xFF00, or_mask=0x0055):
    return struct.pack(
        "!BHHH",
        22,
        address,
        and_mask,
        or_mask,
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
    request = modbus_message(transaction_id, mask_pdu())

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


# Handshake TCP.
add_packet(True, "S", 1000, 0)
add_packet(False, "SA", 5000, 1001)
add_packet(True, "A", client_seq, server_seq)

# Resposta normal.
exchange(
    400,
    "Eco correto",
    mask_pdu(),
)

# Exceção: FC22 com indicador de exceção; código 2.
exchange(
    401,
    "Excecao Illegal Data Address",
    bytes([22 | 0x80, 2]),
)

# Endereço incompatível.
exchange(
    402,
    "Endereco ecoado diferente",
    mask_pdu(address=101),
)

# Máscara AND incompatível.
exchange(
    403,
    "Mascara AND ecoada diferente",
    mask_pdu(and_mask=0x0000),
)

# Máscara OR incompatível.
exchange(
    404,
    "Mascara OR ecoada diferente",
    mask_pdu(or_mask=0x00AA),
)

# Fecho TCP.
add_packet(True, "FA", client_seq, server_seq)
client_seq += 1

add_packet(False, "FA", server_seq, client_seq)
server_seq += 1

add_packet(True, "A", client_seq, server_seq)

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
wrpcap(str(OUTPUT), packets)

print(f"\nCaptura criada: {OUTPUT}")
print(f"Frames: {len(packets)}")
print("Mensagens Modbus construidas: 10")
print("Nenhum pacote foi enviado a rede.")
