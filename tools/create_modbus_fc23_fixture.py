from decimal import Decimal
from pathlib import Path
import struct

from scapy.all import Ether, IP, TCP, Raw, wrpcap


OUTPUT = (
    Path(__file__).resolve().parent.parent
    / "tests"
    / "fixtures"
    / "modbus_fc23_test.pcap"
)

CLIENT_IP = "192.0.2.10"
SERVER_IP = "192.0.2.20"

CLIENT_MAC = "02:00:00:00:00:10"
SERVER_MAC = "02:00:00:00:00:20"

CLIENT_PORT = 40000
SERVER_PORT = 502

packets = []
base_time = Decimal("1700600000")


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


write_values = [11, 65535]
read_values = [10, 20, 30]

write_data = register_bytes(write_values)
read_data = register_bytes(read_values)

# FC23:
# Função, endereço de leitura, quantidade de leitura,
# endereço de escrita, quantidade de escrita, Byte Count,
# valores solicitados.
request_pdu = (
    struct.pack(
        "!BHHHHB",
        23,
        100,
        len(read_values),
        200,
        len(write_values),
        len(write_data),
    )
    + write_data
)

# Resposta normal:
# Função, Byte Count e valores lidos.
response_pdu = (
    struct.pack("!BB", 23, len(read_data))
    + read_data
)

request = modbus_message(500, request_pdu)
response = modbus_message(500, response_pdu)

client_seq = 1001
server_seq = 5001

# Frames 1–3: handshake.
add_packet(True, "S", 1000, 0)
add_packet(False, "SA", 5000, 1001)
add_packet(True, "A", client_seq, server_seq)

# Frame 4: pedido.
add_packet(True, "PA", client_seq, server_seq, request)
client_seq += len(request)

# Frame 5: resposta.
add_packet(False, "PA", server_seq, client_seq, response)
server_seq += len(response)

# Frame 6: ACK.
add_packet(True, "A", client_seq, server_seq)

# Frames 7–9: fecho.
add_packet(True, "FA", client_seq, server_seq)
client_seq += 1

add_packet(False, "FA", server_seq, client_seq)
server_seq += 1

add_packet(True, "A", client_seq, server_seq)

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
wrpcap(str(OUTPUT), packets)

print(f"Captura criada: {OUTPUT}")
print(f"Frames: {len(packets)}")
print("FC23: pedido 4 -> resposta 5")
print("Leitura: endereço 100, quantidade 3")
print("Valores lidos simulados: [10, 20, 30]")
print("Escrita: endereço 200, quantidade 2")
print("Valores solicitados: [11, 65535]")
print("Nenhum pacote foi enviado à rede.")
