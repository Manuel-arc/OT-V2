"""
Gerar tests/fixtures/devices_arp_validation.pcap (offline, Scapy).

Captura sintética para a página Dispositivos. Os valores esperados
estão em tools/validate_devices.py; alterar os dois em conjunto.

Equipamentos (MAC → papel):
    A 00:1b:1b:00:00:0a  prefixo MA-L real (Siemens), 192.0.2.10
    B 8c:1f:64:af:a1:23  prefixo MA-S real (9 dígitos), 192.0.2.20
    C 02:00:00:00:00:0c  administrado localmente; sonda ARP 0.0.0.0
    D 02:00:00:00:00:0d  afirma também 192.0.2.20; envia opcode 3
    E 02:00:00:00:00:0e  envia ARP com remetente 02:00:00:00:00:0f
    G 02:00:00:00:00:01  "gateway": vários IPs de origem
    F 02:00:00:00:00:99  apenas destino

Frames:
     1 A → broadcast  ARP pedido 192.0.2.10 pergunta 192.0.2.20
     2 B → A          ARP resposta 192.0.2.20
     3 B → broadcast  ARP gratuito 192.0.2.20
     4 C → broadcast  ARP sonda 0.0.0.0 pergunta 192.0.2.30
     5 D → broadcast  ARP resposta 192.0.2.20 (segundo MAC)
     6 E → A          ARP resposta, remetente 0f, 192.0.2.40
     7 D → broadcast  ARP opcode 3 (ignorado)
     8 G → A          ARP resposta 192.0.2.1
     9 G → A          UDP 198.51.100.1 → 192.0.2.10
    10 G → A          UDP 198.51.100.2 → 192.0.2.10
    11 G → A          UDP 203.0.113.5  → 192.0.2.10
    12 A → G          UDP 192.0.2.10 → 198.51.100.1
    13 A → multicast  UDP 192.0.2.10 → 224.0.0.251
    14 A → F          UDP 192.0.2.10 → 192.0.2.99

Tamanhos: ARP 42 bytes; UDP com 10 bytes de dados 52 bytes.
"""

from decimal import Decimal
from pathlib import Path

from scapy.all import ARP, Ether, IP, UDP, Raw, wrpcap


OUTPUT = (
    Path(__file__).resolve().parent.parent
    / "tests"
    / "fixtures"
    / "devices_arp_validation.pcap"
)

BROADCAST = "ff:ff:ff:ff:ff:ff"
MULTICAST = "01:00:5e:00:00:fb"

A = "00:1b:1b:00:00:0a"
B = "8c:1f:64:af:a1:23"
C = "02:00:00:00:00:0c"
D = "02:00:00:00:00:0d"
E = "02:00:00:00:00:0e"
E_CLAIMED = "02:00:00:00:00:0f"
G = "02:00:00:00:00:01"
F = "02:00:00:00:00:99"

PAYLOAD = b"0123456789"
BASE_TIME = Decimal("1700800000")


def arp(eth_src, eth_dst, op, hwsrc, psrc, pdst):
    return Ether(src=eth_src, dst=eth_dst, type=0x0806) / ARP(
        hwtype=1,
        ptype=0x0800,
        op=op,
        hwsrc=hwsrc,
        psrc=psrc,
        hwdst="00:00:00:00:00:00",
        pdst=pdst,
    )


def udp(eth_src, eth_dst, src_ip, dst_ip):
    return (
        Ether(src=eth_src, dst=eth_dst)
        / IP(src=src_ip, dst=dst_ip)
        / UDP(sport=40000, dport=40001)
        / Raw(load=PAYLOAD)
    )


def build():
    packets = [
        arp(A, BROADCAST, 1, A, "192.0.2.10", "192.0.2.20"),
        arp(B, A, 2, B, "192.0.2.20", "192.0.2.10"),
        arp(B, BROADCAST, 1, B, "192.0.2.20", "192.0.2.20"),
        arp(C, BROADCAST, 1, C, "0.0.0.0", "192.0.2.30"),
        arp(D, BROADCAST, 2, D, "192.0.2.20", "192.0.2.10"),
        arp(E, A, 2, E_CLAIMED, "192.0.2.40", "192.0.2.10"),
        arp(D, BROADCAST, 3, D, "192.0.2.21", "192.0.2.10"),
        arp(G, A, 2, G, "192.0.2.1", "192.0.2.10"),
        udp(G, A, "198.51.100.1", "192.0.2.10"),
        udp(G, A, "198.51.100.2", "192.0.2.10"),
        udp(G, A, "203.0.113.5", "192.0.2.10"),
        udp(A, G, "192.0.2.10", "198.51.100.1"),
        udp(A, MULTICAST, "192.0.2.10", "224.0.0.251"),
        udp(A, F, "192.0.2.10", "192.0.2.99"),
    ]

    for index, packet in enumerate(packets):
        packet.time = BASE_TIME + Decimal(index) / Decimal("1000")

    return packets


def main():
    packets = build()

    sizes = [len(packet) for packet in packets]
    assert sizes == [42] * 8 + [52] * 6, sizes

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(OUTPUT), packets)

    print(f"{OUTPUT}: {len(packets)} frames")


if __name__ == "__main__":
    main()
