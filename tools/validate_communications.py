"""
Validar as comunicações entre IPs (fase 1, backend) de ponta a ponta.

Usa a base real, o TShark real e uma captura sintética gerada aqui
(Scapy) numa pasta temporária.

Frames:
     1 10.0.0.2:40000 → 10.0.0.1:502   TCP
     2 10.0.0.1:502   → 10.0.0.2:40000 TCP
     3 10.0.0.2:40001 → 10.0.0.1:502   TCP
     4 10.0.0.2:5000  → 10.0.0.1:161   UDP
     5 10.0.1.3:6000  → 10.0.0.1:9999  UDP
     6 10.0.0.1:7000  → 10.0.0.1:7000  UDP (o próprio IP)
     7 10.0.1.3       → 10.0.0.2       ICMP (sem portas)
     8 2001:db8::2    → 2001:db8::1    UDP
     9 2001:db8::1    → 2001:db8::2    UDP
    10 ARP (sem IP)
    11 EtherType 0x8892 (sem IP)

Cenários (cada um comparado com valores fixos e com um oráculo
independente em Python calculado a partir dos resumos):
1. GET /communications: 5 conversas, sentidos a→b / b→a, bytes,
   tempos, protocolos e 2 pacotes sem IP.
2. Ordenações e paginação (limit=2) coerentes com a lista completa.
3. Filtros: endereço (IP e CIDR, nos dois lados), protocolo,
   mínimo de pacotes, combinações e resultado vazio.
4. GET /communications/flows: portas de cada lado, sentidos, ordem
   dos IPs indiferente; conversa inexistente → 404; IP inválido → 422.
5. GET /communications/graph: nós, totais, limite de nós e de
   ligações, ligações só entre nós mantidos.
6. Seleção combinada com a análise de referência.
7. Filtros inválidos → 422.

Pré-requisitos: workers parados (a ingestão agenda o módulo Modbus).

Uso:
    python -m tools.validate_communications <analysis_id_referência> --confirm-exclusive

Remove tudo o que criou no fim.
"""

import argparse
from decimal import Decimal
from ipaddress import ip_address, ip_network
from pathlib import Path
import sys
import tempfile
from uuid import UUID

from scapy.all import ARP, ICMP, IP, IPv6, TCP, UDP, Ether, Raw, wrpcap

from backend import main as api
from backend import worker
from tools.validate_devices import (
    ValidationError,
    assert_no_pending,
    check,
    create_analysis,
    expect_http,
)


H1, H2, H3 = "10.0.0.1", "10.0.0.2", "10.0.1.3"
V1, V2 = "2001:db8::1", "2001:db8::2"
MAC1, MAC2 = "02:00:00:00:01:01", "02:00:00:00:01:02"
BASE_TIME = Decimal("1700900000")
PAYLOAD = b"0123456789"

SORTS = ("packets", "bytes", "first_seen", "last_seen", "address")


def build():
    def eth():
        return Ether(src=MAC1, dst=MAC2)

    packets = [
        eth() / IP(src=H2, dst=H1) / TCP(sport=40000, dport=502, flags="S"),
        eth() / IP(src=H1, dst=H2) / TCP(sport=502, dport=40000, flags="SA"),
        eth() / IP(src=H2, dst=H1) / TCP(sport=40001, dport=502, flags="S"),
        eth() / IP(src=H2, dst=H1) / UDP(sport=5000, dport=161) / Raw(PAYLOAD),
        eth() / IP(src=H3, dst=H1) / UDP(sport=6000, dport=9999) / Raw(PAYLOAD),
        eth() / IP(src=H1, dst=H1) / UDP(sport=7000, dport=7000) / Raw(PAYLOAD),
        eth() / IP(src=H3, dst=H2) / ICMP(),
        eth() / IPv6(src=V2, dst=V1) / UDP(sport=6001, dport=6002) / Raw(PAYLOAD),
        eth() / IPv6(src=V1, dst=V2) / UDP(sport=6002, dport=6001) / Raw(PAYLOAD),
        Ether(src=MAC1, dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=1, hwsrc=MAC1, psrc=H1, pdst=H2,
        ),
        Ether(src=MAC1, dst=MAC2, type=0x8892) / Raw(b"\xfe\xfe" + PAYLOAD),
    ]

    for index, packet in enumerate(packets):
        packet.time = BASE_TIME + Decimal(index) / Decimal("1000")

    return packets


# ------------------------------------------------------------
# Oráculo
# ------------------------------------------------------------

def ip_key(value):
    address = ip_address(value)
    return (address.version, int(address))


def all_rows(connection, analysis_ids):
    return connection.execute(
        """
        SELECT
            analysis_id, packet_number, timestamp,
            host(src_ip) AS src_ip, host(dst_ip) AS dst_ip,
            src_port, dst_port,
            COALESCE(transport, 'unknown') AS transport,
            wire_length,
            COALESCE(primary_protocol, 'unknown') AS protocol
        FROM packet_summaries
        WHERE analysis_id = ANY(%s::uuid[])
        """,
        (analysis_ids,),
    ).fetchall()


def in_network(value, network):
    return ip_address(value) in ip_network(network, strict=False)


def packet_selected(row, address=None, protocol=()):
    if row["src_ip"] is None or row["dst_ip"] is None:
        return False

    if protocol and row["protocol"] not in protocol:
        return False

    if address and not (
        in_network(row["src_ip"], address)
        or in_network(row["dst_ip"], address)
    ):
        return False

    return True


def pair_of(row):
    return tuple(sorted((row["src_ip"], row["dst_ip"]), key=ip_key))


def oracle_conversations(rows, address=None, protocol=(), min_packets=1):
    conversations = {}
    protocols = {}

    for row in rows:
        if not packet_selected(row, address, protocol):
            continue

        a, b = pair_of(row)
        item = conversations.setdefault((a, b), {
            "ip_a": a, "ip_b": b,
            "packet_count": 0, "byte_count": 0,
            "packets_a_to_b": 0, "packets_b_to_a": 0,
            "bytes_a_to_b": 0, "bytes_b_to_a": 0,
            "first_seen": row["timestamp"], "last_seen": row["timestamp"],
            "analyses": set(),
        })

        from_a = row["src_ip"] == a
        item["packet_count"] += 1
        item["byte_count"] += row["wire_length"]
        item["packets_a_to_b" if from_a else "packets_b_to_a"] += 1
        item["bytes_a_to_b" if from_a else "bytes_b_to_a"] += row["wire_length"]
        item["first_seen"] = min(item["first_seen"], row["timestamp"])
        item["last_seen"] = max(item["last_seen"], row["timestamp"])
        item["analyses"].add(row["analysis_id"])

        counts = protocols.setdefault((a, b), {})
        counts[row["protocol"]] = counts.get(row["protocol"], 0) + 1

    result = []

    for key, item in conversations.items():
        if item["packet_count"] < min_packets:
            continue

        item["analysis_count"] = len(item.pop("analyses"))
        item["first_seen"] = str(item["first_seen"])
        item["last_seen"] = str(item["last_seen"])
        item["protocols"] = [
            {"protocol": name, "packet_count": count}
            for name, count in sorted(
                protocols[key].items(),
                key=lambda entry: (-entry[1], entry[0].encode("utf-8")),
            )
        ]
        result.append(item)

    return result


def oracle_sorted(conversations, sort):
    def pair(item):
        return (ip_key(item["ip_a"]), ip_key(item["ip_b"]))

    keys = {
        "packets": lambda item: (-item["packet_count"], pair(item)),
        "bytes": lambda item: (-item["byte_count"], pair(item)),
        "first_seen": lambda item: (Decimal(item["first_seen"]), pair(item)),
        "last_seen": lambda item: (-Decimal(item["last_seen"]), pair(item)),
        "address": pair,
    }

    return sorted(conversations, key=keys[sort])


def oracle_without_ip(rows, protocol=()):
    return sum(
        1 for row in rows
        if (row["src_ip"] is None or row["dst_ip"] is None)
        and (not protocol or row["protocol"] in protocol)
    )


# ------------------------------------------------------------
# Chamadas à API
# ------------------------------------------------------------

def fetch_all(analysis_ids, sort, limit=2, **filters):
    items = []
    offset = 0

    while True:
        page = api.list_communications(
            analysis_ids=analysis_ids, sort=sort, limit=limit, offset=offset,
            address=filters.get("address"),
            protocol=list(filters.get("protocol", [])),
            min_packets=filters.get("min_packets", 1),
        )
        items.extend(page["items"])

        if not page["has_more"]:
            check(page["next_offset"] is None, "next_offset final inválido")
            check(page["total"] == len(items) or not items,
                  f"total {page['total']} ≠ {len(items)} devolvidos")
            return items, page

        check(page["next_offset"] == offset + limit, "next_offset inválido")
        offset = page["next_offset"]


def expect_conversations(rows, analysis_ids, label, expected_pairs=None,
                         **filters):
    conversations = oracle_conversations(rows, **filters)

    for sort in SORTS:
        items, page = fetch_all(analysis_ids, sort, **filters)
        expected = oracle_sorted(conversations, sort)

        check(items == expected,
              f"{label} ({sort}): API ≠ oráculo\n{items}\n{expected}")

    check(
        page["packets_without_ip"]
        == oracle_without_ip(rows, filters.get("protocol", ())),
        f"{label}: packets_without_ip incorreto",
    )

    if expected_pairs is not None:
        got = sorted((item["ip_a"], item["ip_b"]) for item in items)
        check(got == sorted(expected_pairs),
              f"{label}: pares {got} ≠ {sorted(expected_pairs)}")

    return items, page


def graph(analysis_ids, **parameters):
    return api.get_communication_graph(
        analysis_ids=analysis_ids,
        address=parameters.get("address"),
        protocol=list(parameters.get("protocol", [])),
        min_packets=parameters.get("min_packets", 1),
        max_nodes=parameters.get("max_nodes", 150),
        max_edges=parameters.get("max_edges", 1000),
    )


def oracle_graph(rows, max_nodes=150, max_edges=1000, **filters):
    conversations = oracle_conversations(rows, **filters)
    nodes = {}

    def add(ip, sent, received, bytes_sent, bytes_received):
        node = nodes.setdefault(ip, {
            "ip": ip, "packets_sent": 0, "packets_received": 0,
            "bytes_sent": 0, "bytes_received": 0, "conversation_count": 0,
        })
        node["packets_sent"] += sent
        node["packets_received"] += received
        node["bytes_sent"] += bytes_sent
        node["bytes_received"] += bytes_received
        node["conversation_count"] += 1

    for item in conversations:
        add(item["ip_a"], item["packets_a_to_b"], item["packets_b_to_a"],
            item["bytes_a_to_b"], item["bytes_b_to_a"])

        if item["ip_b"] != item["ip_a"]:
            add(item["ip_b"], item["packets_b_to_a"], item["packets_a_to_b"],
                item["bytes_b_to_a"], item["bytes_a_to_b"])

    ranked = sorted(
        nodes.values(),
        key=lambda node: (
            -(node["packets_sent"] + node["packets_received"]),
            ip_key(node["ip"]),
        ),
    )
    kept = ranked[:max_nodes]
    kept_ips = {node["ip"] for node in kept}

    edges = [
        {key: value for key, value in item.items() if key != "protocols"}
        for item in oracle_sorted(conversations, "packets")
        if item["ip_a"] in kept_ips and item["ip_b"] in kept_ips
    ]

    return kept, edges[:max_edges], len(nodes), len(conversations), len(edges)


def expect_graph(rows, analysis_ids, label, **parameters):
    result = graph(analysis_ids, **parameters)
    nodes, edges, total_nodes, total_edges, edges_between = oracle_graph(
        rows, **parameters,
    )

    check(result["nodes"] == nodes,
          f"Grafo {label}: nós\n{result['nodes']}\n{nodes}")
    check(result["edges"] == edges,
          f"Grafo {label}: ligações\n{result['edges']}\n{edges}")
    check(result["total_nodes"] == total_nodes, f"Grafo {label}: total_nodes")
    check(result["total_edges"] == total_edges, f"Grafo {label}: total_edges")
    check(result["nodes_truncated"] == (total_nodes > len(nodes)),
          f"Grafo {label}: nodes_truncated")
    check(result["edges_truncated"] == (total_edges > len(edges)),
          f"Grafo {label}: edges_truncated")
    check(result["edges_dropped_by_edge_limit"] == edges_between - len(edges),
          f"Grafo {label}: edges_dropped_by_edge_limit")

    return result


# ------------------------------------------------------------
# Cenários
# ------------------------------------------------------------

def validate_list(connection, analysis_id):
    ids = [analysis_id]
    rows = all_rows(connection, ids)
    check(len(rows) == 11, f"Esperados 11 pacotes, obtidos {len(rows)}")

    items, page = expect_conversations(
        rows, ids, "Sem filtros",
        [(H1, H2), (H1, H3), (H1, H1), (H2, H3), (V1, V2)],
    )
    check(page["packets_without_ip"] == 2, "Esperados 2 pacotes sem IP")
    check(page["total"] == 5, "Esperadas 5 conversas")

    by_pair = {(item["ip_a"], item["ip_b"]): item for item in items}
    main = by_pair[(H1, H2)]
    check((main["packet_count"], main["packets_a_to_b"],
           main["packets_b_to_a"]) == (4, 1, 3),
          f"{H1}↔{H2}: sentidos incorretos {main}")
    check(main["first_seen"] == str(BASE_TIME.quantize(Decimal("1e-9"))),
          f"{H1}↔{H2}: first_seen {main['first_seen']}")
    check(by_pair[(H1, H1)]["packets_a_to_b"] == 1,
          "Conversa do próprio IP deve contar como a→b")
    check((by_pair[(V1, V2)]["packets_a_to_b"],
           by_pair[(V1, V2)]["packets_b_to_a"]) == (1, 1),
          "IPv6: sentidos incorretos")
    print("1. Lista de conversas: OK")
    print("2. Ordenações e paginação (limit=2): OK")

    tcp_protocol = next(
        row["protocol"] for row in rows if row["packet_number"] == 2
    )

    expect_conversations(rows, ids, "Endereço IP", [(H1, H2), (H2, H3)],
                         address=H2)
    expect_conversations(rows, ids, "Endereço CIDR",
                         [(H1, H2), (H1, H3), (H1, H1), (H2, H3)],
                         address="10.0.0.0/16")
    expect_conversations(rows, ids, "Rede só do lado b",
                         [(H1, H3), (H2, H3)], address="10.0.1.0/24")
    expect_conversations(rows, ids, "IPv6", [(V1, V2)], address="2001:db8::/32")
    expect_conversations(rows, ids, "Mínimo 2", [(H1, H2), (V1, V2)],
                         min_packets=2)
    expect_conversations(rows, ids, f"Protocolo {tcp_protocol}", None,
                         protocol=[tcp_protocol])
    expect_conversations(rows, ids, "Combinado", None,
                         address=H1, protocol=[tcp_protocol], min_packets=2)
    expect_conversations(rows, ids, "Vazio", [], address="192.0.2.0/24")
    expect_conversations(rows, ids, "Protocolo inexistente", [],
                         protocol=["nao-existe"])
    print("3. Filtros (endereço, protocolo, mínimo, combinações): OK")

    return rows, tcp_protocol


def validate_flows(analysis_id, tcp_protocol):
    ids = [analysis_id]

    for a, b in ((H1, H2), (H2, H1)):
        result = api.list_communication_flows(
            a=a, b=b, analysis_ids=ids, protocol=[], limit=50, offset=0,
        )
        check(result["conversation"]["ip_a"] == H1, "Par não normalizado")

        flows = [
            (row["transport"], row["port_a"], row["port_b"],
             row["packet_count"], row["packets_a_to_b"],
             row["packets_b_to_a"])
            for row in result["items"]
        ]
        check(flows == [
            ("tcp", 502, 40000, 2, 1, 1),
            ("tcp", 502, 40001, 1, 0, 1),
            ("udp", 161, 5000, 1, 0, 1),
        ], f"Fluxos {H1}↔{H2}: {flows}")
        check(result["total"] == 3, "Esperados 3 fluxos")

    icmp = api.list_communication_flows(
        a=H3, b=H2, analysis_ids=ids, protocol=[], limit=50, offset=0,
    )["items"]
    check(len(icmp) == 1 and icmp[0]["port_a"] is None
          and icmp[0]["port_b"] is None,
          f"ICMP sem portas: {icmp}")

    paged = []
    offset = 0
    while True:
        page = api.list_communication_flows(
            a=H1, b=H2, analysis_ids=ids, protocol=[], limit=1, offset=offset,
        )
        paged.extend(page["items"])
        if not page["has_more"]:
            break
        offset = page["next_offset"]
    check(len(paged) == 3, "Paginação de fluxos")

    filtered = api.list_communication_flows(
        a=H1, b=H2, analysis_ids=ids, protocol=[tcp_protocol],
        limit=50, offset=0,
    )
    check(all(row["protocol"] == tcp_protocol for row in filtered["items"]),
          "Filtro de protocolo nos fluxos")

    common = dict(analysis_ids=ids, protocol=[], limit=50, offset=0)
    expect_http(404, api.list_communication_flows, a=H2, b=V1, **common)
    expect_http(422, api.list_communication_flows, a="10.0.0.0/24", b=H1,
                **common)
    expect_http(422, api.list_communication_flows, a="x", b=H1, **common)
    print("4. Fluxos por portas, 404 e 422: OK")


def validate_graph(rows, analysis_id):
    ids = [analysis_id]

    result = expect_graph(rows, ids, "completo")
    node = {item["ip"]: item for item in result["nodes"]}
    check((node[H1]["packets_sent"], node[H1]["packets_received"],
           node[H1]["conversation_count"]) == (2, 4, 3),
          f"Nó {H1}: {node[H1]}")
    check(not result["nodes_truncated"] and not result["edges_truncated"],
          "Grafo completo marcado como truncado")

    result = expect_graph(rows, ids, "max_nodes=3", max_nodes=3)
    check([item["ip"] for item in result["nodes"]] == [H1, H2, H3],
          f"Nós mantidos: {result['nodes']}")
    check(len(result["edges"]) == 4 and result["nodes_truncated"],
          "Ligações entre nós mantidos")

    result = expect_graph(rows, ids, "max_edges=2", max_edges=2)
    check(result["edges_dropped_by_edge_limit"] == 3,
          "edges_dropped_by_edge_limit")

    expect_graph(rows, ids, "endereço", address=H2)
    expect_graph(rows, ids, "mínimo 2", min_packets=2)
    expect_graph(rows, ids, "vazio", address="192.0.2.0/24")
    print("5. Grafo (nós, ligações, limites): OK")


def validate_mixed(connection, analysis_id, reference_id):
    ids = sorted({analysis_id, reference_id}, key=str)
    rows = all_rows(connection, ids)

    expect_conversations(rows, ids, "Seleção combinada")
    expect_conversations(rows, ids, "Seleção combinada mínimo 2",
                         min_packets=2)
    expect_graph(rows, ids, "combinado")
    expect_graph(rows, ids, "combinado max_nodes=2", max_nodes=2)
    print("6. Seleção combinada com a referência: OK")


def validate_invalid(analysis_id):
    common = dict(analysis_ids=[analysis_id], sort="packets", limit=50,
                  offset=0, address=None, protocol=[], min_packets=1)
    expect_http(422, api.list_communications,
                **{**common, "address": "02:00:00:00:01:01"})
    expect_http(422, api.list_communications,
                **{**common, "address": "10.0.0.300"})
    expect_http(422, api.list_communications,
                **{**common, "protocol": [f"p{i}" for i in range(21)]})
    print("7. Filtros inválidos → 422: OK")


def validate(reference_id):
    created = []

    with worker.connect() as connection:
        connection.execute("SET statement_timeout = '30s'")
        assert_no_pending(connection)

        with tempfile.TemporaryDirectory(prefix="ot-v2-comms-") as directory:
            capture_path = Path(directory) / "communications_validation.pcap"
            wrpcap(str(capture_path), build())

            try:
                capture_id, job = create_analysis(
                    connection, capture_path, expired=False,
                )
                created.append(capture_id)
                analysis_id = job["analysis_id"]
                print(f"Análise temporária: {analysis_id}")

                extracted = Path(directory) / "fields.tsv"
                version = worker.extract(capture_path, extracted)
                worker.ingest(connection, job, extracted, version)

                rows, tcp_protocol = validate_list(connection, analysis_id)
                validate_flows(analysis_id, tcp_protocol)
                validate_graph(rows, analysis_id)
                validate_mixed(connection, analysis_id, reference_id)
                validate_invalid(analysis_id)

            finally:
                if created:
                    connection.execute(
                        "DELETE FROM captures WHERE capture_id = ANY(%s)",
                        (created,),
                    )
                    print(f"Limpeza: {len(created)} capturas temporárias removidas")

    print("Validação das comunicações concluída.")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument("reference_analysis_id", type=UUID)
    parser.add_argument("--confirm-exclusive", action="store_true")
    args = parser.parse_args()

    if not args.confirm_exclusive:
        print(
            "Parar a API e os workers e repetir com --confirm-exclusive.",
            file=sys.stderr,
        )
        return 2

    try:
        validate(args.reference_analysis_id)
    except ValidationError as exc:
        print(f"FALHOU: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
