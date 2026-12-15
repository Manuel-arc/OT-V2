"""
Validar os filtros da tabela de pacotes (GET /packets) de ponta a ponta.

Usa a base real, o TShark real e a captura sintética de
tools/create_arp_fixture.py (14 frames: 8 ARP de 42 bytes e
6 UDP de 52 bytes), gerada numa pasta temporária.

Cada cenário compara a API com valores fixos e com um oráculo
independente em Python, calculado a partir das linhas sem filtro.

Cenários:
1. Sem filtros: matched_packets igual ao total.
2. Protocolo (um, vários, inexistente).
3. Intervalo de tamanho (mínimo, máximo, igual).
4. Origem/destino por IP e por rede CIDR.
5. Origem/destino por MAC, em vários formatos.
6. Filtros combinados (AND).
7. Paginação (limit=2) em todas as ordenações, com filtros:
   páginas contíguas, sem repetições, total filtrado constante.
8. Cursor de outros filtros → 422; filtros inválidos → 422.
9. Seleção combinada com a referência.
10. GET /packets/statistics: intervalo temporal, tamanhos
    (mínimo, máximo, média, mediana, bytes) e distribuição de
    protocolos, comparados com o oráculo para cada conjunto de
    filtros (incluindo resultado vazio) e em seleção combinada;
    filtros inválidos → 422.

Pré-requisitos:
- migração 022 aplicada;
- workers parados (a ingestão agenda o módulo Modbus).

Uso:
    python -m tools.validate_packet_filters <analysis_id_referência> --confirm-exclusive

Remove tudo o que criou no fim.
"""

import argparse
from decimal import ROUND_HALF_UP, Decimal
import math
from ipaddress import ip_address, ip_network
from pathlib import Path
import sys
import tempfile
from uuid import UUID

from scapy.all import wrpcap

from backend import main as api
from backend import worker
from backend.devices import normalize_mac
from tools.create_arp_fixture import A, G, build
from tools.validate_devices import (
    ValidationError,
    assert_no_pending,
    check,
    create_analysis,
    expect_http,
)


SORTS = ("time", "protocol_asc", "protocol_desc")


def all_rows(connection, analysis_ids):
    return connection.execute(
        """
        SELECT
            analysis_id,
            packet_number,
            timestamp,
            src_mac::text AS src_mac,
            dst_mac::text AS dst_mac,
            host(src_ip) AS src_ip,
            host(dst_ip) AS dst_ip,
            wire_length,
            COALESCE(primary_protocol, 'unknown') AS protocol
        FROM packet_summaries
        WHERE analysis_id = ANY(%s::uuid[])
        """,
        (analysis_ids,),
    ).fetchall()


def address_matches(value, ip, mac):
    if value is None:
        return True

    try:
        return mac == normalize_mac(value)
    except ValueError:
        pass

    return ip is not None and ip_address(ip) in ip_network(
        value, strict=False,
    )


def oracle(rows, sort, *, protocol=(), min_size=None, max_size=None,
           source=None, destination=None):
    """Filtrar e ordenar em Python, sem SQL de filtros."""

    selected = [
        row for row in rows
        if (not protocol or row["protocol"] in protocol)
        and (min_size is None or row["wire_length"] >= min_size)
        and (max_size is None or row["wire_length"] <= max_size)
        and address_matches(source, row["src_ip"], row["src_mac"])
        and address_matches(destination, row["dst_ip"], row["dst_mac"])
    ]

    def time_key(row):
        return (row["timestamp"], str(row["analysis_id"]),
                row["packet_number"])

    selected.sort(key=time_key)

    if sort != "time":
        # Ordenação estável: protocolo e, em empate, tempo crescente.
        selected.sort(
            key=lambda row: row["protocol"].encode("utf-8"),
            reverse=sort == "protocol_desc",
        )

    return [(row["analysis_id"], row["packet_number"]) for row in selected]


def stats_oracle(rows, **filters):
    """Estatísticas calculadas em Python a partir do oráculo."""

    keys = set(oracle(rows, "time", **filters))
    selected = [
        row for row in rows
        if (row["analysis_id"], row["packet_number"]) in keys
    ]

    if not selected:
        return 0, None, None, []

    sizes = sorted(row["wire_length"] for row in selected)
    times = [row["timestamp"] for row in selected]
    total = sum(sizes)

    def pct(part, whole):
        return str(
            (Decimal(part) * 100 / Decimal(whole)).quantize(Decimal("0.01"))
        ) if whole else "0.00"

    counts = {}
    for row in selected:
        packets, octets = counts.get(row["protocol"], (0, 0))
        counts[row["protocol"]] = (packets + 1, octets + row["wire_length"])

    protocols = [
        {
            "protocol": name,
            "packet_count": packets,
            "byte_count": octets,
            "packet_percentage": pct(packets, len(selected)),
            "byte_percentage": pct(octets, total),
        }
        for name, (packets, octets) in sorted(
            counts.items(),
            key=lambda item: (-item[1][0], item[0].encode("utf-8")),
        )
    ]

    time = (min(times), max(times), max(times) - min(times))
    size_stats = {
        "min": sizes[0],
        "max": sizes[-1],
        "mean": str(
            (Decimal(total) / len(sizes)).quantize(
                Decimal("0.01"), rounding=ROUND_HALF_UP,
            )
        ),
        # PERCENTILE_DISC(0.5): primeiro valor com fração acumulada ≥ 0,5.
        "median": sizes[math.ceil(len(sizes) * 0.5) - 1],
        "total_bytes": total,
    }

    return len(selected), time, size_stats, protocols


def check_statistics(rows, analysis_ids, label, **filters):
    result = api.get_packet_statistics(
        analysis_ids=analysis_ids,
        protocol=list(filters.get("protocol", [])),
        min_size=filters.get("min_size"),
        max_size=filters.get("max_size"),
        source=filters.get("source"),
        destination=filters.get("destination"),
    )

    matched, time, sizes, protocols = stats_oracle(rows, **filters)

    check(result["matched_packets"] == matched,
          f"Estatísticas {label}: matched {result['matched_packets']} ≠ {matched}")
    check(result["protocols"] == protocols,
          f"Estatísticas {label}: protocolos {result['protocols']} ≠ {protocols}")
    check(result["sizes"] == sizes,
          f"Estatísticas {label}: tamanhos {result['sizes']} ≠ {sizes}")

    if time is None:
        check(result["time"] is None, f"Estatísticas {label}: tempo não nulo")
    else:
        got = result["time"]
        check(
            (Decimal(got["first_seen"]), Decimal(got["last_seen"]),
             Decimal(got["duration_seconds"])) == time,
            f"Estatísticas {label}: tempo {got} ≠ {time}",
        )

    # Coerência com a tabela (mesmos filtros).
    _, page = fetch_all(analysis_ids, "time", limit=100, **filters)
    check(page["matched_packets"] == matched,
          f"Estatísticas {label}: tabela e estatísticas divergem")


STATISTICS_CASES = [
    {},
    {"protocol": ["arp"]},
    {"min_size": 50},
    {"source": "192.0.2.10"},
    {"destination": A},
    {"source": "192.0.2.0/24", "max_size": 52},
    {"protocol": ["nao-existe"]},
]


def fetch_all(analysis_ids, sort, limit=2, **filters):
    """Percorrer todas as páginas e verificar a coerência entre elas."""

    keys = []
    cursor = None
    matched = None

    while True:
        page = api.list_combined_packets(
            analysis_ids=analysis_ids,
            sort=sort,
            limit=limit,
            cursor=cursor,
            protocol=list(filters.get("protocol", [])),
            min_size=filters.get("min_size"),
            max_size=filters.get("max_size"),
            source=filters.get("source"),
            destination=filters.get("destination"),
        )

        if matched is None:
            matched = page["matched_packets"]

        check(
            page["matched_packets"] == matched,
            "matched_packets mudou entre páginas",
        )
        check(len(page["items"]) <= limit, "Página maior do que limit")

        keys.extend(
            (item["analysis_id"], item["packet_number"])
            for item in page["items"]
        )

        if not page["has_more"]:
            check(page["next_cursor"] is None, "next_cursor final inválido")
            break

        cursor = page["next_cursor"]

    check(len(keys) == len(set(keys)), "Pacotes repetidos entre páginas")
    check(len(keys) == matched, "matched_packets difere dos pacotes devolvidos")

    return keys, page


def expect(rows, analysis_ids, frames, label, **filters):
    """Comparar com frames fixos e com o oráculo, em todas as ordenações."""

    for sort in SORTS:
        keys, page = fetch_all(analysis_ids, sort, **filters)
        expected = oracle(rows, sort, **filters)

        check(
            keys == expected,
            f"{label} ({sort}): API {keys} ≠ oráculo {expected}",
        )

    if frames is not None:
        got = sorted(number for _, number in keys)
        check(got == frames, f"{label}: frames {got}, esperados {frames}")

    check(
        page["filters_active"] == any(
            value not in (None, (), []) for value in filters.values()
        ),
        f"{label}: filters_active incorreto",
    )

    return page


def validate_filters(connection, analysis_id):
    ids = [analysis_id]
    rows = all_rows(connection, ids)
    check(len(rows) == 14, "Esperados 14 pacotes na análise temporária")

    protocols = sorted({row["protocol"] for row in rows})
    udp_protocol = next(
        row["protocol"] for row in rows if row["packet_number"] == 9
    )
    check("arp" in protocols, f"Protocolo arp ausente: {protocols}")

    page = expect(rows, ids, list(range(1, 15)), "Sem filtros")
    check(page["matched_packets"] == page["total_packets"] == 14,
          "Sem filtros: matched_packets ≠ total")
    print("1. Sem filtros: OK")

    expect(rows, ids, list(range(1, 9)), "Protocolo arp", protocol=["arp"])
    expect(rows, ids, list(range(1, 15)), "Protocolos arp+udp",
           protocol=["arp", udp_protocol])
    expect(rows, ids, [], "Protocolo inexistente", protocol=["nao-existe"])
    print(f"2. Protocolo (arp, {udp_protocol}, inexistente): OK")

    expect(rows, ids, list(range(9, 15)), "Mínimo 50", min_size=50)
    expect(rows, ids, list(range(1, 9)), "Máximo 42", max_size=42)
    expect(rows, ids, list(range(9, 15)), "Igual 52", min_size=52, max_size=52)
    expect(rows, ids, [], "Intervalo vazio", min_size=43, max_size=51)
    print("3. Intervalo de tamanho: OK")

    expect(rows, ids, [12, 13, 14], "Origem IP", source="192.0.2.10")
    expect(rows, ids, [9, 10], "Origem CIDR", source="198.51.100.0/24")
    expect(rows, ids, [9, 10, 11], "Destino IP", destination="192.0.2.10")
    expect(rows, ids, [13], "Destino multicast", destination="224.0.0.0/4")
    page = expect(rows, ids, [12, 13, 14], "Origem CIDR não normalizada",
                  source="192.0.2.10/32")
    check(page["filters"]["source"] == "192.0.2.10",
          "Origem /32 não apresentada como IP")
    page = expect(rows, ids, [9, 10], "Rede com bits de host",
                  source="198.51.100.77/24")
    check(page["filters"]["source"] == "198.51.100.0/24",
          "Rede não normalizada")
    print("4. Origem/destino por IP e CIDR: OK")

    page = expect(rows, ids, [8, 9, 10, 11], "Origem MAC",
                  source=G.replace(":", "-").upper())
    check(page["filters"]["source_type"] == "mac", "Tipo MAC não detetado")
    expect(rows, ids, [2, 6, 8, 9, 10, 11], "Destino MAC",
           destination=A.replace(":", ""))
    print("5. Origem/destino por MAC: OK")

    expect(rows, ids, [12, 13, 14], "Combinado",
           protocol=[udp_protocol], source=A, max_size=52)
    expect(rows, ids, [], "Combinado vazio",
           protocol=["arp"], source="192.0.2.10")
    print("6. Filtros combinados: OK")

    # 7: a paginação já é verificada em cada chamada a expect().
    print("7. Paginação (limit=2) em todas as ordenações: OK")

    first = api.list_combined_packets(
        analysis_ids=ids, sort="time", limit=2, cursor=None,
        protocol=["arp"], min_size=None, max_size=None,
        source=None, destination=None,
    )
    common = dict(analysis_ids=ids, sort="time", limit=2,
                  cursor=first["next_cursor"], min_size=None,
                  max_size=None, source=None, destination=None)

    expect_http(422, api.list_combined_packets, **{**common, "protocol": []})
    expect_http(422, api.list_combined_packets,
                **{**common, "protocol": ["arp", udp_protocol]})

    invalid = dict(analysis_ids=ids, sort="time", limit=2, cursor=None,
                   protocol=[], min_size=None, max_size=None,
                   source=None, destination=None)
    expect_http(422, api.list_combined_packets,
                **{**invalid, "min_size": 60, "max_size": 50})
    expect_http(422, api.list_combined_packets,
                **{**invalid, "source": "192.0.2.300"})
    expect_http(422, api.list_combined_packets,
                **{**invalid, "destination": "não-é-endereço"})
    print("8. Cursor de outros filtros e filtros inválidos → 422: OK")


def validate_mixed(connection, analysis_id, reference_id):
    ids = sorted({analysis_id, reference_id}, key=str)
    rows = all_rows(connection, ids)
    reference_rows = [r for r in rows if r["analysis_id"] == reference_id]
    check(reference_rows, "Análise de referência sem pacotes")

    sizes = sorted({r["wire_length"] for r in reference_rows})

    for filters in (
        {},
        {"protocol": ["arp"]},
        {"min_size": sizes[0], "max_size": sizes[0]},
        {"source": reference_rows[0]["src_ip"] or "192.0.2.10"},
        {"destination": reference_rows[0]["dst_mac"]},
    ):
        for sort in SORTS:
            keys, _ = fetch_all(ids, sort, limit=3, **filters)
            check(
                keys == oracle(rows, sort, **filters),
                f"Seleção combinada {filters} ({sort}) difere do oráculo",
            )

    print("9. Seleção combinada com a referência: OK")

    for filters in STATISTICS_CASES:
        check_statistics(rows, ids, f"combinada {filters}", **filters)


def validate_statistics(connection, analysis_id):
    ids = [analysis_id]
    rows = all_rows(connection, ids)

    for filters in STATISTICS_CASES:
        check_statistics(rows, ids, str(filters), **filters)

    page = api.get_packet_statistics(
        analysis_ids=ids, protocol=[], min_size=None, max_size=None,
        source=None, destination=None,
    )
    # Valores fixos da captura sintética: 8×42 + 6×52 bytes.
    check(page["sizes"] == {"min": 42, "max": 52, "mean": "46.29",
                            "median": 42, "total_bytes": 648},
          f"Tamanhos fixos: {page['sizes']}")
    check(page["time"]["duration_seconds"] == "0.013000000",
          f"Duração fixa: {page['time']}")

    invalid = dict(analysis_ids=ids, protocol=[], min_size=None,
                   max_size=None, source=None, destination=None)
    expect_http(422, api.get_packet_statistics,
                **{**invalid, "min_size": 60, "max_size": 50})
    expect_http(422, api.get_packet_statistics,
                **{**invalid, "source": "abc"})

    print("10. Estatísticas da seleção filtrada: OK")


def validate(reference_id):
    created = []

    with worker.connect() as connection:
        connection.execute("SET statement_timeout = '30s'")
        assert_no_pending(connection)

        with tempfile.TemporaryDirectory(prefix="ot-v2-filters-") as directory:
            capture_path = Path(directory) / "packet_filters_validation.pcap"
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

                validate_filters(connection, analysis_id)
                validate_mixed(connection, analysis_id, reference_id)
                validate_statistics(connection, analysis_id)

            finally:
                if created:
                    connection.execute(
                        "DELETE FROM captures WHERE capture_id = ANY(%s)",
                        (created,),
                    )
                    print(f"Limpeza: {len(created)} capturas temporárias removidas")

    print("Validação dos filtros de pacotes concluída.")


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
