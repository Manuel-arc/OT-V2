"""
Validar a página Dispositivos de ponta a ponta (fase 1, backend).

Usa a base real, o TShark real e a captura sintética de
tools/create_arp_fixture.py, gerada numa pasta temporária.

Cenários:
1. Extração e ingestão reais: 14 pacotes e 7 observações ARP,
   com tipo (sender_claim/probe) e comparação Ethernet corretos;
   opcode 3 ignorado; configuração regista a cobertura ARP.
2. GET /devices: 7 dispositivos unicast (sem broadcast/multicast),
   contagens, bytes, "só destino", administração local, fabricante
   pelo prefixo mais longo, IPs e estatísticas ARP.
3. Ordenações e paginação (limit=2) coerentes com a lista completa.
4. GET /devices/ips: origem da associação (arp / ip_source),
   MACs que afirmaram o mesmo IP e remetente ARP sem cabeçalho próprio.
5. MAC inválido → 422; MAC não observado → 404.
6. Seleção com uma análise anterior sem ARP: arp.available falso.
7. Falha na publicação (lease expirada): resumos, detalhes e ARP
   revertidos em conjunto.

Pré-requisitos:
- migração 021 aplicada;
- lista de fabricantes importada (python -m tools.import_mac_vendors);
- workers parados (a ingestão agenda o módulo Modbus).

Uso:
    python -m tools.validate_devices <analysis_id_referência> --confirm-exclusive

Remove tudo o que criou no fim.
"""

import argparse
from decimal import Decimal
import hashlib
from pathlib import Path
import sys
import tempfile
from uuid import UUID, uuid4

from fastapi import HTTPException
from scapy.all import wrpcap

from backend import main as api
from backend import worker
from tools.create_arp_fixture import (
    A, B, C, D, E, E_CLAIMED, F, G, build,
)


class ValidationError(AssertionError):
    pass


def check(condition, message):
    if not condition:
        raise ValidationError(message)


BASE = Decimal("1700800000")


def ts(frame_number):
    return BASE + Decimal(frame_number - 1) / Decimal("1000")


EXPECTED_ARP = [
    # frame, opcode, sender_ip, sender_mac, eth_src, matches, type
    (1, 1, "192.0.2.10", A, A, True, "sender_claim"),
    (2, 2, "192.0.2.20", B, B, True, "sender_claim"),
    (3, 1, "192.0.2.20", B, B, True, "sender_claim"),
    (4, 1, "0.0.0.0", C, C, True, "probe"),
    (5, 2, "192.0.2.20", D, D, True, "sender_claim"),
    (6, 2, "192.0.2.40", E_CLAIMED, E, False, "sender_claim"),
    (8, 2, "192.0.2.1", G, G, True, "sender_claim"),
]

# mac → valores esperados em GET /devices
EXPECTED_DEVICES = {
    A: dict(packets_sent=4, packets_received=6,
            bytes_sent=42 + 3 * 52, bytes_received=3 * 42 + 3 * 52,
            first_seen=ts(1), last_seen=ts(14),
            destination_only=False, locally_administered=False,
            ip_count=1, ips=["192.0.2.10"],
            arp_claim_count=1, arp_probe_count=0,
            arp_ethernet_mismatch_count=0, arp_shared_ip_count=0,
            vendor=("001B1B", "ieee-ma-l")),
    B: dict(packets_sent=2, packets_received=0,
            bytes_sent=84, bytes_received=0,
            first_seen=ts(2), last_seen=ts(3),
            destination_only=False, locally_administered=False,
            ip_count=1, ips=["192.0.2.20"],
            arp_claim_count=2, arp_probe_count=0,
            arp_ethernet_mismatch_count=0, arp_shared_ip_count=1,
            vendor=("8C1F64AFA", "ieee-ma-s")),
    C: dict(packets_sent=1, packets_received=0,
            bytes_sent=42, bytes_received=0,
            first_seen=ts(4), last_seen=ts(4),
            destination_only=False, locally_administered=True,
            ip_count=0, ips=[],
            arp_claim_count=0, arp_probe_count=1,
            arp_ethernet_mismatch_count=0, arp_shared_ip_count=0,
            vendor=None),
    D: dict(packets_sent=2, packets_received=0,
            bytes_sent=84, bytes_received=0,
            first_seen=ts(5), last_seen=ts(7),
            destination_only=False, locally_administered=True,
            ip_count=1, ips=["192.0.2.20"],
            arp_claim_count=1, arp_probe_count=0,
            arp_ethernet_mismatch_count=0, arp_shared_ip_count=1,
            vendor=None),
    E: dict(packets_sent=1, packets_received=0,
            bytes_sent=42, bytes_received=0,
            first_seen=ts(6), last_seen=ts(6),
            destination_only=False, locally_administered=True,
            ip_count=0, ips=[],
            arp_claim_count=0, arp_probe_count=0,
            arp_ethernet_mismatch_count=1, arp_shared_ip_count=0,
            vendor=None),
    G: dict(packets_sent=4, packets_received=1,
            bytes_sent=42 + 3 * 52, bytes_received=52,
            first_seen=ts(8), last_seen=ts(12),
            destination_only=False, locally_administered=True,
            ip_count=4,
            ips=["192.0.2.1", "198.51.100.1", "198.51.100.2",
                 "203.0.113.5"],
            arp_claim_count=1, arp_probe_count=0,
            arp_ethernet_mismatch_count=0, arp_shared_ip_count=0,
            vendor=None),
    F: dict(packets_sent=0, packets_received=1,
            bytes_sent=0, bytes_received=52,
            first_seen=ts(14), last_seen=ts(14),
            destination_only=True, locally_administered=True,
            ip_count=0, ips=[],
            arp_claim_count=0, arp_probe_count=0,
            arp_ethernet_mismatch_count=0, arp_shared_ip_count=0,
            vendor=None),
}

EXPECTED_ORDER = {
    "packets": [A, G, D, B, C, E, F],
    "mac": [A, G, C, D, E, F, B],
    "vendor": None,  # depende dos nomes da lista importada
    "first_seen": [A, B, C, D, E, G, F],
    "last_seen": [A, F, G, D, E, C, B],
}

# mac → {ip: (sources, packet_count, arp_claim_count,
#             mismatch_count, macs_claiming_ip)}
EXPECTED_IPS = {
    A: {"192.0.2.10": (["arp", "ip_source"], 3, 1, 0, 1)},
    B: {"192.0.2.20": (["arp"], 0, 2, 0, 2)},
    D: {"192.0.2.20": (["arp"], 0, 1, 0, 2)},
    G: {
        "192.0.2.1": (["arp"], 0, 1, 0, 1),
        "198.51.100.1": (["ip_source"], 1, 0, 0, 0),
        "198.51.100.2": (["ip_source"], 1, 0, 0, 0),
        "203.0.113.5": (["ip_source"], 1, 0, 0, 0),
    },
    C: {},
    E: {},
    F: {},
    # Só aparece como remetente ARP; não é um dispositivo da lista.
    E_CLAIMED: {"192.0.2.40": (["arp"], 0, 1, 1, 1)},
}


def assert_no_pending(connection):
    pending = connection.execute(
        """
        SELECT
            (SELECT COUNT(*) FROM analyses
             WHERE status IN ('queued', 'processing'))
          + (SELECT COUNT(*) FROM analysis_modules
             WHERE status IN ('queued', 'processing')) AS total
        """
    ).fetchone()["total"]

    check(
        pending == 0,
        "Existem trabalhos pendentes; parar os workers e "
        "concluir as filas antes de validar.",
    )


def vendor_organization(connection, prefix):
    row = connection.execute(
        """
        SELECT organization
        FROM mac_vendor_prefixes
        WHERE prefix = %s
        ORDER BY source_name
        LIMIT 1
        """,
        (prefix,),
    ).fetchone()

    check(
        row is not None,
        f"Prefixo {prefix} ausente. Importar a lista de fabricantes: "
        "python -m tools.import_mac_vendors",
    )

    return row["organization"]


def create_analysis(connection, capture_path, *, expired):
    capture_id = uuid4()
    analysis_id = uuid4()
    run_token = uuid4()

    data = capture_path.read_bytes()

    connection.execute(
        """
        INSERT INTO captures (
            capture_id, original_filename, file_size, sha256, storage_path
        )
        VALUES (%s, %s, %s, %s, NULL)
        """,
        (
            capture_id,
            f"devices-validation-{capture_id}.pcap",
            len(data),
            # SHA256 próprio: não colide com uma captura real igual.
            hashlib.sha256(data + capture_id.bytes).hexdigest(),
        ),
    )

    connection.execute(
        f"""
        INSERT INTO analyses (
            analysis_id, capture_id, status, run_token, worker_id,
            attempt_count, heartbeat_at, lease_expires_at
        )
        VALUES (
            %s, %s, 'processing', %s, 'devices-validation', 1,
            clock_timestamp(),
            clock_timestamp() + interval
                '{"-1 second" if expired else "10 minutes"}'
        )
        """,
        (analysis_id, capture_id, run_token),
    )

    job = {
        "analysis_id": analysis_id,
        "capture_id": capture_id,
        "run_token": run_token,
        "worker_id": "devices-validation",
        "attempt_count": 1,
    }

    return capture_id, job


def device_page(analysis_ids, **parameters):
    return api.list_devices(analysis_ids=analysis_ids, **parameters)


def all_devices(analysis_ids, sort):
    items = []
    offset = 0

    while True:
        page = device_page(
            analysis_ids, sort=sort, limit=2, offset=offset,
        )
        items.extend(page["items"])

        if not page["has_more"]:
            check(page["next_offset"] is None, "next_offset final inválido")
            return items

        check(page["next_offset"] == offset + 2, "next_offset inválido")
        offset = page["next_offset"]


def expect_http(status, function, **kwargs):
    try:
        function(**kwargs)
    except HTTPException as exc:
        check(
            exc.status_code == status,
            f"Esperado HTTP {status}, obtido {exc.status_code}",
        )
        return

    raise ValidationError(f"Esperado HTTP {status}, sem erro")


def validate_ingestion(connection, analysis_id):
    analysis = connection.execute(
        "SELECT status, packet_count, analysis_config FROM analyses "
        "WHERE analysis_id = %s",
        (analysis_id,),
    ).fetchone()

    check(analysis["status"] == "completed", "Ingestão não concluída")
    check(analysis["packet_count"] == 14, "Esperados 14 pacotes")

    config = analysis["analysis_config"]
    check(
        config["extractor_version"] == worker.EXTRACTOR_VERSION
        and config["arp_observations"] is True
        and config["arp_observation_count"] == len(EXPECTED_ARP),
        f"Configuração ARP inesperada: {config}",
    )

    rows = connection.execute(
        """
        SELECT packet_number, timestamp, opcode, host(sender_ip) AS ip,
               sender_mac::text AS mac, ethernet_src_mac::text AS eth,
               ethernet_source_matches, observation_type
        FROM arp_observations
        WHERE analysis_id = %s
        ORDER BY packet_number
        """,
        (analysis_id,),
    ).fetchall()

    actual = [
        (r["packet_number"], r["opcode"], r["ip"], r["mac"], r["eth"],
         r["ethernet_source_matches"], r["observation_type"])
        for r in rows
    ]

    check(actual == EXPECTED_ARP, f"Observações ARP inesperadas: {actual}")
    check(
        [r["timestamp"] for r in rows]
        == [ts(frame[0]) for frame in EXPECTED_ARP],
        "Tempos ARP inesperados",
    )

    print("1. Ingestão real e observações ARP: OK")


def validate_devices(connection, analysis_id):
    ids = [analysis_id]
    full = device_page(ids, sort="packets", limit=200, offset=0)

    check(full["total"] == len(EXPECTED_DEVICES), f"total {full['total']}")
    check(full["arp"] == {"available": True, "analyses_without_arp": []},
          f"Cobertura ARP inesperada: {full['arp']}")
    check(
        {s["source_name"] for s in full["vendor_sources"]}
        >= {"ieee-ma-l", "ieee-ma-s"},
        "Fontes de fabricantes em falta",
    )

    items = {item["mac"]: item for item in full["items"]}

    check(set(items) == set(EXPECTED_DEVICES),
          f"Dispositivos inesperados: {sorted(items)}")

    for mac, expected in EXPECTED_DEVICES.items():
        item = items[mac]

        for field, value in expected.items():
            if field == "vendor":
                continue

            check(item[field] == value,
                  f"{mac} {field}: esperado {value}, obtido {item[field]}")

        check(item["analysis_count"] == 1, f"{mac} analysis_count")

        if expected["vendor"] is None:
            check(item["vendor"] is None, f"{mac}: fabricante inesperado")
        else:
            prefix, source = expected["vendor"]
            check(
                item["vendor"] == {
                    "organization": vendor_organization(connection, prefix),
                    "prefix": prefix,
                    "source_name": source,
                },
                f"{mac}: fabricante {item['vendor']}",
            )

    # O bloco pai MA-L de B pertence à autoridade de registo:
    # confirma que venceu o prefixo mais longo (MA-S).
    check(
        vendor_organization(connection, "8C1F64")
        != items[B]["vendor"]["organization"],
        "O prefixo de 6 dígitos de B não distingue o teste",
    )

    print("2. Dispositivos, contagens, fabricantes e ARP: OK")

    for sort, expected_order in EXPECTED_ORDER.items():
        complete = device_page(ids, sort=sort, limit=200, offset=0)["items"]
        paged = all_devices(ids, sort)
        order = [item["mac"] for item in complete]

        check([item["mac"] for item in paged] == order,
              f"Paginação incoerente em {sort}")

        if expected_order is not None:
            check(order == expected_order,
                  f"Ordem {sort}: {order}")
        else:
            names = [
                (item["vendor"] or {}).get("organization")
                for item in complete
            ]
            known = [name for name in names if name is not None]
            check(known == sorted(known) and names[len(known):]
                  == [None] * (len(names) - len(known)),
                  f"Ordem por fabricante: {names}")

    print("3. Ordenações e paginação: OK")


def validate_ips(analysis_id):
    ids = [analysis_id]

    for mac, expected in EXPECTED_IPS.items():
        page = api.list_device_ips(
            mac=mac.upper().replace(":", "-"),
            analysis_ids=ids, limit=200, offset=0,
        )

        check(page["mac"] == mac, "MAC não normalizado")
        check(page["total"] == len(expected), f"{mac}: total {page['total']}")

        actual = {
            item["ip"]: (
                item["sources"], item["packet_count"],
                item["arp_claim_count"],
                item["arp_ethernet_mismatch_count"],
                item["macs_claiming_ip"],
            )
            for item in page["items"]
        }

        check(actual == expected, f"{mac}: IPs {actual}")
        check([item["ip"] for item in page["items"]]
              == sorted(expected, key=lambda ip: tuple(map(int, ip.split(".")))),
              f"{mac}: ordem dos IPs")

    # Paginação
    first = api.list_device_ips(mac=G, analysis_ids=ids, limit=3, offset=0)
    second = api.list_device_ips(mac=G, analysis_ids=ids, limit=3, offset=3)
    check(first["has_more"] and first["next_offset"] == 3
          and not second["has_more"] and len(second["items"]) == 1,
          "Paginação de IPs")

    print("4. IPs por dispositivo: OK")

    expect_http(422, api.list_device_ips, mac="00:1b:1b:00:00",
                analysis_ids=ids, limit=50, offset=0)
    expect_http(404, api.list_device_ips, mac="02:00:00:00:00:77",
                analysis_ids=ids, limit=50, offset=0)

    print("5. MAC inválido (422) e não observado (404): OK")


def validate_mixed(connection, analysis_id, reference_id):
    reference = connection.execute(
        "SELECT analysis_config FROM analyses WHERE analysis_id = %s "
        "AND status = 'completed'",
        (reference_id,),
    ).fetchone()
    check(reference is not None, "Referência inexistente ou não concluída")

    page = device_page([analysis_id, reference_id],
                       sort="packets", limit=200, offset=0)

    reference_has_arp = bool(
        reference["analysis_config"].get("arp_observations")
    )

    if reference_has_arp:
        check(page["arp"]["available"], "Cobertura ARP mista inesperada")
    else:
        check(
            page["arp"]["available"] is False
            and [row["analysis_id"]
                 for row in page["arp"]["analyses_without_arp"]]
            == [reference_id],
            f"Cobertura ARP: {page['arp']}",
        )

    check(page["total"] > len(EXPECTED_DEVICES),
          "Dispositivos da referência em falta na seleção combinada")
    check({item["mac"] for item in page["items"]} >= set(EXPECTED_DEVICES),
          "Dispositivos do teste em falta na seleção combinada")

    print("6. Seleção com análise sem ARP: OK")


def validate_rollback(connection, capture_path, created):
    capture_id, job = create_analysis(connection, capture_path, expired=True)
    created.append(capture_id)

    with tempfile.TemporaryDirectory(prefix="ot-v2-devices-") as directory:
        extracted = Path(directory) / "fields.tsv"
        version = worker.extract(capture_path, extracted)

        try:
            worker.ingest(connection, job, extracted, version)
        except worker.AnalysisLeaseLost:
            pass
        else:
            raise ValidationError("A ingestão com lease expirada publicou")

    counts = connection.execute(
        """
        SELECT
            (SELECT COUNT(*) FROM packet_summaries WHERE analysis_id = %s) AS s,
            (SELECT COUNT(*) FROM packet_details WHERE analysis_id = %s) AS d,
            (SELECT COUNT(*) FROM arp_observations WHERE analysis_id = %s) AS a
        """,
        (job["analysis_id"],) * 3,
    ).fetchone()

    check(counts == {"s": 0, "d": 0, "a": 0},
          f"Resultados parciais após falha: {counts}")

    print("7. Falha na publicação reverte resumos, detalhes e ARP: OK")


def validate(reference_id):
    created = []

    with worker.connect() as connection:
        connection.execute("SET statement_timeout = '30s'")
        assert_no_pending(connection)
        vendor_organization(connection, "001B1B")
        vendor_organization(connection, "8C1F64AFA")

        with tempfile.TemporaryDirectory(prefix="ot-v2-devices-") as directory:
            capture_path = Path(directory) / "devices_arp_validation.pcap"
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

                validate_ingestion(connection, analysis_id)
                validate_devices(connection, analysis_id)
                validate_ips(analysis_id)
                validate_mixed(connection, analysis_id, reference_id)
                validate_rollback(connection, capture_path, created)

            finally:
                if created:
                    connection.execute(
                        "DELETE FROM captures WHERE capture_id = ANY(%s)",
                        (created,),
                    )
                    print(f"Limpeza: {len(created)} capturas temporárias removidas")

    print("Validação da página Dispositivos concluída.")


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
