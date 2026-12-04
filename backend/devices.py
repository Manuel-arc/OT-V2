"""
Funções puras da página Dispositivos.

- Classificação de endereços MAC (multicast/broadcast, administração local).
- Leitura dos ficheiros CSV do registo IEEE (MA-L, MA-M, MA-S, IAB).
- Procura do fabricante pelo prefixo mais longo.
- Conversão dos campos ARP extraídos pelo TShark em observações.

Uma associação ARP é apenas uma afirmação observada no tráfego.
Não confirma a identidade de um equipamento.
"""

import csv
from dataclasses import dataclass
from decimal import Decimal
import hashlib
from ipaddress import IPv4Address
import re


# ============================================================
# ENDEREÇOS MAC
# ============================================================

_MAC_SEPARATORS = re.compile(r"[:\-.]")
_MAC_HEX = re.compile(r"^[0-9a-f]{12}$")


class InvalidMac(ValueError):
    pass


def normalize_mac(value):
    """
    Normalizar um MAC para 'aa:bb:cc:dd:ee:ff'.

    Aceita separadores ':', '-' ou '.', ou nenhum separador.
    """

    if not isinstance(value, str):
        raise InvalidMac("MAC inválido")

    digits = _MAC_SEPARATORS.sub("", value.strip().lower())

    if not _MAC_HEX.match(digits):
        raise InvalidMac("MAC inválido")

    return ":".join(
        digits[index:index + 2]
        for index in range(0, 12, 2)
    )


def mac_flags(mac):
    """
    Bits do primeiro octeto:
    - bit 0 (I/G): endereço de grupo (multicast ou broadcast);
    - bit 1 (U/L): endereço administrado localmente
      (frequente em MACs aleatórios ou virtuais).
    """

    first_octet = int(normalize_mac(mac)[:2], 16)

    return {
        "group": bool(first_octet & 0x01),
        "locally_administered": bool(first_octet & 0x02),
    }


def vendor_prefix_candidates(mac):
    """Prefixos a procurar, do mais longo para o mais curto."""

    digits = normalize_mac(mac).replace(":", "").upper()

    return [digits[:9], digits[:7], digits[:6]]


def select_vendor(mac, prefixes):
    """
    Escolher o fabricante pelo prefixo mais longo.

    prefixes: dicionário prefixo → (organização, fonte).
    Usado nos testes como referência da consulta SQL da API.
    """

    for candidate in vendor_prefix_candidates(mac):
        if candidate in prefixes:
            organization, source_name = prefixes[candidate]

            return {
                "organization": organization,
                "prefix": candidate,
                "source_name": source_name,
            }

    return None


# ============================================================
# REGISTO IEEE
# ============================================================

@dataclass(frozen=True)
class VendorRegistry:
    source_name: str
    file_name: str
    registry: str
    prefix_length: int


IEEE_REGISTRIES = (
    VendorRegistry("ieee-ma-l", "oui.csv", "MA-L", 6),
    VendorRegistry("ieee-ma-m", "mam.csv", "MA-M", 7),
    VendorRegistry("ieee-ma-s", "oui36.csv", "MA-S", 9),
    VendorRegistry("ieee-iab", "iab.csv", "IAB", 9),
)

IEEE_HEADER = [
    "Registry",
    "Assignment",
    "Organization Name",
    "Organization Address",
]


class InvalidVendorFile(ValueError):
    pass


@dataclass
class ParsedRegistry:
    entries: list
    duplicates: list
    sha256: str


def parse_vendor_csv(data, registry):
    """
    Ler um ficheiro CSV do IEEE já carregado em bytes.

    Devolve as entradas (prefixo, organização) por ordem do ficheiro.
    Atribuições repetidas mantêm a primeira ocorrência e são
    devolvidas em duplicates.

    Qualquer linha com registo, comprimento ou carácter inesperado
    invalida o ficheiro inteiro: não se importa uma lista parcial.
    """

    sha256 = hashlib.sha256(data).hexdigest()

    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InvalidVendorFile(
            f"{registry.file_name}: codificação não é UTF-8"
        ) from exc

    reader = csv.reader(text.splitlines())
    header = next(reader, None)

    if header != IEEE_HEADER:
        raise InvalidVendorFile(
            f"{registry.file_name}: cabeçalho inesperado"
        )

    pattern = re.compile(
        rf"^[0-9A-F]{{{registry.prefix_length}}}$"
    )

    entries = []
    seen = set()
    duplicates = []

    for line_number, row in enumerate(reader, start=2):
        if not row:
            continue

        if len(row) != len(IEEE_HEADER):
            raise InvalidVendorFile(
                f"{registry.file_name}: linha {line_number} "
                "com número de colunas inesperado"
            )

        registry_name, assignment, organization, _address = row
        prefix = assignment.strip().upper()

        if registry_name.strip() != registry.registry:
            raise InvalidVendorFile(
                f"{registry.file_name}: linha {line_number} "
                f"com registo {registry_name!r}"
            )

        if not pattern.match(prefix):
            raise InvalidVendorFile(
                f"{registry.file_name}: linha {line_number} "
                "com atribuição inválida"
            )

        if prefix in seen:
            duplicates.append(prefix)
            continue

        seen.add(prefix)
        entries.append((prefix, organization.strip()))

    return ParsedRegistry(
        entries=entries,
        duplicates=duplicates,
        sha256=sha256,
    )


# ============================================================
# OBSERVAÇÕES ARP
# ============================================================

ARP_FIELDS = [
    "arp.opcode",
    "arp.src.hw_mac",
    "arp.src.proto_ipv4",
    "arp.dst.proto_ipv4",
]

ARP_PROBE_SENDER = IPv4Address("0.0.0.0")


def _first(fields, name):
    occurrences = fields.get(name) or []
    return occurrences[0] if occurrences else None


def arp_observation_row(analysis_id, fields):
    """
    Converter os campos de um frame numa linha de arp_observations.

    Devolve None quando o frame não tem uma mensagem ARP Ethernet/IPv4
    com opcode 1 (pedido) ou 2 (resposta).

    - probe: remetente 0.0.0.0 (verificação de endereço, RFC 5227);
      não representa uma associação MAC/IP.
    - sender_claim: o remetente afirma usar o IP indicado.
    - ethernet_source_matches: compara apenas o MAC de origem Ethernet
      com o MAC do remetente ARP do mesmo frame; None quando não existe
      cabeçalho Ethernet. Não é confirmação de identidade.
    """

    opcode = _first(fields, "arp.opcode")
    sender_mac = _first(fields, "arp.src.hw_mac")
    sender_ip = _first(fields, "arp.src.proto_ipv4")

    if opcode is None or sender_mac is None or sender_ip is None:
        return None

    try:
        opcode = int(opcode)
        sender_mac = normalize_mac(sender_mac)
        sender_ip = IPv4Address(sender_ip)
    except ValueError:
        return None

    if opcode not in (1, 2):
        return None

    ethernet_src = _first(fields, "eth.src")

    if ethernet_src is not None:
        try:
            ethernet_src = normalize_mac(ethernet_src)
        except InvalidMac:
            ethernet_src = None

    return (
        analysis_id,
        int(_first(fields, "frame.number")),
        Decimal(_first(fields, "frame.time_epoch")),
        opcode,
        str(sender_ip),
        sender_mac,
        ethernet_src,
        (
            ethernet_src == sender_mac
            if ethernet_src is not None
            else None
        ),
        (
            "probe"
            if sender_ip == ARP_PROBE_SENDER
            else "sender_claim"
        ),
    )
