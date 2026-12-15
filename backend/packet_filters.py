"""
Filtros da tabela de pacotes (funções puras, sem base de dados).

Os filtros combinam-se com AND. Dentro do filtro de protocolo,
os valores combinam-se com OR. Origem e destino aceitam um IP,
uma rede CIDR ou um endereço MAC.
"""

from dataclasses import dataclass
from ipaddress import ip_network
import hashlib
import json

from .devices import InvalidMac, normalize_mac


MAX_PROTOCOLS = 20
MAX_PROTOCOL_LENGTH = 64
MAX_ADDRESS_LENGTH = 64
MAX_SIZE = 2_147_483_647

# Expressão igual à usada na ordenação e no índice 022.
PROTOCOL_EXPRESSION = "COALESCE({alias}.primary_protocol, 'unknown')"

# Apenas nomes de colunas definidos pela aplicação.
ADDRESS_COLUMNS = {
    "source": ("src_ip", "src_mac"),
    "destination": ("dst_ip", "dst_mac"),
}


class InvalidPacketFilter(ValueError):
    pass


@dataclass(frozen=True)
class AddressFilter:
    kind: str  # "ip" ou "mac"
    value: str  # rede normalizada ("192.0.2.0/24") ou MAC

    def display(self):
        """IP isolado sem prefixo; redes em notação CIDR."""

        if self.kind == "ip":
            network = ip_network(self.value)

            if network.prefixlen == network.max_prefixlen:
                return str(network.network_address)

        return self.value


def parse_address(value, label):
    """Interpretar um endereço como MAC, IP ou rede CIDR."""

    text = value.strip() if isinstance(value, str) else ""

    if not text:
        return None

    if len(text) > MAX_ADDRESS_LENGTH:
        raise InvalidPacketFilter(f"{label}: valor demasiado longo.")

    try:
        return AddressFilter("mac", normalize_mac(text))
    except InvalidMac:
        pass

    try:
        # strict=False aceita "192.0.2.10/24" e normaliza a rede.
        network = ip_network(text, strict=False)
    except ValueError:
        raise InvalidPacketFilter(
            f"{label}: indica um IP, uma rede CIDR ou um endereço MAC."
        )

    return AddressFilter("ip", str(network))


def parse_protocols(values):
    protocols = set()

    for value in values or []:
        text = value.strip() if isinstance(value, str) else ""

        if not text:
            continue

        if len(text) > MAX_PROTOCOL_LENGTH:
            raise InvalidPacketFilter("Protocolo: nome demasiado longo.")

        protocols.add(text)

    if len(protocols) > MAX_PROTOCOLS:
        raise InvalidPacketFilter(
            f"Protocolo: no máximo {MAX_PROTOCOLS} valores."
        )

    return tuple(sorted(protocols))


@dataclass(frozen=True)
class PacketFilters:
    protocols: tuple = ()
    min_size: int | None = None
    max_size: int | None = None
    source: AddressFilter | None = None
    destination: AddressFilter | None = None

    @property
    def active(self):
        return bool(
            self.protocols
            or self.min_size is not None
            or self.max_size is not None
            or self.source
            or self.destination
        )

    def as_dict(self):
        return {
            "protocols": list(self.protocols),
            "min_size": self.min_size,
            "max_size": self.max_size,
            "source": self.source.display() if self.source else None,
            "source_type": self.source.kind if self.source else None,
            "destination": (
                self.destination.display() if self.destination else None
            ),
            "destination_type": (
                self.destination.kind if self.destination else None
            ),
        }

    def signature(self):
        """Identificador estável para associar cursores aos filtros."""

        if not self.active:
            return None

        content = json.dumps(
            self.as_dict(),
            sort_keys=True,
            separators=(",", ":"),
        )

        return hashlib.sha256(content.encode("utf-8")).hexdigest()

    def conditions(self, alias="p"):
        """Devolver fragmentos SQL e respetivos parâmetros."""

        conditions = []
        parameters = []

        if self.protocols:
            conditions.append(
                PROTOCOL_EXPRESSION.format(alias=alias)
                + " = ANY(%s::text[])"
            )
            parameters.append(list(self.protocols))

        if self.min_size is not None:
            conditions.append(f"{alias}.wire_length >= %s")
            parameters.append(self.min_size)

        if self.max_size is not None:
            conditions.append(f"{alias}.wire_length <= %s")
            parameters.append(self.max_size)

        for direction in ("source", "destination"):
            address = getattr(self, direction)

            if address is None:
                continue

            ip_column, mac_column = ADDRESS_COLUMNS[direction]

            if address.kind == "mac":
                conditions.append(f"{alias}.{mac_column} = %s::macaddr")
            else:
                conditions.append(f"{alias}.{ip_column} <<= %s::inet")

            parameters.append(address.value)

        return conditions, parameters


def build_packet_filters(
    protocols=None,
    min_size=None,
    max_size=None,
    source=None,
    destination=None,
):
    for label, value in (("Tamanho mínimo", min_size),
                         ("Tamanho máximo", max_size)):
        if value is not None and (
            type(value) is not int or not 0 <= value <= MAX_SIZE
        ):
            raise InvalidPacketFilter(f"{label}: valor inválido.")

    if (
        min_size is not None
        and max_size is not None
        and min_size > max_size
    ):
        raise InvalidPacketFilter(
            "O tamanho mínimo não pode ser maior do que o máximo."
        )

    return PacketFilters(
        protocols=parse_protocols(protocols),
        min_size=min_size,
        max_size=max_size,
        source=parse_address(source, "Origem"),
        destination=parse_address(destination, "Destino"),
    )
