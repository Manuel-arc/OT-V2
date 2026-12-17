"""
Comunicações entre IPs (funções puras, sem base de dados).

Uma conversa é um par não ordenado de IPs, com os dois sentidos:
"a" é o menor dos dois endereços na ordenação do PostgreSQL para
INET (IPv4 antes de IPv6) e "b" o maior. Pacotes sem IP de origem
ou de destino (ex.: ARP, Profinet DCP) ficam de fora e são contados
à parte.
"""

from dataclasses import dataclass
from ipaddress import ip_address

from .packet_filters import (
    AddressFilter,
    InvalidPacketFilter,
    parse_address,
    parse_protocols,
)


MAX_MIN_PACKETS = 2_147_483_647

# Apenas fragmentos definidos pela aplicação.
COMMUNICATION_ORDER_SQL = {
    "packets": "packet_count DESC, ip_a, ip_b",
    "bytes": "byte_count DESC, ip_a, ip_b",
    "first_seen": "first_seen, ip_a, ip_b",
    "last_seen": "last_seen DESC, ip_a, ip_b",
    "address": "ip_a, ip_b",
}

# Par de IPs normalizado ao nível de cada pacote.
PAIR_SQL = (
    "LEAST({alias}.src_ip, {alias}.dst_ip) AS ip_a, "
    "GREATEST({alias}.src_ip, {alias}.dst_ip) AS ip_b"
)


class InvalidCommunicationFilter(ValueError):
    pass


@dataclass(frozen=True)
class CommunicationFilters:
    address: AddressFilter | None = None
    protocols: tuple = ()
    min_packets: int = 1

    @property
    def active(self):
        return bool(self.address or self.protocols or self.min_packets > 1)

    def as_dict(self):
        return {
            "address": self.address.display() if self.address else None,
            "protocols": list(self.protocols),
            "min_packets": self.min_packets,
        }

    def packet_conditions(self, alias="p"):
        """Condições aplicadas a cada pacote antes da agregação."""

        conditions = [
            f"{alias}.src_ip IS NOT NULL",
            f"{alias}.dst_ip IS NOT NULL",
        ]
        parameters = []

        if self.protocols:
            conditions.append(
                f"COALESCE({alias}.primary_protocol, 'unknown')"
                " = ANY(%s::text[])"
            )
            parameters.append(list(self.protocols))

        if self.address:
            # Num par fixo, "algum dos IPs pertence à rede" equivale
            # a testar a origem ou o destino de cada pacote.
            conditions.append(
                f"({alias}.src_ip <<= %s::inet"
                f" OR {alias}.dst_ip <<= %s::inet)"
            )
            parameters.extend([self.address.value, self.address.value])

        return conditions, parameters


def build_communication_filters(address=None, protocols=None, min_packets=1):
    try:
        parsed_address = parse_address(address, "Endereço")
        parsed_protocols = parse_protocols(protocols)
    except InvalidPacketFilter as error:
        raise InvalidCommunicationFilter(str(error))

    if parsed_address is not None and parsed_address.kind != "ip":
        raise InvalidCommunicationFilter(
            "Endereço: indica um IP ou uma rede CIDR "
            "(as comunicações são entre IPs)."
        )

    if (
        type(min_packets) is not int
        or not 1 <= min_packets <= MAX_MIN_PACKETS
    ):
        raise InvalidCommunicationFilter(
            "Mínimo de pacotes: valor inválido."
        )

    return CommunicationFilters(
        address=parsed_address,
        protocols=parsed_protocols,
        min_packets=min_packets,
    )


def normalize_pair(first, second):
    """Validar dois IPs individuais e devolvê-los na ordem (a, b)."""

    try:
        addresses = [ip_address(str(value).strip()) for value in (first, second)]
    except ValueError:
        raise InvalidCommunicationFilter(
            "Indica dois endereços IP individuais."
        )

    # Mesma ordem do INET no PostgreSQL: família e depois valor.
    addresses.sort(key=lambda value: (value.version, int(value)))

    return str(addresses[0]), str(addresses[1])
