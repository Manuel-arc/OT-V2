import unittest

from backend.packet_filters import (
    AddressFilter,
    InvalidPacketFilter,
    build_packet_filters,
    parse_address,
)


class ParseAddressTests(unittest.TestCase):
    def test_mac_formats(self):
        for value in ("00:1B:1B:00:00:0A", "00-1b-1b-00-00-0a",
                      "001b.1b00.000a", " 001b1b00000a "):
            self.assertEqual(
                parse_address(value, "Origem"),
                AddressFilter("mac", "00:1b:1b:00:00:0a"),
            )

    def test_single_ipv4(self):
        address = parse_address("192.0.2.10", "Origem")

        self.assertEqual(address, AddressFilter("ip", "192.0.2.10/32"))
        self.assertEqual(address.display(), "192.0.2.10")

    def test_network_is_normalized(self):
        address = parse_address("192.0.2.77/24", "Origem")

        self.assertEqual(address.value, "192.0.2.0/24")
        self.assertEqual(address.display(), "192.0.2.0/24")

    def test_ipv6(self):
        self.assertEqual(
            parse_address("2001:DB8::1", "Destino").display(),
            "2001:db8::1",
        )
        self.assertEqual(
            parse_address("2001:db8::/32", "Destino").value,
            "2001:db8::/32",
        )

    def test_blank_is_absent(self):
        for value in (None, "", "   "):
            self.assertIsNone(parse_address(value, "Origem"))

    def test_invalid(self):
        for value in ("192.0.2.300", "abc", "192.0.2.0/33",
                      "00:1b:1b:00:00", "x" * 65):
            with self.subTest(value=value):
                with self.assertRaises(InvalidPacketFilter):
                    parse_address(value, "Origem")


class BuildPacketFiltersTests(unittest.TestCase):
    def test_empty_is_inactive(self):
        filters = build_packet_filters(protocols=[" ", ""])

        self.assertFalse(filters.active)
        self.assertIsNone(filters.signature())
        self.assertEqual(filters.conditions(), ([], []))

    def test_protocols_deduplicated_and_sorted(self):
        filters = build_packet_filters(
            protocols=["tcp", "modbus", " tcp "],
        )

        self.assertEqual(filters.protocols, ("modbus", "tcp"))

    def test_too_many_protocols(self):
        with self.assertRaises(InvalidPacketFilter):
            build_packet_filters(protocols=[f"p{i}" for i in range(21)])

    def test_size_range(self):
        build_packet_filters(min_size=60, max_size=60)

        with self.assertRaises(InvalidPacketFilter):
            build_packet_filters(min_size=61, max_size=60)

        with self.assertRaises(InvalidPacketFilter):
            build_packet_filters(min_size=-1)

    def test_signature_independent_of_input_form(self):
        first = build_packet_filters(
            protocols=["tcp", "modbus"],
            source="192.0.2.10",
            destination="00-1B-1B-00-00-0A",
        )
        second = build_packet_filters(
            protocols=["modbus", "tcp", "tcp"],
            source="192.0.2.10/32",
            destination="00:1b:1b:00:00:0a",
        )

        self.assertEqual(first.signature(), second.signature())
        self.assertNotEqual(
            first.signature(),
            build_packet_filters(protocols=["tcp"]).signature(),
        )

    def test_conditions(self):
        filters = build_packet_filters(
            protocols=["modbus"],
            min_size=50,
            max_size=70,
            source="192.0.2.0/24",
            destination="00:1b:1b:00:00:0a",
        )

        conditions, parameters = filters.conditions("p")

        self.assertEqual(
            conditions,
            [
                "COALESCE(p.primary_protocol, 'unknown') = ANY(%s::text[])",
                "p.wire_length >= %s",
                "p.wire_length <= %s",
                "p.src_ip <<= %s::inet",
                "p.dst_mac = %s::macaddr",
            ],
        )
        self.assertEqual(
            parameters,
            [["modbus"], 50, 70, "192.0.2.0/24", "00:1b:1b:00:00:0a"],
        )

    def test_as_dict(self):
        self.assertEqual(
            build_packet_filters(
                source="192.0.2.10",
                destination="02:00:00:00:00:01",
            ).as_dict(),
            {
                "protocols": [],
                "min_size": None,
                "max_size": None,
                "source": "192.0.2.10",
                "source_type": "ip",
                "destination": "02:00:00:00:00:01",
                "destination_type": "mac",
            },
        )


if __name__ == "__main__":
    unittest.main()
