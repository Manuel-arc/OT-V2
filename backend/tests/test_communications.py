import unittest

from backend.communications import (
    COMMUNICATION_ORDER_SQL,
    InvalidCommunicationFilter,
    build_communication_filters,
    normalize_pair,
)


class BuildCommunicationFiltersTests(unittest.TestCase):
    def test_defaults_inactive(self):
        filters = build_communication_filters()

        self.assertFalse(filters.active)
        self.assertEqual(
            filters.as_dict(),
            {"address": None, "protocols": [], "min_packets": 1},
        )
        self.assertEqual(
            filters.packet_conditions("p"),
            (["p.src_ip IS NOT NULL", "p.dst_ip IS NOT NULL"], []),
        )

    def test_address_network_normalized(self):
        filters = build_communication_filters(address="10.0.0.77/24")

        self.assertTrue(filters.active)
        self.assertEqual(filters.as_dict()["address"], "10.0.0.0/24")

        conditions, parameters = filters.packet_conditions("p")

        self.assertEqual(
            conditions[-1],
            "(p.src_ip <<= %s::inet OR p.dst_ip <<= %s::inet)",
        )
        self.assertEqual(parameters, ["10.0.0.0/24", "10.0.0.0/24"])

    def test_single_ip_displayed_without_prefix(self):
        self.assertEqual(
            build_communication_filters(address="10.0.0.1").as_dict()["address"],
            "10.0.0.1",
        )

    def test_mac_rejected(self):
        with self.assertRaises(InvalidCommunicationFilter):
            build_communication_filters(address="00:1b:1b:00:00:0a")

    def test_invalid_address(self):
        with self.assertRaises(InvalidCommunicationFilter):
            build_communication_filters(address="10.0.0.300")

    def test_protocols(self):
        filters = build_communication_filters(protocols=["tcp", "modbus", "tcp"])

        self.assertEqual(filters.protocols, ("modbus", "tcp"))
        conditions, parameters = filters.packet_conditions("p")
        self.assertEqual(
            conditions[-1],
            "COALESCE(p.primary_protocol, 'unknown') = ANY(%s::text[])",
        )
        self.assertEqual(parameters, [["modbus", "tcp"]])

    def test_min_packets(self):
        self.assertTrue(build_communication_filters(min_packets=2).active)

        for value in (0, -1, 1.5, "2", None):
            with self.subTest(value=value):
                with self.assertRaises(InvalidCommunicationFilter):
                    build_communication_filters(min_packets=value)


class NormalizePairTests(unittest.TestCase):
    def test_orders_ipv4(self):
        self.assertEqual(
            normalize_pair("10.0.0.2", "10.0.0.10"),
            ("10.0.0.2", "10.0.0.10"),
        )
        self.assertEqual(
            normalize_pair("10.0.0.10", "10.0.0.2"),
            ("10.0.0.2", "10.0.0.10"),
        )

    def test_ipv4_before_ipv6(self):
        self.assertEqual(
            normalize_pair("2001:db8::1", "255.255.255.255"),
            ("255.255.255.255", "2001:db8::1"),
        )

    def test_same_ip(self):
        self.assertEqual(
            normalize_pair("10.0.0.1", " 10.0.0.1 "),
            ("10.0.0.1", "10.0.0.1"),
        )

    def test_rejects_networks_and_garbage(self):
        for pair in (("10.0.0.0/24", "10.0.0.1"), ("x", "10.0.0.1")):
            with self.subTest(pair=pair):
                with self.assertRaises(InvalidCommunicationFilter):
                    normalize_pair(*pair)


class OrderTests(unittest.TestCase):
    def test_every_order_is_deterministic(self):
        for sql in COMMUNICATION_ORDER_SQL.values():
            self.assertTrue(sql.endswith("ip_a, ip_b"), sql)


if __name__ == "__main__":
    unittest.main()
