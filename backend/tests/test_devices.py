from decimal import Decimal
import hashlib
import unittest
from uuid import uuid4

from backend.devices import (
    IEEE_REGISTRIES,
    InvalidMac,
    InvalidVendorFile,
    arp_observation_row,
    mac_flags,
    normalize_mac,
    parse_vendor_csv,
    select_vendor,
    vendor_prefix_candidates,
)


MA_L, MA_M, MA_S, IAB = IEEE_REGISTRIES

HEADER = "Registry,Assignment,Organization Name,Organization Address\n"


class NormalizeMacTests(unittest.TestCase):
    def test_accepts_common_formats(self):
        for value in (
            "00:1B:1B:00:00:0A",
            "00-1b-1b-00-00-0a",
            "001b.1b00.000a",
            "001b1b00000a",
            " 00:1b:1b:00:00:0a ",
        ):
            self.assertEqual(normalize_mac(value), "00:1b:1b:00:00:0a")

    def test_rejects_invalid(self):
        for value in ("", "00:1b:1b:00:00", "00:1b:1b:00:00:0g",
                      "00:1b:1b:00:00:0a:ff", None, 12):
            with self.assertRaises(InvalidMac):
                normalize_mac(value)


class MacFlagsTests(unittest.TestCase):
    def test_unicast_global(self):
        self.assertEqual(
            mac_flags("00:1b:1b:00:00:0a"),
            {"group": False, "locally_administered": False},
        )

    def test_locally_administered(self):
        self.assertEqual(
            mac_flags("02:00:00:00:00:01"),
            {"group": False, "locally_administered": True},
        )

    def test_multicast_and_broadcast(self):
        self.assertTrue(mac_flags("01:00:5e:00:00:fb")["group"])
        self.assertTrue(mac_flags("33:33:00:00:00:01")["group"])
        self.assertEqual(
            mac_flags("ff:ff:ff:ff:ff:ff"),
            {"group": True, "locally_administered": True},
        )


class VendorLookupTests(unittest.TestCase):
    PREFIXES = {
        "8C1F64": ("IEEE Registration Authority", "ieee-ma-l"),
        "8C1F64AFA": ("Fabricante MA-S", "ieee-ma-s"),
        "001B1B": ("Fabricante MA-L", "ieee-ma-l"),
        "70B3D51": ("Fabricante MA-M", "ieee-ma-m"),
    }

    def test_candidates_longest_first(self):
        self.assertEqual(
            vendor_prefix_candidates("8c:1f:64:af:a1:23"),
            ["8C1F64AFA", "8C1F64A", "8C1F64"],
        )

    def test_longest_prefix_wins(self):
        self.assertEqual(
            select_vendor("8c:1f:64:af:a1:23", self.PREFIXES),
            {
                "organization": "Fabricante MA-S",
                "prefix": "8C1F64AFA",
                "source_name": "ieee-ma-s",
            },
        )

    def test_falls_back_to_parent_block(self):
        self.assertEqual(
            select_vendor("8c:1f:64:00:00:01", self.PREFIXES)["prefix"],
            "8C1F64",
        )

    def test_seven_digit_prefix(self):
        self.assertEqual(
            select_vendor("70:b3:d5:1f:00:01", self.PREFIXES)["prefix"],
            "70B3D51",
        )

    def test_unknown(self):
        self.assertIsNone(select_vendor("02:00:00:00:00:01", self.PREFIXES))


class ParseVendorCsvTests(unittest.TestCase):
    def test_valid_file_with_quoted_commas(self):
        data = (
            HEADER
            + 'MA-L,001B1B,"Siemens AG,",Karlsruhe DE\n'
            + 'MA-L,286fb9,"Nokia Shanghai Bell Co., Ltd.","Road,1 CN"\n'
        ).encode()

        result = parse_vendor_csv(data, MA_L)

        self.assertEqual(
            result.entries,
            [
                ("001B1B", "Siemens AG,"),
                ("286FB9", "Nokia Shanghai Bell Co., Ltd."),
            ],
        )
        self.assertEqual(result.duplicates, [])
        self.assertEqual(result.sha256, hashlib.sha256(data).hexdigest())

    def test_duplicates_keep_first(self):
        data = (
            HEADER
            + "MA-L,0001C8,Primeiro,x\n"
            + "MA-L,0001C8,Segundo,y\n"
        ).encode()

        result = parse_vendor_csv(data, MA_L)

        self.assertEqual(result.entries, [("0001C8", "Primeiro")])
        self.assertEqual(result.duplicates, ["0001C8"])

    def test_utf8_bom_and_accents(self):
        data = (
            "﻿" + HEADER + "MA-S,8C1F64AFA,Fábrica Ç,Lisboa\n"
        ).encode("utf-8")

        self.assertEqual(
            parse_vendor_csv(data, MA_S).entries,
            [("8C1F64AFA", "Fábrica Ç")],
        )

    def test_rejects_wrong_header(self):
        with self.assertRaises(InvalidVendorFile):
            parse_vendor_csv(b"a,b,c,d\nMA-L,001B1B,x,y\n", MA_L)

    def test_rejects_wrong_registry(self):
        data = (HEADER + "MA-M,001B1B1,x,y\n").encode()

        with self.assertRaises(InvalidVendorFile):
            parse_vendor_csv(data, MA_L)

    def test_rejects_wrong_length(self):
        data = (HEADER + "MA-M,001B1B,x,y\n").encode()

        with self.assertRaises(InvalidVendorFile):
            parse_vendor_csv(data, MA_M)

    def test_rejects_non_hex(self):
        data = (HEADER + "IAB,0050C2XYZ,x,y\n").encode()

        with self.assertRaises(InvalidVendorFile):
            parse_vendor_csv(data, IAB)

    def test_rejects_wrong_column_count(self):
        data = (HEADER + "MA-L,001B1B,x\n").encode()

        with self.assertRaises(InvalidVendorFile):
            parse_vendor_csv(data, MA_L)

    def test_rejects_non_utf8(self):
        data = HEADER.encode() + b"MA-L,001B1B,F\xe1brica,x\n"

        with self.assertRaises(InvalidVendorFile):
            parse_vendor_csv(data, MA_L)


def frame(**values):
    fields = {
        "frame.number": ["7"],
        "frame.time_epoch": ["1700800000.123456789"],
        "eth.src": [],
        "arp.opcode": [],
        "arp.src.hw_mac": [],
        "arp.src.proto_ipv4": [],
        "arp.dst.proto_ipv4": [],
    }
    fields.update(values)
    return fields


class ArpObservationRowTests(unittest.TestCase):
    analysis_id = uuid4()

    def row(self, **values):
        return arp_observation_row(self.analysis_id, frame(**values))

    def test_sender_claim_matching_ethernet(self):
        self.assertEqual(
            self.row(**{
                "eth.src": ["00:1B:1B:00:00:0A"],
                "arp.opcode": ["2"],
                "arp.src.hw_mac": ["00:1b:1b:00:00:0a"],
                "arp.src.proto_ipv4": ["192.0.2.10"],
            }),
            (
                self.analysis_id,
                7,
                Decimal("1700800000.123456789"),
                2,
                "192.0.2.10",
                "00:1b:1b:00:00:0a",
                "00:1b:1b:00:00:0a",
                True,
                "sender_claim",
            ),
        )

    def test_probe(self):
        row = self.row(**{
            "eth.src": ["02:00:00:00:00:0c"],
            "arp.opcode": ["1"],
            "arp.src.hw_mac": ["02:00:00:00:00:0c"],
            "arp.src.proto_ipv4": ["0.0.0.0"],
        })

        self.assertEqual(row[4], "0.0.0.0")
        self.assertEqual(row[8], "probe")

    def test_ethernet_mismatch(self):
        row = self.row(**{
            "eth.src": ["02:00:00:00:00:0e"],
            "arp.opcode": ["2"],
            "arp.src.hw_mac": ["02:00:00:00:00:0f"],
            "arp.src.proto_ipv4": ["192.0.2.40"],
        })

        self.assertEqual(row[5], "02:00:00:00:00:0f")
        self.assertEqual(row[6], "02:00:00:00:00:0e")
        self.assertIs(row[7], False)

    def test_without_ethernet_header(self):
        row = self.row(**{
            "arp.opcode": ["1"],
            "arp.src.hw_mac": ["02:00:00:00:00:0c"],
            "arp.src.proto_ipv4": ["192.0.2.30"],
        })

        self.assertIsNone(row[6])
        self.assertIsNone(row[7])

    def test_first_occurrence_used(self):
        row = self.row(**{
            "arp.opcode": ["1", "2"],
            "arp.src.hw_mac": ["02:00:00:00:00:0c", "02:00:00:00:00:0d"],
            "arp.src.proto_ipv4": ["192.0.2.30", "192.0.2.31"],
        })

        self.assertEqual(row[3:6], (1, "192.0.2.30", "02:00:00:00:00:0c"))

    def test_ignored_frames(self):
        cases = [
            {},  # sem ARP
            {   # opcode 3 (RARP)
                "arp.opcode": ["3"],
                "arp.src.hw_mac": ["02:00:00:00:00:0d"],
                "arp.src.proto_ipv4": ["192.0.2.21"],
            },
            {   # hardware não Ethernet: sem MAC do remetente
                "arp.opcode": ["1"],
                "arp.src.proto_ipv4": ["192.0.2.21"],
            },
            {   # protocolo não IPv4
                "arp.opcode": ["1"],
                "arp.src.hw_mac": ["02:00:00:00:00:0d"],
            },
            {   # valor inválido
                "arp.opcode": ["1"],
                "arp.src.hw_mac": ["02:00:00:00:00:0d"],
                "arp.src.proto_ipv4": ["999.0.0.1"],
            },
        ]

        for values in cases:
            with self.subTest(values=values):
                self.assertIsNone(self.row(**values))


if __name__ == "__main__":
    unittest.main()
