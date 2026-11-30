import unittest
from decimal import Decimal

from backend.compute_modbus import (
    find_exception_request,
    parse_message,
    validate_pair,
)


def make_message(
    response=False,
    exception=False,
    address=100,
    and_mask="0xff00",
    or_mask="0x0055",
):
    fields = {
        "mbtcp.trans_id": ["400"],
        "mbtcp.unit_id": ["1"],
        "modbus.func_code": ["22"],
        "modbus.exception": [
            "True" if exception else "False"
        ],
    }

    if exception:
        # Simular exceção sem referência explícita do TShark.
        fields["modbus.exception_code"] = ["2"]

    else:
        fields["modbus.reference_num"] = [str(address)]
        fields["modbus.and_mask"] = [and_mask]
        fields["modbus.or_mask"] = [or_mask]

        if response:
            fields["modbus.request_frame"] = ["1"]

    return {
        "packet_number": 2 if response else 1,
        "timestamp": Decimal(
            "1000.001000000"
            if response
            else "1000.000000000"
        ),
        "src_ip": (
            "192.0.2.20" if response else "192.0.2.10"
        ),
        "dst_ip": (
            "192.0.2.10" if response else "192.0.2.20"
        ),
        "src_port": 502 if response else 40000,
        "dst_port": 40000 if response else 502,
        "tcp_stream_id": 0,
        "extracted_fields": fields,
    }


class MaskWritePairTests(unittest.TestCase):
    def test_normal_pair(self):
        request = parse_message(make_message())
        response = parse_message(
            make_message(response=True)
        )

        self.assertEqual(request["kind"], "request")
        self.assertEqual(response["kind"], "response")
        self.assertEqual(request["quantity"], 1)

        self.assertEqual(request["and_mask"], 65280)
        self.assertEqual(request["or_mask"], 85)

        self.assertEqual(
            validate_pair(request, response),
            [],
        )

    def test_mask_limits(self):
        for and_mask, or_mask in (
            ("0x0000", "0x0000"),
            ("0xffff", "0xffff"),
            ("0xffff", "0x0000"),
            ("0x0000", "0xffff"),
        ):
            with self.subTest(
                and_mask=and_mask,
                or_mask=or_mask,
            ):
                request = parse_message(
                    make_message(
                        and_mask=and_mask,
                        or_mask=or_mask,
                    )
                )

                response = parse_message(
                    make_message(
                        response=True,
                        and_mask=and_mask,
                        or_mask=or_mask,
                    )
                )

                self.assertEqual(
                    validate_pair(request, response),
                    [],
                )

    def test_different_echoed_address_is_rejected(self):
        request = parse_message(make_message())

        response = parse_message(
            make_message(
                response=True,
                address=101,
            )
        )

        self.assertIn(
            "Endereço ecoado diferente do endereço solicitado",
            validate_pair(request, response),
        )

    def test_different_echoed_and_mask_is_rejected(self):
        request = parse_message(make_message())

        response = parse_message(
            make_message(
                response=True,
                and_mask="0x0000",
            )
        )

        self.assertIn(
            "Máscara AND ecoada diferente da solicitada",
            validate_pair(request, response),
        )

    def test_different_echoed_or_mask_is_rejected(self):
        request = parse_message(make_message())

        response = parse_message(
            make_message(
                response=True,
                or_mask="0x00aa",
            )
        )

        self.assertIn(
            "Máscara OR ecoada diferente da solicitada",
            validate_pair(request, response),
        )

    def test_exception_without_explicit_reference(self):
        request = parse_message(make_message())

        response = parse_message(
            make_message(
                response=True,
                exception=True,
            )
        )

        self.assertEqual(response["kind"], "response")
        self.assertTrue(response["is_exception"])
        self.assertEqual(response["exception_code"], 2)
        self.assertIsNone(response["request_frame"])

        candidates = find_exception_request(
            response,
            {1: request},
        )

        self.assertEqual(len(candidates), 1)

        # A exceção não precisa de ecoar endereço e máscaras.
        self.assertEqual(
            validate_pair(request, response),
            [],
        )

    def test_wrong_transaction_is_rejected(self):
        request = parse_message(make_message())

        row = make_message(response=True)
        row["extracted_fields"]["mbtcp.trans_id"] = ["401"]

        response = parse_message(row)

        self.assertIn(
            "Incompatibilidade de transaction_id",
            validate_pair(request, response),
        )

    def test_alternative_port_is_not_assumed(self):
        row = make_message()
        row["dst_port"] = 1502

        with self.assertRaises(ValueError):
            parse_message(row)

    def test_unexpected_quantity_field_is_rejected(self):
        row = make_message()
        row["extracted_fields"]["modbus.word_cnt"] = ["1"]

        with self.assertRaises(ValueError):
            parse_message(row)


if __name__ == "__main__":
    unittest.main()
