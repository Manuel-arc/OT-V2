import unittest
from decimal import Decimal

from backend.compute_modbus import (
    find_exception_request,
    parse_message,
    validate_pair,
)


def make_message(
    function_code,
    address=2,
    value=0,
    response=False,
    exception=False,
):
    fields = {
        "mbtcp.trans_id": ["100"],
        "mbtcp.unit_id": ["10"],
        "modbus.func_code": [str(function_code)],
        "modbus.exception": ["True" if exception else "False"],
    }

    if exception:
        fields["modbus.exception_code"] = ["2"]
    else:
        fields["modbus.reference_num"] = [str(address)]

        if function_code == 5:
            fields["modbus.data"] = [f"{value:04x}"]
        else:
            fields["modbus.regval_uint16"] = [str(value)]

    # A exceção simula o caso observado em que o TShark
    # não fornece referência explícita ao pedido.
    if response and not exception:
        fields["modbus.request_frame"] = ["1"]

    return {
        "packet_number": 2 if response else 1,
        "timestamp": Decimal(
            "1000.001000000" if response else "1000.000000000"
        ),
        "src_ip": "192.0.2.20" if response else "192.0.2.10",
        "dst_ip": "192.0.2.10" if response else "192.0.2.20",
        "src_port": 502 if response else 40000,
        "dst_port": 40000 if response else 502,
        "tcp_stream_id": 0,
        "extracted_fields": fields,
    }


class WritePairTests(unittest.TestCase):
    def test_fc5_off_and_on_pairs(self):
        for value in (0x0000, 0xFF00):
            with self.subTest(value=value):
                request = parse_message(
                    make_message(5, value=value)
                )

                response = parse_message(
                    make_message(5, value=value, response=True)
                )

                self.assertEqual(request["kind"], "request")
                self.assertEqual(response["kind"], "response")
                self.assertEqual(request["quantity"], 1)
                self.assertEqual(request["write_value_raw"], value)

                self.assertEqual(
                    validate_pair(request, response),
                    [],
                )

    def test_fc6_register_pairs(self):
        for value in (0, 11, 65535):
            with self.subTest(value=value):
                request = parse_message(
                    make_message(6, address=5, value=value)
                )

                response = parse_message(
                    make_message(
                        6,
                        address=5,
                        value=value,
                        response=True,
                    )
                )

                self.assertEqual(request["kind"], "request")
                self.assertEqual(response["kind"], "response")
                self.assertEqual(request["quantity"], 1)

                self.assertEqual(
                    validate_pair(request, response),
                    [],
                )

    def test_different_echoed_address_is_rejected(self):
        request = parse_message(
            make_message(6, address=5, value=11)
        )

        response = parse_message(
            make_message(
                6,
                address=6,
                value=11,
                response=True,
            )
        )

        self.assertIn(
            "Endereço ecoado diferente do endereço solicitado",
            validate_pair(request, response),
        )

    def test_different_echoed_value_is_rejected(self):
        for function_code, requested, echoed in (
            (5, 0x0000, 0xFF00),
            (6, 11, 12),
        ):
            with self.subTest(function_code=function_code):
                request = parse_message(
                    make_message(function_code, value=requested)
                )

                response = parse_message(
                    make_message(
                        function_code,
                        value=echoed,
                        response=True,
                    )
                )

                self.assertIn(
                    "Valor ecoado diferente do valor solicitado",
                    validate_pair(request, response),
                )

    def test_invalid_fc5_value_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_message(
                make_message(5, value=0x0001)
            )

    def test_write_exception_without_request_reference(self):
        for function_code in (5, 6):
            with self.subTest(function_code=function_code):
                request = parse_message(
                    make_message(function_code, value=0)
                )

                response = parse_message(
                    make_message(
                        function_code,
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

                # Uma exceção não precisa de ecoar endereço/valor.
                self.assertEqual(
                    validate_pair(request, response),
                    [],
                )

    def test_wrong_transaction_is_rejected(self):
        request = parse_message(make_message(6, value=11))

        response = parse_message(
            make_message(6, value=11, response=True)
        )

        response["transaction_id"] = 101

        self.assertIn(
            "Incompatibilidade de transaction_id",
            validate_pair(request, response),
        )

    def test_alternative_server_port_is_not_assumed(self):
        row = make_message(6, value=11)
        row["dst_port"] = 1502

        # Limitação explícita atual:
        # sem referência do dissector, a direção das escritas
        # depende da porta TCP padrão 502.
        with self.assertRaises(ValueError):
            parse_message(row)


if __name__ == "__main__":
    unittest.main()
