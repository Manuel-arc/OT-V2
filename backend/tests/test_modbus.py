import unittest
from decimal import Decimal

from backend.compute_modbus import (
    decode_response_values,
    parse_message,
    validate_pair,
)


def make_request(function_code, quantity=10, start_address=20):
    fields = {
        "modbus.func_code": [str(function_code)],
        "mbtcp.trans_id": ["100"],
        "mbtcp.unit_id": ["1"],
        "modbus.exception": ["False"],
        "modbus.reference_num": [str(start_address)],
    }

    quantity_field = (
        "modbus.bit_cnt"
        if function_code in (1, 2)
        else "modbus.word_cnt"
    )

    fields[quantity_field] = [str(quantity)]

    return parse_message({
        "packet_number": 1,
        "timestamp": Decimal("1000.000000000"),
        "src_ip": "192.0.2.10",
        "dst_ip": "192.0.2.20",
        "src_port": 40000,
        "dst_port": 502,
        "tcp_stream_id": 0,
        "extracted_fields": fields,
    })


def make_response(function_code, byte_count, extra=None):
    fields = {
        "modbus.func_code": [str(function_code)],
        "mbtcp.trans_id": ["100"],
        "mbtcp.unit_id": ["1"],
        "modbus.exception": ["False"],
        "modbus.request_frame": ["1"],
        "modbus.byte_cnt": [str(byte_count)],
    }

    if extra:
        fields.update(extra)

    return parse_message({
        "packet_number": 2,
        "timestamp": Decimal("1000.001000000"),
        "src_ip": "192.0.2.20",
        "dst_ip": "192.0.2.10",
        "src_port": 502,
        "dst_port": 40000,
        "tcp_stream_id": 0,
        "extracted_fields": fields,
    })


class ModbusReadTests(unittest.TestCase):
    def test_fc2_alternating_bits(self):
        request = make_request(2)

        response = make_response(
            2,
            2,
            {
                "modbus.bitnum": [
                    str(address) for address in range(20, 30)
                ],
                "modbus.bitval": ["False", "True"] * 5,
            },
        )

        self.assertEqual(validate_pair(request, response), [])

        registers, bits, warnings = decode_response_values(
            request, response
        )

        self.assertIsNone(registers)
        self.assertEqual(bits, [False, True] * 5)
        self.assertEqual(warnings, [])

    def test_padding_is_excluded(self):
        request = make_request(2)

        response = make_response(
            2,
            2,
            {
                "modbus.bitnum": [
                    str(address) for address in range(20, 36)
                ],
                "modbus.bitval": ["0", "1"] * 5 + ["0"] * 6,
            },
        )

        _, bits, warnings = decode_response_values(
            request, response
        )

        self.assertEqual(bits, [False, True] * 5)
        self.assertEqual(len(bits), 10)
        self.assertTrue(warnings)

    def test_wrong_byte_count_is_rejected(self):
        request = make_request(2)
        response = make_response(2, 1)

        self.assertIn(
            "Byte Count incompatível com a quantidade solicitada",
            validate_pair(request, response),
        )

    def test_wrong_bit_addresses_are_rejected(self):
        request = make_request(1, quantity=2, start_address=20)

        response = make_response(
            1,
            1,
            {
                "modbus.bitnum": ["21", "22"],
                "modbus.bitval": ["0", "1"],
            },
        )

        with self.assertRaises(ValueError):
            decode_response_values(request, response)

    def test_exception_response(self):
        request = make_request(2)

        response = make_response(
            2,
            0,
            {
                "modbus.byte_cnt": [],
                "modbus.exception": ["True"],
                "modbus.exception_code": ["2"],
            },
        )

        self.assertEqual(validate_pair(request, response), [])
        self.assertTrue(response["is_exception"])
        self.assertEqual(response["exception_code"], 2)

    def test_register_functions_regression(self):
        for function_code in (3, 4):
            with self.subTest(function_code=function_code):
                request = make_request(
                    function_code,
                    quantity=2,
                )

                response = make_response(
                    function_code,
                    4,
                    {
                        "modbus.regval_uint16": ["0", "16840"],
                    },
                )

                self.assertEqual(
                    validate_pair(request, response), []
                )

                registers, bits, warnings = decode_response_values(
                    request, response
                )

                self.assertEqual(registers, [0, 16840])
                self.assertIsNone(bits)
                self.assertEqual(warnings, [])

    def test_transaction_mismatch_is_rejected(self):
        request = make_request(1, quantity=1)
        response = make_response(1, 1)

        response["transaction_id"] = 101

        self.assertIn(
            "Incompatibilidade de transaction_id",
            validate_pair(request, response),
        )


if __name__ == "__main__":
    unittest.main()
