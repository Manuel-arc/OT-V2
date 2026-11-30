import unittest

from backend.compute_modbus import (
    parse_multiple_write_fields,
    validate_multiple_write_echo,
)


def coil_request(quantity=10, address=20):
    return {
        "modbus.reference_num": [str(address)],
        "modbus.bit_cnt": [str(quantity)],
        "modbus.byte_cnt": [str((quantity + 7) // 8)],
        "modbus.bitnum": [
            str(address + index)
            for index in range(quantity)
        ],
        "modbus.bitval": [
            "True" if index % 2 == 0 else "False"
            for index in range(quantity)
        ],
    }


def register_request():
    return {
        "modbus.reference_num": ["100"],
        "modbus.word_cnt": ["3"],
        "modbus.byte_cnt": ["6"],
        "modbus.regval_uint16": ["0", "11", "65535"],
    }


class MultipleWriteTests(unittest.TestCase):
    def test_fc15_request(self):
        result = parse_multiple_write_fields(
            coil_request(),
            15,
        )

        self.assertEqual(result["message_shape"], "request")
        self.assertEqual(result["start_address"], 20)
        self.assertEqual(result["quantity"], 10)

        self.assertEqual(
            result["requested_bit_values"],
            [True, False] * 5,
        )

        self.assertIsNone(
            result["requested_register_values"]
        )

    def test_fc15_padding_is_excluded(self):
        fields = coil_request()

        fields["modbus.bitnum"].extend(
            str(address) for address in range(30, 36)
        )

        fields["modbus.bitval"].extend(["False"] * 6)

        result = parse_multiple_write_fields(fields, 15)

        self.assertEqual(
            result["requested_bit_values"],
            [True, False] * 5,
        )

        self.assertEqual(
            len(result["requested_bit_values"]),
            10,
        )

        self.assertTrue(result["value_warnings"])

    def test_fc16_request(self):
        result = parse_multiple_write_fields(
            register_request(),
            16,
        )

        self.assertEqual(result["message_shape"], "request")

        self.assertEqual(
            result["requested_register_values"],
            [0, 11, 65535],
        )

        self.assertIsNone(result["requested_bit_values"])

    def test_normal_response_contains_no_values(self):
        for function_code, quantity_field in (
            (15, "modbus.bit_cnt"),
            (16, "modbus.word_cnt"),
        ):
            with self.subTest(function_code=function_code):
                result = parse_multiple_write_fields(
                    {
                        "modbus.reference_num": ["20"],
                        quantity_field: ["10"],
                    },
                    function_code,
                )

                self.assertEqual(
                    result["message_shape"],
                    "response",
                )

                self.assertIsNone(
                    result["requested_bit_values"]
                )

                self.assertIsNone(
                    result["requested_register_values"]
                )

    def test_wrong_byte_count_is_rejected(self):
        for function_code, fields in (
            (15, coil_request()),
            (16, register_request()),
        ):
            with self.subTest(function_code=function_code):
                fields["modbus.byte_cnt"] = ["1"]

                with self.assertRaises(ValueError):
                    parse_multiple_write_fields(
                        fields,
                        function_code,
                    )

    def test_wrong_register_count_is_rejected(self):
        fields = register_request()
        fields["modbus.regval_uint16"] = ["0", "11"]

        with self.assertRaises(ValueError):
            parse_multiple_write_fields(fields, 16)

    def test_wrong_bit_addresses_are_rejected(self):
        fields = coil_request()
        fields["modbus.bitnum"][0] = "99"

        with self.assertRaises(ValueError):
            parse_multiple_write_fields(fields, 15)

    def test_quantity_limits(self):
        for function_code, quantity_field, quantity in (
            (15, "modbus.bit_cnt", 0),
            (15, "modbus.bit_cnt", 1969),
            (16, "modbus.word_cnt", 0),
            (16, "modbus.word_cnt", 124),
        ):
            with self.subTest(
                function_code=function_code,
                quantity=quantity,
            ):
                with self.assertRaises(ValueError):
                    parse_multiple_write_fields(
                        {
                            "modbus.reference_num": ["0"],
                            quantity_field: [str(quantity)],
                        },
                        function_code,
                    )

    def test_address_range_overflow_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_multiple_write_fields(
                {
                    "modbus.reference_num": ["65535"],
                    "modbus.bit_cnt": ["2"],
                },
                15,
            )

    def test_matching_echo(self):
        self.assertEqual(
            validate_multiple_write_echo(
                {"start_address": 20, "quantity": 10},
                {"start_address": 20, "quantity": 10},
            ),
            [],
        )

    def test_different_echo_is_rejected(self):
        reasons = validate_multiple_write_echo(
            {"start_address": 20, "quantity": 10},
            {"start_address": 21, "quantity": 9},
        )

        self.assertEqual(len(reasons), 2)


if __name__ == "__main__":
    unittest.main()
