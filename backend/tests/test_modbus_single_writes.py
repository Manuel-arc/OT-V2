import unittest

from backend.compute_modbus import (
    parse_single_write_fields,
    validate_single_write_echo,
)


class SingleWriteTests(unittest.TestCase):
    def test_fc5_off_and_on(self):
        for text, expected in (
            ("0000", 0),
            ("ff00", 65280),
            ("FF:00", 65280),
        ):
            with self.subTest(value=text):
                result = parse_single_write_fields(
                    {
                        "modbus.reference_num": ["2"],
                        "modbus.data": [text],
                    },
                    5,
                )

                self.assertEqual(result["start_address"], 2)
                self.assertEqual(result["quantity"], 1)
                self.assertEqual(
                    result["write_value_raw"],
                    expected,
                )

    def test_fc5_invalid_values_are_rejected(self):
        for text in ("0001", "ff01", "00", "000000", "zzzz"):
            with self.subTest(value=text):
                with self.assertRaises(ValueError):
                    parse_single_write_fields(
                        {
                            "modbus.reference_num": ["2"],
                            "modbus.data": [text],
                        },
                        5,
                    )

    def test_fc6_register_values(self):
        for value in (0, 11, 65535):
            with self.subTest(value=value):
                result = parse_single_write_fields(
                    {
                        "modbus.reference_num": ["5"],
                        "modbus.regval_uint16": [str(value)],
                    },
                    6,
                )

                self.assertEqual(result["start_address"], 5)
                self.assertEqual(
                    result["write_value_raw"],
                    value,
                )

    def test_fc6_out_of_range_is_rejected(self):
        for value in (-1, 65536):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    parse_single_write_fields(
                        {
                            "modbus.reference_num": ["5"],
                            "modbus.regval_uint16": [str(value)],
                        },
                        6,
                    )

    def test_multiple_values_are_rejected(self):
        with self.assertRaises(ValueError):
            parse_single_write_fields(
                {
                    "modbus.reference_num": ["5"],
                    "modbus.regval_uint16": ["11", "12"],
                },
                6,
            )

    def test_matching_echo(self):
        request = {
            "start_address": 5,
            "write_value_raw": 11,
        }

        response = {
            "start_address": 5,
            "write_value_raw": 11,
        }

        self.assertEqual(
            validate_single_write_echo(request, response),
            [],
        )

    def test_different_echo_is_rejected(self):
        request = {
            "start_address": 5,
            "write_value_raw": 11,
        }

        response = {
            "start_address": 6,
            "write_value_raw": 12,
        }

        reasons = validate_single_write_echo(
            request,
            response,
        )

        self.assertEqual(len(reasons), 2)

    def test_invalid_address_is_rejected(self):
        with self.assertRaises(ValueError):
            parse_single_write_fields(
                {
                    "modbus.reference_num": ["65536"],
                    "modbus.regval_uint16": ["11"],
                },
                6,
            )


if __name__ == "__main__":
    unittest.main()
