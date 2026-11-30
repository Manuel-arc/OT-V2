import unittest

from backend.compute_modbus import (
    parse_mask_write_fields,
    parse_uint16_mask,
    validate_mask_write_echo,
)


def make_fields():
    return {
        "modbus.reference_num": ["100"],
        "modbus.and_mask": ["0xff00"],
        "modbus.or_mask": ["0x0055"],
    }


class MaskWriteTests(unittest.TestCase):
    def test_parse_fixture_values(self):
        result = parse_mask_write_fields(make_fields())

        self.assertEqual(result["start_address"], 100)
        self.assertEqual(result["quantity"], 1)
        self.assertEqual(result["and_mask"], 65280)
        self.assertEqual(result["or_mask"], 85)

    def test_hexadecimal_and_decimal_formats(self):
        for text, expected in (
            ("0x0000", 0),
            ("0XFFFF", 65535),
            ("0xff00", 65280),
            ("0x0055", 85),
            ("0", 0),
            ("65535", 65535),
            ("00085", 85),
        ):
            with self.subTest(value=text):
                result = parse_uint16_mask(
                    {"modbus.and_mask": [text]},
                    "modbus.and_mask",
                )

                self.assertEqual(result, expected)

    def test_invalid_masks_are_rejected(self):
        for text in (
            "",
            "-1",
            "65536",
            "0x10000",
            "0x",
            "0xGGGG",
            "FF00",
            "1.5",
        ):
            with self.subTest(value=text):
                with self.assertRaises(ValueError):
                    parse_uint16_mask(
                        {"modbus.and_mask": [text]},
                        "modbus.and_mask",
                    )

    def test_missing_masks_are_rejected(self):
        for field in ("modbus.and_mask", "modbus.or_mask"):
            with self.subTest(field=field):
                fields = make_fields()
                del fields[field]

                with self.assertRaises(ValueError):
                    parse_mask_write_fields(fields)

    def test_repeated_masks_are_rejected(self):
        fields = make_fields()
        fields["modbus.and_mask"] = ["0xff00", "0x0000"]

        with self.assertRaises(ValueError):
            parse_mask_write_fields(fields)

    def test_invalid_addresses_are_rejected(self):
        for address in ("-1", "65536"):
            with self.subTest(address=address):
                fields = make_fields()
                fields["modbus.reference_num"] = [address]

                with self.assertRaises(ValueError):
                    parse_mask_write_fields(fields)

    def test_matching_echo(self):
        request = parse_mask_write_fields(make_fields())
        response = parse_mask_write_fields(make_fields())

        self.assertEqual(
            validate_mask_write_echo(request, response),
            [],
        )

    def test_each_echo_difference_is_rejected(self):
        request = parse_mask_write_fields(make_fields())

        cases = (
            (
                "start_address",
                101,
                "Endereço ecoado diferente do endereço solicitado",
            ),
            (
                "and_mask",
                0,
                "Máscara AND ecoada diferente da solicitada",
            ),
            (
                "or_mask",
                0,
                "Máscara OR ecoada diferente da solicitada",
            ),
        )

        for field, value, expected_reason in cases:
            with self.subTest(field=field):
                response = dict(request)
                response[field] = value

                self.assertEqual(
                    validate_mask_write_echo(request, response),
                    [expected_reason],
                )


if __name__ == "__main__":
    unittest.main()
