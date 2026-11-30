import unittest

from backend.compute_modbus import (
    decode_raw_uint16_values,
    decode_read_write_response_values,
    parse_read_write_request_fields,
)


def make_request_fields():
    return {
        "modbus.read_reference_num": ["100"],
        "modbus.read_word_cnt": ["3"],
        "modbus.write_reference_num": ["200"],
        "modbus.write_word_cnt": ["2"],
        "modbus.byte_cnt": ["4"],
        "modbus.data": ["000bffff"],
    }


def make_response_fields():
    return {
        "modbus.byte_cnt": ["6"],
        "modbus.data": ["000a0014001e"],
    }


class ReadWriteRegisterTests(unittest.TestCase):
    def test_request_intervals_and_values(self):
        result = parse_read_write_request_fields(
            make_request_fields()
        )

        self.assertIsNone(result["start_address"])
        self.assertIsNone(result["quantity"])

        self.assertEqual(result["read_start_address"], 100)
        self.assertEqual(result["read_quantity"], 3)

        self.assertEqual(result["write_start_address"], 200)
        self.assertEqual(result["write_quantity"], 2)

        self.assertEqual(
            result["requested_write_register_values"],
            [11, 65535],
        )

    def test_response_values_are_separate(self):
        request = parse_read_write_request_fields(
            make_request_fields()
        )

        returned = decode_read_write_response_values(
            request,
            make_response_fields(),
        )

        self.assertEqual(returned, [10, 20, 30])

        # A leitura não substitui os valores solicitados.
        self.assertEqual(
            request["requested_write_register_values"],
            [11, 65535],
        )

    def test_big_endian_and_byte_separators(self):
        result = decode_raw_uint16_values(
            {
                "modbus.data": [
                    "00:00:00:0b:ff:ff:12:34"
                ],
            },
            4,
        )

        self.assertEqual(result, [0, 11, 65535, 4660])

    def test_invalid_raw_data_is_rejected(self):
        for raw in (
            "",
            "000b",          # Dados em falta
            "000bffff0000",  # Dados a mais
            "000bfff",       # Comprimento ímpar
            "000bgggg",      # Hexadecimal inválido
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    decode_raw_uint16_values(
                        {"modbus.data": [raw]},
                        2,
                    )

    def test_repeated_data_is_rejected(self):
        with self.assertRaises(ValueError):
            decode_raw_uint16_values(
                {"modbus.data": ["000b", "ffff"]},
                2,
            )

    def test_wrong_request_byte_count_is_rejected(self):
        fields = make_request_fields()
        fields["modbus.byte_cnt"] = ["6"]

        with self.assertRaises(ValueError):
            parse_read_write_request_fields(fields)

    def test_wrong_response_byte_count_is_rejected(self):
        request = parse_read_write_request_fields(
            make_request_fields()
        )

        response = make_response_fields()
        response["modbus.byte_cnt"] = ["4"]

        with self.assertRaises(ValueError):
            decode_read_write_response_values(
                request,
                response,
            )

    def test_response_data_length_is_validated(self):
        request = parse_read_write_request_fields(
            make_request_fields()
        )

        response = make_response_fields()

        # Byte Count correto, mas faltam os bytes do terceiro registo.
        response["modbus.data"] = ["000a0014"]

        with self.assertRaises(ValueError):
            decode_read_write_response_values(
                request,
                response,
            )

    def test_quantity_limits(self):
        cases = (
            ("modbus.read_word_cnt", "0"),
            ("modbus.read_word_cnt", "126"),
            ("modbus.write_word_cnt", "0"),
            ("modbus.write_word_cnt", "122"),
        )

        for field, value in cases:
            with self.subTest(field=field, value=value):
                fields = make_request_fields()
                fields[field] = [value]

                with self.assertRaises(ValueError):
                    parse_read_write_request_fields(fields)

    def test_address_overflow_is_rejected(self):
        for field in (
            "modbus.read_reference_num",
            "modbus.write_reference_num",
        ):
            with self.subTest(field=field):
                fields = make_request_fields()
                fields[field] = ["65535"]

                with self.assertRaises(ValueError):
                    parse_read_write_request_fields(fields)

    def test_maximum_valid_quantities(self):
        fields = {
            "modbus.read_reference_num": ["65411"],
            "modbus.read_word_cnt": ["125"],
            "modbus.write_reference_num": ["65415"],
            "modbus.write_word_cnt": ["121"],
            "modbus.byte_cnt": ["242"],
            "modbus.data": ["ffff" * 121],
        }

        request = parse_read_write_request_fields(fields)

        self.assertEqual(request["read_quantity"], 125)
        self.assertEqual(request["write_quantity"], 121)

        returned = decode_read_write_response_values(
            request,
            {
                "modbus.byte_cnt": ["250"],
                "modbus.data": ["0000" * 125],
            },
        )

        self.assertEqual(returned, [0] * 125)

    def test_missing_interval_field_is_rejected(self):
        fields = make_request_fields()
        del fields["modbus.write_reference_num"]

        with self.assertRaises(ValueError):
            parse_read_write_request_fields(fields)


if __name__ == "__main__":
    unittest.main()
