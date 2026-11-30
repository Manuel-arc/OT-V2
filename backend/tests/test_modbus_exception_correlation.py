from copy import deepcopy
from decimal import Decimal
import unittest

from backend.compute_modbus import (
    find_exception_request,
    validate_pair,
)


def make_request():
    return {
        "packet_number": 7,
        "timestamp": Decimal("1700000000.006000000"),
        "tcp_stream_id": 0,
        "transaction_id": 101,
        "unit_id": 1,
        "function_code": 2,
        "src_ip": "192.0.2.10",
        "dst_ip": "192.0.2.20",
        "src_port": 40000,
        "dst_port": 502,
        "quantity": 1,
    }


def make_exception():
    return {
        "packet_number": 8,
        "timestamp": Decimal("1700000000.007000000"),
        "tcp_stream_id": 0,
        "transaction_id": 101,
        "unit_id": 1,
        "function_code": 2,
        "src_ip": "192.0.2.20",
        "dst_ip": "192.0.2.10",
        "src_port": 502,
        "dst_port": 40000,
        "is_exception": True,
        "exception_code": 2,
        "byte_count": None,
        "request_frame": None,
    }


class ExceptionCorrelationTests(unittest.TestCase):
    def test_unique_matching_request(self):
        request = make_request()
        response = make_exception()

        candidates = find_exception_request(
            response,
            {7: request},
        )

        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["packet_number"], 7)
        self.assertEqual(validate_pair(request, response), [])

    def test_multiple_candidates_are_not_unique(self):
        request = make_request()

        earlier_request = deepcopy(request)
        earlier_request["packet_number"] = 4
        earlier_request["timestamp"] = Decimal(
            "1700000000.003000000"
        )

        candidates = find_exception_request(
            make_exception(),
            {
                4: earlier_request,
                7: request,
            },
        )

        # O chamador só pode aceitar len(candidates) == 1.
        # Não devemos escolher automaticamente o mais recente.
        self.assertEqual(len(candidates), 2)

        self.assertEqual(
            {item["packet_number"] for item in candidates},
            {4, 7},
        )

    def test_different_identifiers_do_not_match(self):
        for field in (
            "tcp_stream_id",
            "transaction_id",
            "unit_id",
            "function_code",
        ):
            with self.subTest(field=field):
                response = make_exception()
                response[field] += 1

                candidates = find_exception_request(
                    response,
                    {7: make_request()},
                )

                self.assertEqual(candidates, [])

    def test_different_endpoints_do_not_match(self):
        changes = {
            "src_ip": "192.0.2.30",
            "dst_ip": "192.0.2.40",
            "src_port": 503,
            "dst_port": 40001,
        }

        for field, value in changes.items():
            with self.subTest(field=field):
                response = make_exception()
                response[field] = value

                candidates = find_exception_request(
                    response,
                    {7: make_request()},
                )

                self.assertEqual(candidates, [])

    def test_request_after_response_is_excluded(self):
        request = make_request()
        request["packet_number"] = 9
        request["timestamp"] = Decimal(
            "1700000000.008000000"
        )

        candidates = find_exception_request(
            make_exception(),
            {9: request},
        )

        self.assertEqual(candidates, [])

    def test_timestamp_inversion_is_excluded(self):
        request = make_request()
        request["timestamp"] = Decimal(
            "1700000000.009000000"
        )

        candidates = find_exception_request(
            make_exception(),
            {7: request},
        )

        self.assertEqual(candidates, [])

    def test_no_requests_returns_empty(self):
        candidates = find_exception_request(
            make_exception(),
            {},
        )

        self.assertEqual(candidates, [])

    def test_exception_without_code_fails_validation(self):
        response = make_exception()
        response["exception_code"] = None

        reasons = validate_pair(
            make_request(),
            response,
        )

        self.assertIn(
            "Código de exceção ausente ou inválido",
            reasons,
        )


if __name__ == "__main__":
    unittest.main()
