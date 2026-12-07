"""Ordinary response-log parsing checks; no target processes are started."""

import unittest

from bench.common.replay import response_codes


class ResponseLogTests(unittest.TestCase):
    def test_codes_on_header_line(self):
        self.assertEqual(response_codes(b"Responses from server:0-200-201-202-\n"), [0, 200, 201, 202])

    def test_codes_on_following_line(self):
        self.assertEqual(response_codes(b"Responses from server:\n0-404-\n"), [0, 404])

    def test_zero_code_and_empty_log(self):
        self.assertEqual(response_codes(b"Responses from server:0-\n"), [0])
        self.assertEqual(response_codes(b""), [])


if __name__ == "__main__":
    unittest.main()
