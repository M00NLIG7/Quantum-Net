"""The TLS contracts reject non-finite numeric observations before rendering."""

import unittest

from tls.contracts import ContractError, decode


class TLSJSONTests(unittest.TestCase):
    def test_nested_overflowing_event_and_result_timings_are_rejected(self):
        for value in (
            b'{"content":{"duration_ms":1e999}}',
            b'{"cases":[{"timing":{"setup_ms":-1e999}}]}',
            b'{"elapsed_ms":NaN}',
            b'{"elapsed_ms":Infinity}',
        ):
            with self.subTest(value=value), self.assertRaises(ContractError):
                decode(value)

    def test_finite_exponents_and_literal_text_remain_distinct(self):
        self.assertEqual(
            decode(b'{"elapsed_ms":1e3,"detail":"1e999"}'),
            {"elapsed_ms": 1000.0, "detail": "1e999"},
        )


if __name__ == "__main__":
    unittest.main()
