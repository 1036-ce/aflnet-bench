"""Parse real gcovr records without executing targets, replay clients or AFL."""

import unittest
from unittest import mock

from bench.common.gcovr_compat import fix_block_columns

try:
    from gcovr.formats.gcov import parser
except ImportError:
    parser = None


@unittest.skipIf(parser is None, "gcovr is required for parser compatibility checks")
class GcovrCompatibilityTests(unittest.TestCase):
    def test_block_records_preserve_counts_across_line_number_widths(self):
        with mock.patch.object(parser, "_RE_BLOCK_LINE", parser._line_pattern(
                r"(?: )?(VALUE|[$]{5}|[%]{5}): (INT)-block (INT)")):
            with self.assertRaises(parser.UnknownLineType):
                parser._parse_line("    %%%%%:10003-block  0")
            fix_block_columns(parser)
            for line, hits, lineno, blockno in (
                    ("    %%%%%:10003-block  0", 0, 10003, 0),
                    ("       35:10181-block  2", 35, 10181, 2),
                    ("    $$$$$:10005-block  1", 0, 10005, 1),
                    ("        5: 9999-block  0", 5, 9999, 0),
                    ("        5:100000-block  0", 5, 100000, 0)):
                with self.subTest(line=line):
                    result = parser._parse_line(line)
                    self.assertEqual((result.hits, result.lineno, result.blockno), (hits, lineno, blockno))
            self.assertEqual(parser._parse_line("branch 2 taken 7").hits, 7)
            with self.assertRaises(parser.UnknownLineType):
                parser._parse_line("    %%%%%:bad-block  0")

    def test_rule_is_unchanged_when_already_compatible(self):
        fixed = parser._line_pattern(r"(?: )?(VALUE|[$]{5}|[%]{5}):(?: )?(INT)-block (INT)")
        with mock.patch.object(parser, "_RE_BLOCK_LINE", fixed):
            fix_block_columns(parser)
            self.assertIs(parser._RE_BLOCK_LINE, fixed)


if __name__ == "__main__":
    unittest.main()
