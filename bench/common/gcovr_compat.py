"""Run pinned gcovr with support for gcov block records at large line numbers."""


def fix_block_columns(parser):
    # gcov aligns line numbers to a minimum width. At 10000 and above there
    # is no padding after ':'. gcovr 7.0 incorrectly requires that padding.
    # Change only this known rule; other records and parse errors stay strict.
    original = parser._line_pattern(r"(?: )?(VALUE|[$]{5}|[%]{5}): (INT)-block (INT)")
    if parser._RE_BLOCK_LINE.pattern == original.pattern:
        parser._RE_BLOCK_LINE = parser._line_pattern(
            r"(?: )?(VALUE|[$]{5}|[%]{5}):(?: )?(INT)-block (INT)")


def main():
    from gcovr.formats.gcov import parser
    from gcovr.__main__ import main as gcovr_main

    fix_block_columns(parser)
    return gcovr_main()


if __name__ == "__main__":
    raise SystemExit(main())
