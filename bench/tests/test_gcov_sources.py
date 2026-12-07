"""Recover mapped source text using filesystem fixtures only."""

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from bench.common.gcov_sources import restore_line_sources
from bench.common import config, replay


class GcovSourceTests(unittest.TestCase):
    def test_coverage_run_recovers_sources_before_replaying(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            amalgamation = source / "src/modules/app_jsdt/duktape.c"
            amalgamation.parent.mkdir(parents=True)
            amalgamation.write_text('#line 1 "duk_a.c"\nint a;\n')
            (source / "main.gcno").write_bytes(b"fixture")
            (root / "targets/kamailio/assets").mkdir(parents=True)
            settings = copy.deepcopy(config.load("kamailio"))
            settings["bench"]["coverage"]["source_root"] = str(source)
            manifest = {"invalid_files": {}, "sequences": [
                {"sha256": "fixture", "first_observed_seconds": 0, "phase": "startup"}]}

            def sample(*args):
                self.assertEqual((amalgamation.parent / "duk_a.c").read_text(), "int a;\n")
                return {"status": "PASS"}

            with mock.patch.object(replay.subprocess, "run"), \
                    mock.patch.object(replay, "replay_one", side_effect=sample), \
                    mock.patch.object(replay, "collect", return_value={"lines_covered": 1, "branches_covered": 1}):
                result = replay.run(settings, manifest, root, "kamailio", root / "targets")
            self.assertEqual(result["status"], "PASS", result)
            self.assertEqual(result["recovered_source_files"], 1)
            maps = json.loads((root / "coverage/source-maps.json").read_text())
            self.assertIn("duk_a.c", maps["src/modules/app_jsdt/duktape.c"])

    def test_logical_file_line_numbers_and_repeated_sections_are_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "amalgamation.c"
            content = '#line 3 "duk_a.c"\nint a;\n#line 1 "duk_b.h"\nint b;\n#line 3 "duk_a.c"\nint a;\nint c;\n'
            source.write_text(content)
            result = restore_line_sources(source)
            self.assertEqual((root / "duk_a.c").read_text(), "\n\nint a;\nint c;\n")
            self.assertEqual((root / "duk_b.h").read_text(), "int b;\n")
            self.assertEqual(result["duk_a.c"], {"mapped_lines": 2, "last_line": 4})
            self.assertEqual(restore_line_sources(source), result)
            self.assertEqual(source.read_text(), content)

    def test_conflicting_sections_and_escaping_paths_are_rejected(self):
        for content in ('#line 1 "duk_a.c"\nint a;\n#line 1 "duk_a.c"\nint b;\n',
                        '#line 1 "../outside.c"\nint a;\n'):
            with self.subTest(content=content), tempfile.TemporaryDirectory() as temporary:
                source = Path(temporary) / "amalgamation.c"
                source.write_text(content)
                with self.assertRaises(ValueError):
                    restore_line_sources(source)
                self.assertEqual(list(source.parent.iterdir()), [source])

    def test_existing_source_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "amalgamation.c"
            source.write_text('#line 1 "duk_a.c"\nint a;\n')
            original = source.parent / "duk_a.c"
            original.write_text("original\n")
            with self.assertRaisesRegex(ValueError, "existing source"):
                restore_line_sources(source)
            self.assertEqual(original.read_text(), "original\n")


if __name__ == "__main__":
    unittest.main()
