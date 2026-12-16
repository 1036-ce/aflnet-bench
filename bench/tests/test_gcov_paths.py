"""Coverage source-path handling with mocked tools, without running targets."""

import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from bench.common import config, replay


class GcovPathTests(unittest.TestCase):
    def test_explicit_workdir_keeps_full_source_root_and_strict_error_handling(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            workdir = source / "dcmdata/libsrc"
            workdir.mkdir(parents=True)
            destination = root / "coverage.json"

            def gcovr(command, **kwargs):
                destination.write_text(json.dumps({"files": [{"file": "dcmdata/libsrc/vrscanl.l", "lines": [
                    {"count": 1, "branches": [{"count": 1}]}]}]}))

            with mock.patch.object(replay.subprocess, "run", side_effect=gcovr) as run:
                counts = replay.collect(source, destination, html=True, object_directory=workdir)
            command = run.call_args.args[0]
            self.assertEqual(command[command.index("--root") + 1], str(source))
            self.assertEqual(command[command.index("--gcov-object-directory") + 1], str(workdir))
            self.assertNotIn("--gcov-ignore-errors", command)
            self.assertTrue(run.call_args.kwargs["check"])
            self.assertEqual(counts["lines_covered"], 1)
            self.assertEqual(counts["branches_covered"], 1)

    def test_missing_workdir_fails_before_invoking_gcovr(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with mock.patch.object(replay.subprocess, "run") as run:
                with self.assertRaisesRegex(RuntimeError, "working directory is missing"):
                    replay.collect(root, root / "coverage.json", object_directory=root / "missing")
                run.assert_not_called()

    def test_explicit_function_merge_mode_keeps_strict_gcov_errors(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            destination = root / "coverage.json"
            destination.write_text(json.dumps({"files": []}))
            with mock.patch.object(replay.subprocess, "run") as run:
                replay.collect(root, destination, merge_mode_functions="separate")
            command = run.call_args.args[0]
            self.assertEqual(command[command.index("--merge-mode-functions") + 1], "separate")
            self.assertNotIn("--gcov-ignore-errors", command)
            self.assertTrue(run.call_args.kwargs["check"])

    def test_conditional_definitions_are_separate_in_timeline_and_final_reports(self):
        for target in ("exim", "openssh"):
            with self.subTest(target=target):
                self.check_separate_definitions(target)

    def check_separate_definitions(self, target):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            (source / "main.gcno").write_bytes(b"fixture")
            (root / f"targets/{target}/assets").mkdir(parents=True)
            value = copy.deepcopy(config.load(target))
            value["bench"]["coverage"]["source_root"] = str(source)
            manifest = {"invalid_files": {}, "sequences": [
                {"sha256": "fixture", "first_observed_seconds": 0, "phase": "startup"}]}
            counts = {"lines_covered": 1, "branches_covered": 1}
            with mock.patch.object(replay.subprocess, "run"), \
                    mock.patch.object(replay, "replay_one", return_value={"status": "PASS"}), \
                    mock.patch.object(replay, "collect", return_value=counts) as collect:
                result = replay.run(value, manifest, root, target, root / "targets")
            self.assertEqual(result["status"], "PASS", result)
            self.assertEqual(result["gcov_merge_mode_functions"], "separate")
            self.assertEqual(collect.call_args_list, [
                mock.call(source, root / "coverage/samples/000001.json", summary_only=True, object_directory=None,
                          merge_mode_functions="separate"),
                mock.call(source, root / "coverage/coverage.json", html=True, object_directory=None,
                          merge_mode_functions="separate")])

    def test_dcmtk_uses_workdir_for_both_timeline_and_final_reports(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            workdir = source / "dcmdata/libsrc"
            workdir.mkdir(parents=True)
            (source / "main.gcno").write_bytes(b"fixture")
            (root / "targets/dcmtk/assets").mkdir(parents=True)
            value = copy.deepcopy(config.load("dcmtk"))
            value["bench"]["coverage"]["source_root"] = str(source)
            manifest = {"invalid_files": {}, "sequences": [
                {"sha256": "fixture", "first_observed_seconds": 0, "phase": "startup"}]}
            counts = {"lines_covered": 1, "lines_total": 2, "branches_covered": 1, "branches_total": 2}
            with mock.patch.object(replay.subprocess, "run"), \
                    mock.patch.object(replay, "replay_one", return_value={"status": "PASS"}), \
                    mock.patch.object(replay, "collect", return_value=counts) as collect:
                result = replay.run(value, manifest, root, "dcmtk", root / "targets")
            self.assertEqual(result["status"], "PASS", result)
            self.assertEqual(result["gcov_object_directory"], str(workdir))
            self.assertEqual(collect.call_args_list, [
                mock.call(source, root / "coverage/samples/000001.json", summary_only=True, object_directory=workdir),
                mock.call(source, root / "coverage/coverage.json", html=True, object_directory=workdir)])

    def test_summary_only_collect_uses_json_summary_and_cleans_temporary_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            dest = root / "samples/000005.json"
            dest.parent.mkdir()
            seen = []

            def fake_run(command, **kwargs):
                seen.append(command)
                dest.write_text(json.dumps({
                    "line_covered": 10, "line_total": 40, "line_percent": 25.0,
                    "branch_covered": 5, "branch_total": 20, "branch_percent": 25.0,
                }))

            with mock.patch.object(replay.subprocess, "run", side_effect=fake_run):
                values = replay.collect(source, dest, summary_only=True)
            self.assertIn("--json-summary", seen[0])
            self.assertNotIn("--json", seen[0])
            self.assertEqual(values, {
                "lines_covered": 10, "lines_total": 40, "lines_percent": 25.0,
                "branches_covered": 5, "branches_total": 20, "branches_percent": 25.0,
            })
            self.assertFalse(dest.exists())
            self.assertFalse(dest.with_suffix(".log").exists())

            def failing_run(command, **kwargs):
                raise replay.subprocess.CalledProcessError(1, command)

            with mock.patch.object(replay.subprocess, "run", side_effect=failing_run):
                with self.assertRaises(replay.subprocess.CalledProcessError):
                    replay.collect(source, dest, summary_only=True)
            self.assertTrue(dest.with_suffix(".log").exists())


if __name__ == "__main__":
    unittest.main()
