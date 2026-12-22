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
            value["bench"]["coverage"]["sample_every"] = 1
            manifest = {"invalid_files": {}, "sequences": [
                {"sha256": "fixture-1", "first_observed_seconds": 0, "phase": "startup"},
                {"sha256": "fixture-2", "first_observed_seconds": 5, "phase": "fuzzing"}]}
            counts = {"lines_covered": 1, "branches_covered": 1}
            with mock.patch.object(replay.subprocess, "run"), \
                    mock.patch.object(replay, "replay_one", return_value={"status": "PASS"}), \
                    mock.patch.object(replay, "collect", return_value=counts) as collect:
                result = replay.run(value, manifest, root, target, root / "targets")
            self.assertEqual(result["status"], "PASS", result)
            self.assertEqual(result["gcov_merge_mode_functions"], "separate")
            self.assertEqual([row["replayed"] for row in result["timeline"]], [1, 2])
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
            value["bench"]["coverage"]["sample_every"] = 1
            manifest = {"invalid_files": {}, "sequences": [
                {"sha256": "fixture-1", "first_observed_seconds": 0, "phase": "startup"},
                {"sha256": "fixture-2", "first_observed_seconds": 5, "phase": "fuzzing"}]}
            counts = {"lines_covered": 1, "lines_total": 2, "branches_covered": 1, "branches_total": 2}
            with mock.patch.object(replay.subprocess, "run"), \
                    mock.patch.object(replay, "replay_one", return_value={"status": "PASS"}), \
                    mock.patch.object(replay, "collect", return_value=counts) as collect:
                result = replay.run(value, manifest, root, "dcmtk", root / "targets")
            self.assertEqual(result["status"], "PASS", result)
            self.assertEqual(result["gcov_object_directory"], str(workdir))
            self.assertEqual([row["replayed"] for row in result["timeline"]], [1, 2])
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

    def test_collect_passes_parallel_jobs_and_respects_env_override(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            dest = root / "coverage.json"
            seen = []

            def fake_run(command, **kwargs):
                seen.append(command)
                dest.write_text(json.dumps({"line_covered": 1, "line_total": 2, "branch_covered": 1, "branch_total": 2}))

            with mock.patch.dict(replay.os.environ, {}, clear=False), \
                    mock.patch.object(replay.os, "cpu_count", return_value=24), \
                    mock.patch.object(replay.subprocess, "run", side_effect=fake_run):
                replay.os.environ.pop("AFLNET_GCOVR_JOBS", None)
                replay.collect(source, dest, summary_only=True)
            self.assertEqual(seen[-1][seen[-1].index("-j") + 1], "16")

            with mock.patch.dict(replay.os.environ, {"AFLNET_GCOVR_JOBS": "4"}, clear=False), \
                    mock.patch.object(replay.subprocess, "run", side_effect=fake_run):
                replay.collect(source, dest, summary_only=True)
            self.assertEqual(seen[-1][seen[-1].index("-j") + 1], "4")

    def test_final_seed_does_not_duplicate_gcovr_call(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            (source / "main.gcno").write_bytes(b"fixture")
            (root / "targets/live555/assets").mkdir(parents=True)
            value = copy.deepcopy(config.load("live555"))
            value["bench"]["coverage"]["source_root"] = str(source)
            value["bench"]["coverage"]["sample_every"] = 5
            manifest = {"invalid_files": {}, "sequences": [
                {"sha256": f"s{i}", "first_observed_seconds": i, "phase": "fuzzing"} for i in range(1, 6)]}
            counts = {"lines_covered": 10, "lines_total": 20, "lines_percent": 50.0,
                      "branches_covered": 4, "branches_total": 8, "branches_percent": 50.0}
            with mock.patch.object(replay, "replay_one", return_value={"status": "PASS"}), \
                    mock.patch.object(replay, "collect", return_value=counts) as collect:
                result = replay.run(value, manifest, root, "live555", root / "targets")
            self.assertEqual(result["status"], "PASS", result)
            # With 5 sequences and sample_every=5, only the final coverage.json call should run.
            self.assertEqual(collect.call_args_list, [
                mock.call(source, root / "coverage/coverage.json", html=True, object_directory=None)])
            self.assertEqual([row["replayed"] for row in result["timeline"]], [5])
            self.assertTrue((root / "coverage/coverage.csv").is_file())

    def test_adaptive_sampling_caps_timeline_points_for_large_queues(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            (source / "main.gcno").write_bytes(b"fixture")
            (root / "targets/live555/assets").mkdir(parents=True)
            value = copy.deepcopy(config.load("live555"))
            value["bench"]["coverage"]["source_root"] = str(source)
            value["bench"]["coverage"]["sample_every"] = 5
            manifest = {"invalid_files": {}, "sequences": [
                {"sha256": f"s{i}", "first_observed_seconds": i, "phase": "fuzzing"} for i in range(1, 251)]}
            counts = {"lines_covered": 10, "lines_total": 20, "lines_percent": 50.0,
                      "branches_covered": 4, "branches_total": 8, "branches_percent": 50.0}
            with mock.patch.dict(replay.os.environ, {"AFLNET_COVERAGE_MAX_POINTS": "10"}, clear=False), \
                    mock.patch.object(replay, "replay_one", return_value={"status": "PASS"}), \
                    mock.patch.object(replay, "collect", return_value=counts) as collect:
                result = replay.run(value, manifest, root, "live555", root / "targets")
            self.assertEqual(result["status"], "PASS", result)
            self.assertEqual(result["effective_sample_every"], 25)
            self.assertEqual(len(collect.call_args_list), 10)  # 9 intermediate + 1 final
            self.assertEqual([row["replayed"] for row in result["timeline"]], [25, 50, 75, 100, 125, 150, 175, 200, 225, 250])

            # max_points=1 skips all intermediate snapshots and runs only the final report.
            root2 = root / "final_only"
            root2.mkdir()
            with mock.patch.dict(replay.os.environ, {"AFLNET_COVERAGE_MAX_POINTS": "1"}, clear=False), \
                    mock.patch.object(replay, "replay_one", return_value={"status": "PASS"}), \
                    mock.patch.object(replay, "collect", return_value=counts) as collect_final:
                result2 = replay.run(value, manifest, root2, "live555", root / "targets")
            self.assertEqual(result2["status"], "PASS", result2)
            self.assertEqual(len(collect_final.call_args_list), 1)
            self.assertEqual([row["replayed"] for row in result2["timeline"]], [250])


if __name__ == "__main__":
    unittest.main()
