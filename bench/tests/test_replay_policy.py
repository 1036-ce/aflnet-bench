"""ProFuzzBench wait settings and tolerant coverage replay outcomes."""

import copy
from pathlib import Path
import signal
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

from bench.common import config, replay
from bench.common.targets import TARGETS
from bench.tests.profuzzbench_reference import REFERENCE


class ReplayPolicyTests(unittest.TestCase):
    def test_shutdown_handles_protected_exe_without_signalling_other_helpers(self):
        server = mock.Mock(returncode=0)
        server.poll.return_value = None
        tree = mock.Mock()
        tree.live.side_effect = [[11, 12, 13], [], [], [], []]

        def resolve(path):
            if str(path) == "/proc/13/exe":
                raise FileNotFoundError("Process exited")
            raise PermissionError(13, "Permission denied", str(path))

        def read_text(path):
            return "exim\n" if str(path) == "/proc/11/comm" else "python3\n"

        row = {"timed_out": False, "timeout_phases": []}
        with mock.patch.object(Path, "resolve", autospec=True, side_effect=resolve), \
                mock.patch.object(Path, "read_text", autospec=True, side_effect=read_text), \
                mock.patch.object(replay.os, "kill") as kill:
            replay.stop_server(server, tree, True, "/opt/exim", 5, row)
        kill.assert_called_once_with(11, signal.SIGRTMIN + 4)
        self.assertEqual(row["coverage_signal_fallback_pids"], [11])
        self.assertEqual(row["server_exit_code"], 0)
        self.assertFalse(row["timed_out"])

    def test_all_wait_settings_match_original_profuzzbench_scripts(self):
        self.assertEqual(set(REFERENCE["targets"]), {"live555", *TARGETS})
        for target, expected in REFERENCE["targets"].items():
            with self.subTest(target=target):
                settings = config.load(target)["bench"]["coverage"]
                self.assertEqual([settings["replay_args"][0], *settings["replay_args"][2:]], expected["replay_args"])
                self.assertEqual(settings["per_sample_timeout_seconds"], expected["timeout_seconds"])

    def test_unlimited_replay_is_valid_but_invalid_limits_are_rejected(self):
        value = copy.deepcopy(config.load("exim"))
        self.assertEqual(value["bench"]["coverage"]["per_sample_timeout_seconds"], 0)
        config.validate(value)
        for limit in (-1, True, float("nan"), float("inf")):
            with self.subTest(limit=limit), self.assertRaises(config.ConfigError):
                value["bench"]["coverage"]["per_sample_timeout_seconds"] = limit
                config.validate(value)

    def replay(self, *, client_timeout=False, shutdown_timeout=False, profile=True, budget=3, client_code=0,
               check_signal_policy=False, server_code=2):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sample = root / "sample.raw"
            sample.write_bytes(struct.pack("<I", 6) + b"QUIT\r\n")
            server = mock.Mock(returncode=None, pid=12345)
            server.poll.side_effect = lambda: server.returncode
            calls = []

            def wait(timeout):
                calls.append(timeout)
                if shutdown_timeout and len(calls) == 1:
                    raise subprocess.TimeoutExpired("server", timeout)
                server.returncode = -9 if shutdown_timeout else server_code
                if profile:
                    (root / "main.gcda").write_bytes(b"fresh fixture profile")
                return server.returncode

            server.wait.side_effect = wait
            settings = {"target": str(root / "server"), "target_args": [], "replayer": "/unused",
                        "replay_args": ["FTP", "2200", "1", "1000"], "per_sample_timeout_seconds": budget,
                        "_shutdown_timeout_seconds": 20}
            effect = subprocess.TimeoutExpired("aflnet-replay", 3) if client_timeout else None
            with mock.patch.object(replay.subprocess, "Popen", return_value=server) as launch, \
                    mock.patch.object(replay.subprocess, "run", side_effect=effect, return_value=mock.Mock(returncode=client_code)) as client, \
                    mock.patch.object(replay.socket, "create_connection"), \
                    mock.patch.object(replay.os, "killpg") as kill, \
                    mock.patch.object(replay.time, "sleep"):
                result = replay.replay_one(settings, sample, root, root, 1, root)
            if check_signal_policy:
                self.assertIs(launch.call_args.kwargs.get("restore_signals", True), False)
            return result, calls, client.call_args.kwargs["timeout"], kill.call_count

    def test_coverage_server_preserves_afl_sigpipe_inheritance(self):
        result, unused, unused_timeout, unused_kills = self.replay(check_signal_policy=True)
        self.assertEqual(result["status"], "PASS", result)

    def test_nonzero_server_exit_is_recorded_without_failing(self):
        result, unused, unused_timeout, unused_kills = self.replay()
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["server_exit_code"], 2)
        self.assertTrue(result["gcov_flushed"])

    def test_signal_exit_with_saved_coverage_is_explicitly_partial(self):
        result, _, _, _ = self.replay(server_code=-signal.SIGSEGV)
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["server_exit_code"], -signal.SIGSEGV)
        self.assertTrue(result["gcov_flushed"])
        self.assertTrue(result["coverage_partial"])
        self.assertIn("before termination", result["coverage_note"])

    def test_signal_exit_without_saved_coverage_still_fails(self):
        result, _, _, _ = self.replay(server_code=-signal.SIGSEGV, profile=False)
        self.assertEqual(result["status"], "FAIL", result)
        self.assertFalse(result["gcov_flushed"])
        self.assertIn("fresh .gcda", result["reason"])

    def test_replayer_timeout_still_allows_full_server_shutdown_grace(self):
        result, waits, client_timeout, unused = self.replay(client_timeout=True)
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["timeout_phases"], ["replayer"])
        self.assertTrue(result["gcov_flushed"])
        self.assertGreater(waits[0], 19)
        self.assertLessEqual(client_timeout, 3)

    def test_timeout_without_new_gcov_does_not_fail_the_sample(self):
        result, unused, unused_timeout, unused_kills = self.replay(client_timeout=True, profile=False)
        self.assertEqual(result["status"], "PASS", result)
        self.assertTrue(result["timed_out"])
        self.assertFalse(result["gcov_flushed"])

    def test_shutdown_timeout_and_forced_cleanup_are_recorded_without_failing(self):
        result, unused, unused_timeout, kills = self.replay(shutdown_timeout=True, profile=False)
        self.assertEqual(result["status"], "PASS", result)
        self.assertEqual(result["timeout_phases"], ["server_shutdown"])
        self.assertTrue(result["forced_cleanup"])
        self.assertEqual(kills, 1)

    def test_unlimited_sample_passes_no_timeout_to_replayer(self):
        result, unused, timeout, unused_kills = self.replay(budget=0)
        self.assertEqual(result["status"], "PASS", result)
        self.assertIsNone(timeout)

    def test_replayer_execution_error_still_fails(self):
        result, unused, unused_timeout, unused_kills = self.replay(client_code=1)
        self.assertEqual(result["status"], "FAIL", result)
        self.assertIn("Replay process failed: 1", result["reason"])

    def test_timeout_samples_do_not_fail_coverage_aggregation(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            (source / "main.gcno").write_bytes(b"fixture")
            (root / "targets/live555/assets").mkdir(parents=True)
            value = copy.deepcopy(config.load("live555"))
            value["bench"]["coverage"]["source_root"] = str(source)
            manifest = {"invalid_files": {}, "sequences": [
                {"sha256": "first", "first_observed_seconds": 0, "phase": "startup"},
                {"sha256": "second", "first_observed_seconds": 1, "phase": "fuzzing"}]}
            rows = [{"status": "PASS", "timed_out": True, "gcov_flushed": True, "coverage_partial": True},
                    {"status": "PASS", "timed_out": True, "gcov_flushed": False}]
            counters = {"lines_covered": 1, "lines_total": 2, "branches_covered": 1, "branches_total": 2}
            with mock.patch.object(replay, "replay_one", side_effect=rows), \
                    mock.patch.object(replay, "collect", return_value=counters):
                result = replay.run(value, manifest, root, "live555", root / "targets")
            self.assertEqual(result["status"], "PASS", result)
            self.assertEqual(result["failed"], 0)
            self.assertEqual(result["partial_samples"], 1)
            self.assertEqual(result["timed_out"], 2)
            self.assertEqual(result["timed_out_without_new_gcov"], 1)


if __name__ == "__main__":
    unittest.main()
