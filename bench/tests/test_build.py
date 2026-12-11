"""Configuration and destructive-build failure paths, without invoking Docker."""

import contextlib
import copy
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import aflnet_bench
from bench.common import config, images, provenance


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.value = copy.deepcopy(config.load("live555"))

    def test_nested_coverage_is_required_and_cannot_be_silently_disabled(self):
        del self.value["bench"]["coverage"]
        with self.assertRaises(config.ConfigError):
            config.validate(self.value)
        self.value = copy.deepcopy(config.load("live555"))
        self.value["bench"]["coverage"]["enabled"] = False
        with self.assertRaises(config.ConfigError):
            config.validate(self.value)

    def test_shell_strings_and_unrecognized_placeholders_are_rejected(self):
        self.value["bench"]["afl_fuzz_args"] = "-i corpus; echo unexpected"
        with self.assertRaisesRegex(config.ConfigError, "TOML array"):
            config.validate(self.value)
        self.value = copy.deepcopy(config.load("live555"))
        self.value["bench"]["target_args"] = ["{unknown}"]
        with self.assertRaises(config.ConfigError):
            config.validate(self.value)

    def test_managed_flags_are_rejected_even_when_attached_or_combined(self):
        for flag in ("-ooutput", "-d", "-Mmaster", "-Sslave1"):
            value = copy.deepcopy(self.value)
            value["bench"]["afl_fuzz_args"].append(flag)
            with self.subTest(flag=flag), self.assertRaisesRegex(config.ConfigError, "managed by aflnet_bench"):
                config.validate(value)

    def test_invalid_counts_and_nonfinite_timeouts_are_rejected(self):
        for field, value in [("instances", 0), ("instances", 129), ("instances", True),
                             ("startup_timeout_seconds", float("nan")), ("shutdown_timeout_seconds", 0)]:
            document = copy.deepcopy(self.value)
            document["bench"][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(config.ConfigError):
                config.validate(document)

    def test_single_and_multi_instance_counts_are_accepted(self):
        for count in (1, 3, 128):
            document = copy.deepcopy(self.value)
            document["bench"]["instances"] = count
            self.assertEqual(config.validate(document)["bench"]["instances"], count)

    def test_launch_interval_is_optional_and_must_be_finite_nonnegative(self):
        config.validate(self.value)
        for interval in (0, 0.15, 1):
            self.value["bench"]["launch_interval_seconds"] = interval
            config.validate(self.value)
        for interval in (-0.1, True, "0.15", None, float("nan"), float("inf")):
            self.value["bench"]["launch_interval_seconds"] = interval
            with self.subTest(interval=interval), self.assertRaisesRegex(config.ConfigError, "launch_interval_seconds"):
                config.validate(self.value)

    def test_tag_validation_precedes_docker_mutation(self):
        self.assertEqual(config.image_name("live555", "latest"), "aflnet-live555:latest")
        for tag in ("../other", "bad:tag", "--force", "a b"):
            with self.subTest(tag=tag), mock.patch.object(aflnet_bench, "rebuild") as rebuild, \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(aflnet_bench.main(["rebuild", "live555", "--tag=" + tag]), 2)
                rebuild.assert_not_called()

    def test_bench_dispatches_effective_instances_without_running_docker(self):
        for count in ("1", "2"):
            with mock.patch.object(aflnet_bench, "run", return_value=0) as run:
                self.assertEqual(aflnet_bench.main(["bench", "live555", "65", "--instances", count, "--output", "/unused"]), 0)
                run.assert_called_once_with("live555", 65.0, "latest", int(count), "/unused")


class BatchBuildTests(unittest.TestCase):
    def test_default_starts_all_thirteen_builds_together_after_validation(self):
        targets = sorted(config.SUPPORTED_TARGETS)
        self.assertEqual(len(targets), 13)
        barrier = threading.Barrier(len(targets))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def build(target, tag, *, cancel_event):
                self.assertEqual(load.call_count, len(targets))
                self.assertEqual(tag, "parallel-test")
                self.assertFalse(cancel_event.is_set())
                barrier.wait(timeout=5)
                return 0

            with mock.patch.object(aflnet_bench, "ROOT", root), \
                    mock.patch.object(aflnet_bench, "load", return_value={}) as load, \
                    mock.patch.object(aflnet_bench, "rebuild", side_effect=build), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(aflnet_bench.main(["rebuild", "all", "--tag", "parallel-test"]), 0)
            report = json.loads(next((root / "target/bench/all").glob("*/batch.json")).read_text())
            self.assertEqual(report["jobs"], 13)
            self.assertFalse(report["interrupted"])
            self.assertEqual(report["targets"], [{"target": target, "status": "PASS"} for target in targets])

    def test_jobs_limit_and_serial_override(self):
        for jobs in (1, 2):
            with self.subTest(jobs=jobs), tempfile.TemporaryDirectory() as temporary:
                active, maximum = 0, 0
                lock = threading.Lock()
                barrier = threading.Barrier(jobs)

                def build(*unused, **kwargs):
                    nonlocal active, maximum
                    with lock:
                        active += 1
                        maximum = max(maximum, active)
                    barrier.wait(timeout=5)
                    with lock:
                        active -= 1
                    return 0

                with mock.patch.object(aflnet_bench, "rebuild", side_effect=build), \
                        contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(aflnet_bench.rebuild_all(["a", "b", "c", "d"], "test", jobs, Path(temporary)), 0)
                self.assertEqual(maximum, jobs)

    def test_out_of_order_completions_are_saved_by_coordinator_and_sorted(self):
        release_a, release_c = threading.Event(), threading.Event()
        snapshots, writers = [], []
        write_json = aflnet_bench.write_json
        coordinator = threading.get_ident()

        def save(path, document):
            writers.append(threading.get_ident())
            snapshots.append(json.loads(json.dumps(document)))
            write_json(path, document)
            completed = {row["target"] for row in document["targets"]}
            if "b" in completed:
                release_c.set()
            if "c" in completed:
                release_a.set()

        def build(target, *unused, **kwargs):
            if target == "a":
                self.assertTrue(release_a.wait(5))
                return 1
            if target == "c":
                self.assertTrue(release_c.wait(5))
                return 2
            return 0

        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(aflnet_bench, "rebuild", side_effect=build), \
                mock.patch.object(aflnet_bench, "write_json", side_effect=save), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(aflnet_bench.rebuild_all(["c", "a", "b"], "test", 3, Path(temporary)), 1)
        self.assertEqual(set(writers), {coordinator})
        self.assertEqual([[row["target"] for row in snapshot["targets"]] for snapshot in snapshots[:4]],
                         [[], ["b"], ["b", "c"], ["a", "b", "c"]])
        self.assertEqual([row["status"] for row in snapshots[-1]["targets"]], ["FAIL", "PASS", "BLOCKED"])

    def test_expected_and_unexpected_worker_errors_do_not_stop_other_targets(self):
        def build(target, *unused, **kwargs):
            if target == "a":
                raise images.Blocked("missing fixture")
            if target == "b":
                raise RuntimeError("unexpected fixture")
            return 0

        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(aflnet_bench, "rebuild", side_effect=build), \
                contextlib.redirect_stdout(io.StringIO()):
            root = Path(temporary)
            self.assertEqual(aflnet_bench.rebuild_all(["a", "b", "c"], "test", 3, root), 1)
            rows = json.loads((root / "batch.json").read_text())["targets"]
            self.assertEqual([row["status"] for row in rows], ["BLOCKED", "FAIL", "PASS"])
            self.assertEqual(rows[1]["reason"], "unexpected fixture")

    def test_blocked_only_batch_returns_two(self):
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(aflnet_bench, "rebuild", return_value=2), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(aflnet_bench.rebuild_all(["a"], "test", 9, Path(temporary)), 2)
            self.assertEqual(json.loads((Path(temporary) / "batch.json").read_text())["jobs"], 1)

    def test_interrupt_signals_active_build_and_cancels_queued_targets(self):
        started = threading.Event()
        finish = threading.Event()
        calls = []
        waits = []
        wait = aflnet_bench.wait

        def build(target, tag, *, cancel_event):
            calls.append(target)
            started.set()
            self.assertTrue(cancel_event.wait(5))
            self.assertTrue(finish.wait(5))
            return 1

        def interrupt(futures):
            self.assertTrue(started.wait(5))
            raise KeyboardInterrupt

        def interrupted_wait(*args, **kwargs):
            waits.append(True)
            if len(waits) == 1:
                raise KeyboardInterrupt
            finish.set()
            return wait(*args, **kwargs)

        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(aflnet_bench, "rebuild", side_effect=build), \
                mock.patch.object(aflnet_bench, "as_completed", side_effect=interrupt), \
                mock.patch.object(aflnet_bench, "wait", side_effect=interrupted_wait), \
                contextlib.redirect_stdout(io.StringIO()):
            root = Path(temporary)
            self.assertEqual(aflnet_bench.rebuild_all(["a", "b", "c"], "test", 1, root), 130)
            report = json.loads((root / "batch.json").read_text())
            self.assertTrue(report["interrupted"])
            self.assertEqual([row["status"] for row in report["targets"]], ["FAIL", "BLOCKED", "BLOCKED"])
            self.assertEqual(report["targets"][0]["reason"], "Interrupted during build")
            self.assertEqual(calls, ["a"])
            self.assertGreaterEqual(len(waits), 2)

    def test_explicit_jobs_is_passed_to_batch_scheduler(self):
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(aflnet_bench, "ROOT", Path(temporary)), \
                mock.patch.object(aflnet_bench, "load", return_value={}), \
                mock.patch.object(aflnet_bench, "rebuild_all", return_value=0) as batch, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(aflnet_bench.main(["rebuild", "all", "--jobs", "2"]), 0)
            self.assertEqual(batch.call_args.args[:3], (config.SUPPORTED_TARGETS, "latest", 2))

    def test_invalid_jobs_and_preflight_errors_never_start_builds(self):
        for argv in (["rebuild", "all", "--jobs", "0"], ["rebuild", "all", "--jobs", "-2"],
                     ["rebuild", "live555", "--jobs", "2"], ["rebuild", "all", "--tag=bad:tag"]):
            with self.subTest(argv=argv), mock.patch.object(aflnet_bench, "rebuild") as build, \
                    mock.patch.object(aflnet_bench, "new_output") as output, \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(aflnet_bench.main(argv), 2)
                build.assert_not_called()
                output.assert_not_called()
        with mock.patch.object(aflnet_bench, "load", side_effect=config.ConfigError("bad final target")), \
                mock.patch.object(aflnet_bench, "rebuild") as build, \
                mock.patch.object(aflnet_bench, "new_output") as output, \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(aflnet_bench.main(["rebuild", "all"]), 2)
            build.assert_not_called()
            output.assert_not_called()

    def test_jobs_parser_rejects_noninteger_and_bench_usage(self):
        for argv in (["rebuild", "all", "--jobs", "two"], ["bench", "all", "60", "--jobs", "2"]):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as caught:
                aflnet_bench.main(argv)
            self.assertEqual(caught.exception.code, 2)

    def test_bench_all_stays_serial_and_does_not_create_build_workers(self):
        coordinator = threading.get_ident()
        calls = []

        def run(target, *unused):
            self.assertEqual(threading.get_ident(), coordinator)
            calls.append(target)
            return 0

        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(aflnet_bench, "ROOT", Path(temporary)), \
                mock.patch.object(aflnet_bench, "load", return_value={}), \
                mock.patch.object(aflnet_bench, "run", side_effect=run), \
                mock.patch.object(aflnet_bench, "ThreadPoolExecutor") as pool, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(aflnet_bench.main(["bench", "all", "60"]), 0)
            self.assertEqual(calls, sorted(config.SUPPORTED_TARGETS))
            pool.assert_not_called()


class CommandCancellationTests(unittest.TestCase):
    def test_pre_cancelled_command_never_starts(self):
        cancelled = threading.Event()
        cancelled.set()
        log = io.StringIO()
        with mock.patch.object(images.subprocess, "Popen") as popen, \
                self.assertRaises(images.BuildCancelled):
            images.command(["unused"], log, cancel_event=cancelled)
        popen.assert_not_called()
        self.assertEqual(log.getvalue(), "")

    def test_cancellable_command_drains_large_output_and_preserves_nonzero_status(self):
        with tempfile.TemporaryFile(mode="w+") as log:
            output = images.command([sys.executable, "-c", "print('x' * 1048576, end='')"], log,
                                    capture=True, cancel_event=threading.Event())
            self.assertEqual(len(output), 1048576)
            with self.assertRaises(subprocess.CalledProcessError) as caught:
                images.command([sys.executable, "-c", "print('fixture'); raise SystemExit(7)"], log,
                               capture=True, cancel_event=threading.Event())
            self.assertEqual(caught.exception.returncode, 7)
            self.assertEqual(caught.exception.output, "fixture\n")

    def test_timeout_terminates_and_reaps_owned_process(self):
        popen = subprocess.Popen
        processes = []

        def start(*args, **kwargs):
            process = popen(*args, **kwargs)
            processes.append(process)
            return process

        with tempfile.TemporaryFile(mode="w+") as log, \
                mock.patch.object(images.subprocess, "Popen", side_effect=start), \
                self.assertRaises(subprocess.TimeoutExpired):
            images.command([sys.executable, "-c", "import time; time.sleep(60)"], log,
                           timeout=.05, cancel_event=threading.Event())
        self.assertIsNotNone(processes[0].poll())

    def test_termination_escalates_to_kill_after_five_seconds(self):
        process = mock.Mock(pid=1234567)
        process.communicate.side_effect = [subprocess.TimeoutExpired("fixture", 5), ("", None)]
        with mock.patch.object(images.os, "killpg") as killpg:
            images.stop_command(process)
        self.assertEqual(killpg.call_args_list,
                         [mock.call(process.pid, signal.SIGTERM), mock.call(process.pid, signal.SIGKILL)])
        self.assertEqual(process.communicate.call_args_list, [mock.call(timeout=5), mock.call()])

    def test_cancellation_terminates_group_including_child_and_reaps_parent(self):
        script = ("import pathlib, signal, subprocess, sys, time\n"
                  "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                  "def stop(*unused):\n    child.wait(timeout=3)\n    raise SystemExit(0)\n"
                  "signal.signal(signal.SIGTERM, stop)\n"
                  "pathlib.Path(sys.argv[1]).write_text(str(child.pid))\n"
                  "time.sleep(60)\n")
        cancelled = threading.Event()
        with tempfile.TemporaryDirectory() as temporary:
            pidfile = Path(temporary) / "child.pid"

            def cancel():
                deadline = time.monotonic() + 5
                while not pidfile.exists() and time.monotonic() < deadline:
                    cancelled.wait(.01)
                cancelled.set()

            thread = threading.Thread(target=cancel)
            thread.start()
            try:
                with tempfile.TemporaryFile(mode="w+") as log, self.assertRaises(images.BuildCancelled):
                    images.command([sys.executable, "-c", script, str(pidfile)], log,
                                   capture=True, cancel_event=cancelled)
            finally:
                thread.join(timeout=6)
            self.assertFalse(thread.is_alive())
            self.assertTrue(pidfile.is_file())
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pidfile.read_text()), 0)


class BuildTests(unittest.TestCase):
    def fixture(self, directory):
        paths = ("Makefile", "afl-fuzz.c", "config.h", "llvm_mode/Makefile",
                 "bench/__init__.py", "bench/live555/Dockerfile",
                 "bench/live555/Dockerfile.dockerignore", "bench/live555/apt-packages.lock",
                 "bench/live555/src/genMakefiles", "bench/live555/patches/common.patch",
                 "bench/live555/patches/coverage-stop.patch", "bench/live555/corpus/seed",
                 "bench/live555/dictionary/rtsp.dict", "bench/live555/assets/test.aac")
        for name in paths:
            path = directory / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("fixture\n")

    def test_context_manifest_excludes_other_targets_results_and_bytecode(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.fixture(root)
            for name in ("bench/other/source.c", "target/previous/result.json", "profuzzbench/README.md",
                         "bench/live555/target/previous/result.json", "bench/common/target/generated.c",
                         "llvm_mode/target/previous/config.h",
                         "bench/live555/scripts/__pycache__/build.pyc"):
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("excluded")
            manifest = provenance.inputs(root, "live555")
            self.assertIn("bench/live555/src/genMakefiles", manifest)
            self.assertIn("afl-fuzz.c", manifest)
            self.assertIn("llvm_mode/Makefile", manifest)
            self.assertFalse(any("other" in name or "target" in Path(name).parts or "__pycache__" in name or "profuzzbench" in name
                                 for name in manifest))

    def test_image_removal_failure_prevents_build_and_preserves_failure_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.fixture(root)
            calls = []

            def command(argv, unused_log, **unused):
                calls.append(argv)
                if argv[1:3] == ["image", "ls"]:
                    return "sha256:old-image\n"
                if argv[1:3] == ["image", "rm"]:
                    raise subprocess.CalledProcessError(1, argv)
                return "29.10.1\n"

            with mock.patch.object(images, "load", return_value=config.load("live555")), \
                    mock.patch.object(images.shutil, "which", return_value="/usr/bin/docker"), \
                    mock.patch.object(images, "command", side_effect=command), \
                    contextlib.redirect_stdout(io.StringIO()):
                code = images.rebuild("live555", "candidate", root)
            self.assertEqual(code, 1)
            self.assertFalse(any(argv[1] == "build" for argv in calls))
            self.assertNotIn("--force", sum(calls, []))
            report = json.loads(next((root / "target/bench/live555").glob("*/result.json")).read_text())
            self.assertEqual(report["status"], "FAIL")
            self.assertEqual(report["previous_image_id"], "sha256:old-image")

    def test_image_source_mismatch_cannot_pass(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.fixture(root)

            def command(argv, unused_log, **unused):
                if argv[1:3] == ["image", "ls"]:
                    return ""
                if argv[1:3] == ["image", "inspect"]:
                    return json.dumps([{"Id": "sha256:test", "Config": {"Labels": {
                        "org.aflnet.context-sha256": provenance.fingerprint(provenance.inputs(root, "live555"))}}}])
                if argv[1] == "run":
                    return json.dumps({"manifest": {}, "context_sha256": "wrong"})
                return "29.10.1"

            with mock.patch.object(images, "load", return_value=config.load("live555")), \
                    mock.patch.object(images.shutil, "which", return_value="/usr/bin/docker"), \
                    mock.patch.object(images, "command", side_effect=command), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(images.rebuild("live555", root=root), 1)
            report = json.loads(next((root / "target/bench/live555").glob("*/result.json")).read_text())
            self.assertEqual(report["status"], "FAIL")
            self.assertIn("Image sources differ", report["reason"])


    def test_cancellation_writes_failure_and_never_runs_later_docker_steps(self):
        for stage in ("info", "build"):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                self.fixture(root)
                cancelled = threading.Event()
                calls = []

                def command(argv, unused_log, **kwargs):
                    self.assertIs(kwargs["cancel_event"], cancelled)
                    calls.append(argv)
                    if argv[1] == stage:
                        cancelled.set()
                        raise images.BuildCancelled("Interrupted by user")
                    return "" if argv[1:3] == ["image", "ls"] else "29.10.1"

                with mock.patch.object(images, "load", return_value=config.load("live555")), \
                        mock.patch.object(images.shutil, "which", return_value="/usr/bin/docker"), \
                        mock.patch.object(images, "command", side_effect=command), \
                        contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(images.rebuild("live555", root=root, cancel_event=cancelled), 1)
                result = json.loads(next((root / "target/bench/live555").glob("*/result.json")).read_text())
                self.assertEqual(result["status"], "FAIL")
                self.assertEqual(result["reason"], "Interrupted by user")
                self.assertEqual(calls[-1][1], stage)
                self.assertFalse(any(argv[1] == "run" or argv[1:3] == ["image", "inspect"] for argv in calls))


if __name__ == "__main__":
    unittest.main()
