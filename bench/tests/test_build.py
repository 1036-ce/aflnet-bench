"""Configuration and destructive-build failure paths, without invoking Docker."""

import contextlib
import copy
import io
import json
from pathlib import Path
import subprocess
import tempfile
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


if __name__ == "__main__":
    unittest.main()
