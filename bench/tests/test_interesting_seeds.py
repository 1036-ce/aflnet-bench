"""Offline selection ordering, evidence integrity and resumable observation policy."""

import contextlib
import copy
import fcntl
import gzip
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import struct
import tempfile
import threading
import time
import unittest
from unittest import mock

import aflnet_bench
from bench.common import config, interesting_seeds as select


def bitmap(*entries):
    data = bytearray(64)
    for position, count_class in entries:
        data[position] = count_class
    return bytes(data)


def failure(kind="timeout"):
    return {"kind": kind, "feedback_valid": False, "cleanup_complete": True, "bitmap": None, "complete": True}


class FakeBackend:
    def __init__(self, feedback):
        self.feedback = copy.deepcopy(feedback)
        self.calls, self.budgets, self.closed = [], [], 0

    def preflight(self, context):
        return {"map_size": 64}

    def recover(self, context, analysis, fingerprint):
        pass

    def close(self):
        self.closed += 1

    def measure(self, context, item, role, analysis, fingerprint):
        self.calls.append((item["sha256"], role))
        self.budgets.append(context["timeout"])
        sample = analysis / "inputs" / (item["id"] + ".raw")
        assert select.sha(sample.read_bytes()) == item["sha256"]
        values = self.feedback[item["sha256"]]
        value = values.pop(0) if len(values) > 1 or isinstance(values[0], BaseException) else values[0]
        if isinstance(value, BaseException):
            raise value
        if isinstance(value, dict):
            return value
        directory = analysis / "evidence" / item["id"] / role
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / "bitmap.bin.gz"
        path.write_bytes(gzip.compress(value, mtime=0))
        return {"kind": "normal", "feedback_valid": True, "cleanup_complete": True, "complete": True,
                "bitmap": {"path": str(path.relative_to(analysis)), "sha256": select.sha(value), "size": len(value)}}


class Fixture:
    def __init__(self, root, records=None, instances=1):
        self.root, self.hashes = root, {}
        self.directory = root / "catalog/sequences"
        self.directory.mkdir(parents=True)
        self.config = copy.deepcopy(config.load("bftpd"))
        self.config["bench"]["instances"] = instances
        self.request = {"target": "bftpd", "config": self.config}
        self.result = {"status": "FAIL", "finished_at": "2026-12-11T00:00:00+00:00", "config": self.config,
                       "image_id": "sha256:" + "a" * 64, "image_metadata": {"context_sha256": "b" * 64},
                       "container_removed": True}
        self.manifest = {"sequences": []}
        for name, initial, queue_id, slot in records or [("initial", True, 0, 0), ("candidate", False, 1, 0)]:
            data = struct.pack("<I", len(name)) + name.encode()
            key = self.hashes[name] = select.sha(data)
            (self.directory / (key + ".raw")).write_bytes(data)
            prefix = "out/replayable-queue/" if instances == 1 else f"out/fuzzer{slot}/replayable-queue/"
            path = prefix + f"id:{queue_id:06d}," + ("orig:" + name if initial else "src:000000,op:havoc")
            self.manifest["sequences"].append({"sha256": key, "bytes": len(data), "first_observed_seconds": -queue_id,
                                                "sources": [{"path": path, "initial": initial}]})
        self.save()

    def save(self):
        for name, value in (("request.json", self.request), ("result.json", self.result), ("catalog/manifest.json", self.manifest)):
            (self.root / name).write_text(json.dumps(value))

    def backend(self, feedback):
        return FakeBackend({self.hashes[name]: values for name, values in feedback.items()})

    def report(self):
        return select.read_json(self.root / "catalog/interesting_seed_analysis/report.json")

    def run(self, backend, **kwargs):
        with contextlib.redirect_stdout(io.StringIO()):
            return select.run(self.root, backend=backend, **kwargs)


class InputTests(unittest.TestCase):
    def test_network_replay_uses_original_fuzz_source_port_and_timeouts(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            f.config["bench"]["afl_fuzz_args"] += ["-l", "5061", "-W", "100", "-w", "2000"]
            f.save()
            context = select.load_context(f.root)
            self.assertEqual(context["client_source_port"], 5061)
            self.assertEqual(context["replay_args"], ["FTP", "21", "100", "2000"])
            f.config["bench"]["afl_fuzz_args"][f.config["bench"]["afl_fuzz_args"].index("-l") + 1] = "80"
            f.save()
            with self.assertRaises(select.SelectionBlocked):
                select.load_context(f.root)

    def test_uses_original_afl_timeout_and_allows_completed_failed_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            f.config["bench"]["afl_fuzz_args"][f.config["bench"]["afl_fuzz_args"].index("-t") + 1] = "20000+"
            f.config["bench"]["coverage"]["per_sample_timeout_seconds"] = 0
            f.save()
            self.assertEqual(select.load_context(f.root)["timeout"], 20)
            self.assertTrue(select.load_context(f.root)["skip_initial_timeouts"])
            args = f.config["bench"]["afl_fuzz_args"]
            for value in ("0", "0+", "-1", "nan", "inf", "9" * 400):
                args[args.index("-t") + 1] = value
                f.save()
                with self.subTest(value=value), self.assertRaises(select.SelectionBlocked):
                    select.load_context(f.root)
            args[args.index("-t") + 1] = "20000+"
            f.result.pop("finished_at")
            f.save()
            with self.assertRaises(select.SelectionBlocked):
                select.load_context(f.root)

    def test_queue_id_precedes_slot_unknowns_append_and_any_initial_source_wins(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary), [("initial", True, 7, 1), ("late", False, 100, 0),
                                          ("early", False, 2, 1), ("unknown", False, 0, 0)], instances=2)
            f.manifest["sequences"][-1]["sources"][0]["path"] = "unrecognized"
            f.manifest["sequences"][0]["sources"].insert(0, {"path": "out/fuzzer0/replayable-queue/id:000005,src:1", "initial": False})
            f.save()
            (f.directory / "alias.raw").write_bytes((f.directory / (f.hashes["early"] + ".raw")).read_bytes())
            seeds = select.scan_seeds(select.load_context(f.root))
            self.assertEqual([s["sha256"] for s in seeds], [f.hashes[n] for n in ("initial", "early", "late", "unknown")])
            self.assertEqual(seeds[0]["order_key"], [5, 0])
            self.assertEqual(len(seeds[1]["paths"]), 2)
            self.assertTrue(seeds[-1]["order_degraded"])

    def test_missing_malformed_and_misnamed_inputs_do_not_hide_valid_alias(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            original = f.directory / (f.hashes["candidate"] + ".raw")
            (f.directory / "alias.raw").write_bytes(original.read_bytes())
            original.write_bytes(struct.pack("<I", 3) + b"bad")
            (f.directory / "malformed").write_bytes(b"bad")
            seeds = select.scan_seeds(select.load_context(f.root))
            candidate = next(s for s in seeds if s["sha256"] == f.hashes["candidate"])
            self.assertIsNone(candidate["error"])
            self.assertEqual(candidate["paths"], ["alias.raw"])
            self.assertEqual(sum(bool(s["error"]) for s in seeds), 2)
            (f.directory / "alias.raw").unlink()
            seeds = select.scan_seeds(select.load_context(f.root))
            self.assertIn("missing", next(s for s in seeds if s["sha256"] == f.hashes["candidate"])["error"])


class DedupCommandTests(unittest.TestCase):
    def invoke(self, argv):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return aflnet_bench.main(["dedup", *map(str, argv)])

    def test_dispatch_uses_directory_resume_output_and_tag_and_preserves_exit_codes(self):
        for code in (0, 1, 2, 130):
            with self.subTest(code=code), mock.patch.object(select, "run", return_value=code) as run, \
                    mock.patch.object(aflnet_bench, "load", side_effect=AssertionError("current config used")), \
                    mock.patch.object(aflnet_bench, "image_name", side_effect=AssertionError("tag used")):
                self.assertEqual(self.invoke(["all", "--resume", "--output", "chosen-output"]), code)
                run.assert_called_once_with("all", resume=True, output_root="chosen-output", tag="latest", workers=1)

    def test_explicit_fallback_tag_is_forwarded(self):
        with mock.patch.object(select, "run", return_value=0) as run:
            self.assertEqual(self.invoke(["folder", "--tag", "zsq"]), 0)
            run.assert_called_once_with("folder", resume=False, output_root=None, tag="zsq", workers=1)

    def test_removed_options_and_missing_directory_are_parser_errors(self):
        for argv in ([], ["folder", "--timeout", "1"], ["folder", "--output-root", "out"],
                     ["folder", "--instances", "3"]):
            with self.subTest(argv=argv), mock.patch.object(select, "run") as run:
                with self.assertRaises(SystemExit) as caught:
                    self.invoke(argv)
                self.assertEqual(caught.exception.code, 2)
                run.assert_not_called()

    def test_invalid_fallback_tag_blocks_before_docker(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            with mock.patch.object(select, "DockerBackend") as backend:
                self.assertEqual(self.invoke([f.root, "--tag", "../bad"]), 2)
                backend.assert_not_called()

    def test_blocked_execution_failure_and_interrupt_keep_distinct_exit_codes(self):
        for error, code in ((select.SelectionBlocked("invalid metadata"), 2), (OSError("disk error"), 1),
                            (ValueError("invalid execution"), 1), (RuntimeError("worker error"), 1),
                            (KeyboardInterrupt(), 130)):
            with self.subTest(error=type(error)), mock.patch.object(select, "run", side_effect=error):
                self.assertEqual(self.invoke(["folder"]), code)

    def test_renamed_hardlinked_run_is_read_only_and_requires_explicit_resume(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Fixture(Path(temporary) / "original")
            # A complete run may have names that formerly triggered the
            # catalog/sequences path heuristic. Its own metadata is decisive.
            clone = Path(temporary) / "elsewhere/catalog/sequences"
            shutil.copytree(source.root, clone, copy_function=os.link)
            originals = {p.relative_to(source.root): (p.read_bytes(), p.stat().st_ino, p.stat().st_mtime_ns)
                         for p in source.root.rglob("*") if p.is_file()}
            backend = source.backend({"initial": [bitmap((0, 1))], "candidate": [bitmap((1, 1))]})
            with mock.patch.object(select, "DockerBackend", return_value=backend), \
                    mock.patch.object(aflnet_bench, "load", side_effect=AssertionError("current config used")):
                self.assertEqual(self.invoke([clone]), 0)
                calls = len(backend.calls)
                self.assertEqual(self.invoke([clone]), 2)
                self.assertEqual(self.invoke([clone, "--resume"]), 0)
                self.assertEqual(len(backend.calls), calls)
            report = select.read_json(clone / "catalog/interesting_seed_analysis/report.json")
            self.assertEqual(report["run"], str(clone.resolve()))
            self.assertEqual(report["target"], "bftpd")
            self.assertEqual(report["image_id"], source.result["image_id"])
            self.assertEqual((report["initial_copied"], report["output_total"]), (1, 2))
            self.assertFalse((source.root / "catalog/interesting_seed_analysis").exists())
            for relative, original in originals.items():
                for root in (source.root, clone):
                    p = root / relative
                    self.assertEqual((p.read_bytes(), p.stat().st_ino, p.stat().st_mtime_ns), original)

    def test_missing_metadata_or_unfinished_run_blocks_before_docker(self):
        for missing in ("request.json", "result.json", "catalog/manifest.json", "catalog/sequences", None):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as temporary:
                f = Fixture(Path(temporary))
                if missing == "catalog/sequences":
                    shutil.rmtree(f.directory)
                elif missing:
                    (f.root / missing).unlink()
                else:
                    f.result.pop("finished_at")
                    f.save()
                with mock.patch.object(select, "DockerBackend") as backend:
                    self.assertEqual(self.invoke([f.root]), 2)
                    backend.assert_not_called()
                self.assertFalse((f.root / "catalog/interesting_seed_analysis").exists())

    def test_moved_checkpoint_is_not_migrated_and_new_output_preserves_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary) / "original")
            backend = f.backend({"initial": [bitmap((0, 1))], "candidate": [bitmap((1, 1))]})
            with mock.patch.object(select, "DockerBackend", return_value=backend):
                self.assertEqual(self.invoke([f.root]), 0)
                clone = Path(temporary) / "renamed"
                shutil.copytree(f.root, clone, copy_function=os.link)
                analysis = clone / "catalog/interesting_seed_analysis"
                before = {name: (analysis / name).read_bytes() for name in ("report.json", "checkpoint.json")}
                calls = len(backend.calls)
                self.assertEqual(self.invoke([clone, "--resume"]), 2)
                self.assertEqual(len(backend.calls), calls)
                output = Path(temporary) / "new-output"
                self.assertEqual(self.invoke([clone, "--output", output]), 0)
                self.assertEqual(select.read_json(output / "interesting_seed_analysis/report.json")["output_total"], 2)
                for name, data in before.items():
                    self.assertEqual((analysis / name).read_bytes(), data)
                    self.assertEqual((f.root / "catalog/interesting_seed_analysis" / name).read_bytes(), data)


class SelectionTests(unittest.TestCase):
    def test_calibration_updates_shared_feedback_and_rejected_candidate_is_not_calibrated(self):
        with tempfile.TemporaryDirectory() as temporary:
            names = ["initial", "count", "position", "redundant", "later"]
            f = Fixture(Path(temporary), [(n, i == 0, i, 0) for i, n in enumerate(names)])
            backend = f.backend({
                "initial": [bitmap((0, 1)), bitmap((0, 2))],
                "count": [bitmap((0, 2))],
                "position": [bitmap((7, 1)), bitmap((8, 1))],
                "redundant": [bitmap((0, 1))],
                "later": [bitmap((8, 1))]})
            self.assertEqual(f.run(backend), 0)
            report = f.report()
            self.assertEqual([r["primary"]["hnb"] for r in report["seeds"][1:]], [0, 2, 0, 0])
            self.assertEqual(report["selected"], 1)
            self.assertEqual(report["output_total"], 2)
            self.assertTrue(report["baseline_complete"])
            self.assertEqual(report["observed_positions"], 3)
            self.assertEqual(report["calibration_executions"], 80)
            self.assertEqual(report["variable_seeds"], 2)
            self.assertIsNone(report["seeds"][1]["calibration"])
            self.assertEqual(report["seeds"][2]["calibration"]["exec_cksum"],
                             select.Calibration(False, bitmap((7, 1)), 2).checksum)
            self.assertEqual(backend.budgets[:40], [5] * 40)
            self.assertEqual(backend.budgets[42:82], [6.25] * 40)

    def test_count_only_candidate_is_kept_and_initial_alias_copied_once(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            source = f.directory / (f.hashes["initial"] + ".raw")
            (f.directory / "alias.raw").write_bytes(source.read_bytes())
            backend = f.backend({"initial": [bitmap((0, 1))], "candidate": [bitmap((0, 2))]})
            self.assertEqual(f.run(backend), 0)
            report = f.report()
            self.assertEqual(report["seeds"][1]["primary"]["hnb"], 1)
            self.assertEqual(report["initial_copied"], 1)
            self.assertEqual(report["selected"], 1)
            self.assertEqual(len(backend.calls), 17)  # initial 8; candidate admission + 8
            self.assertEqual(report["calibration_executions"], 16)
            self.assertEqual({p.stem for p in (f.root / "catalog/unique_interesting_seed").iterdir()},
                             set(f.hashes.values()))

    def test_calibration_failure_keeps_candidate_and_feedback_already_committed(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary), [("initial", True, 0, 0), ("candidate", False, 1, 0), ("later", False, 2, 0)])
            backend = f.backend({"initial": [bitmap((0, 1))],
                                 "candidate": [bitmap((1, 1)), bitmap((2, 1)), failure()],
                                 "later": [bitmap((2, 1))]})
            self.assertEqual(f.run(backend), 1)
            report = f.report()
            self.assertTrue(report["baseline_complete"])
            self.assertEqual(report["selected"], 1)
            self.assertEqual(report["calibration_failures"], 1)
            self.assertEqual(report["seeds"][1]["calibration"]["fault"], "timeout")
            self.assertEqual(report["seeds"][2]["primary"]["hnb"], 0)
            self.assertEqual(report["observed_positions"], 3)

    def test_initial_timeout_plus_skips_but_keeps_partial_feedback_and_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary), [("initial", True, 0, 0), ("good", True, 1, 0), ("candidate", False, 2, 0)])
            args = f.config["bench"]["afl_fuzz_args"]
            args[args.index("-t") + 1] = "5000+"
            f.save()
            backend = f.backend({"initial": [bitmap((0, 1)), failure()],
                                 "good": [bitmap((1, 1))], "candidate": [bitmap((0, 1))]})
            self.assertEqual(f.run(backend), 1)
            report = f.report()
            self.assertEqual(report["initial_actions"], ["skip", "accept"])
            self.assertFalse(report["baseline_complete"])
            self.assertEqual(report["initial_copied"], 2)
            self.assertEqual(report["selected"], 0)
            self.assertEqual(report["seeds"][2]["primary"]["hnb"], 0)

    def test_initial_crash_timeout_and_no_instrumentation_follow_dry_run_policy(self):
        for value, fault in ((failure(), "timeout"), (failure("crash"), "crash"), (bitmap(), "no_instrumentation")):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as temporary:
                f = Fixture(Path(temporary))
                backend = f.backend({"initial": [value]})
                self.assertEqual(f.run(backend), 1)
                report = f.report()
                self.assertEqual(report["status"], "INCOMPLETE")
                self.assertEqual(report["initial_actions"], ["fatal"])
                self.assertIn(fault, report["reason"])
                self.assertEqual(report["initial_copied"], 1)
                calls = len(backend.calls)
                self.assertEqual(f.run(backend, resume=True), 1)
                self.assertEqual(len(backend.calls), calls)

    def test_all_initials_skipped_stops_before_candidates(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            f.config["bench"]["env"]["AFL_SKIP_CRASHES"] = ""
            f.save()
            backend = f.backend({"initial": [failure("crash")]})
            self.assertEqual(f.run(backend), 1)
            self.assertIn("All initial", f.report()["reason"])
            self.assertEqual(f.report()["initial_actions"], ["skip"])

    def test_no_novelty_initial_is_kept_and_empty_candidate_is_rejected_normally(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary), [("initial", True, 0, 0), ("same", True, 1, 0), ("candidate", False, 2, 0)])
            backend = f.backend({"initial": [bitmap((0, 1))], "same": [bitmap((0, 1))], "candidate": [bitmap()]})
            self.assertEqual(f.run(backend), 0)
            report = f.report()
            self.assertEqual(report["seeds"][1]["calibration"]["fault"], "no_new_bits")
            self.assertTrue(report["baseline_complete"])
            self.assertEqual(report["output_total"], 2)
            self.assertEqual(report["selected"], 0)
            self.assertEqual(report["primary_failures"], 0)

    def test_fast_cal_is_read_from_run_environment_even_when_empty(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            f.config["bench"]["env"]["AFL_FAST_CAL"] = ""
            f.save()
            backend = f.backend({"initial": [bitmap((0, 1))], "candidate": [bitmap((1, 1))]})
            self.assertEqual(f.run(backend), 0)
            self.assertEqual(len(backend.calls), 7)
            self.assertTrue(f.report()["fast_cal"])

    def test_resume_restores_mid_calibration_state_and_never_repeats_completed_observations(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            backend = f.backend({"initial": [bitmap((0, 1)), bitmap((0, 2)), KeyboardInterrupt()]})
            self.assertEqual(f.run(backend), 130)
            report = f.report()
            self.assertEqual(report["calibration_executions"], 2)
            self.assertEqual(report["variable_positions"], 1)
            resumed = f.backend({"initial": [bitmap((0, 2))], "candidate": [bitmap((0, 2))]})
            self.assertEqual(f.run(resumed, resume=True), 0)
            self.assertEqual(resumed.calls[0], (f.hashes["initial"], "calibration-3"))
            self.assertEqual(len(resumed.calls), 39)
            calls = len(resumed.calls)
            before = (f.report()["virgin_sha256"], f.report()["var_bytes_sha256"])
            self.assertEqual(f.run(resumed, resume=True), 0)
            self.assertEqual(len(resumed.calls), calls)
            self.assertEqual((f.report()["virgin_sha256"], f.report()["var_bytes_sha256"]), before)

    def test_interrupt_after_candidate_copy_uses_cached_primary(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            backend = f.backend({"initial": [bitmap((0, 1))], "candidate": [bitmap((1, 1))]})
            original = select.Selection.copy_selected
            def interrupt(selection, item, snapshot):
                original(selection, item, snapshot)
                if not item["initial"]:
                    raise KeyboardInterrupt
            with mock.patch.object(select.Selection, "copy_selected", interrupt):
                self.assertEqual(f.run(backend), 130)
            self.assertEqual(len(backend.calls), 9)
            self.assertEqual(f.run(backend, resume=True), 0)
            self.assertEqual(len(backend.calls), 17)
            self.assertEqual(backend.calls.count((f.hashes["candidate"], "primary")), 1)

    def test_candidate_resume_keeps_primary_checksum_and_calibration_feedback(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary), [("initial", True, 0, 0), ("candidate", False, 1, 0), ("later", False, 2, 0)])
            backend = f.backend({"initial": [bitmap((0, 1))],
                                 "candidate": [bitmap((1, 1)), bitmap((2, 1)), KeyboardInterrupt()]})
            self.assertEqual(f.run(backend), 130)
            partial = f.report()["seeds"][1]["calibration"]
            self.assertEqual(partial["attempts"], 1)
            self.assertEqual(partial["stage_max"], 40)
            resumed = f.backend({"candidate": [bitmap((2, 1))], "later": [bitmap((2, 1))]})
            self.assertEqual(f.run(resumed, resume=True), 0)
            self.assertEqual(resumed.calls[0], (f.hashes["candidate"], "calibration-2"))
            self.assertEqual(resumed.budgets[0], 6.25)
            report = f.report()
            self.assertEqual(report["seeds"][1]["calibration"]["exec_cksum"], partial["exec_cksum"])
            self.assertEqual(report["seeds"][2]["primary"]["hnb"], 0)
            self.assertEqual(report["observed_positions"], 3)

    def test_failed_candidate_primary_never_calibrates_or_updates_feedback(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary), [("initial", True, 0, 0), ("failed", False, 1, 0), ("later", False, 2, 0)])
            backend = f.backend({"initial": [bitmap((0, 1))], "failed": [failure("crash")],
                                 "later": [bitmap((1, 1))]})
            self.assertEqual(f.run(backend), 1)
            report = f.report()
            self.assertEqual(report["primary_failures"], 1)
            self.assertIsNone(report["seeds"][1]["calibration"])
            self.assertEqual(report["seeds"][2]["primary"]["hnb"], 2)
            self.assertEqual(report["selected"], 1)

    def test_interrupt_after_initial_copy_resumes_without_observations_lost(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            backend = f.backend({"initial": [bitmap((0, 1))], "candidate": [bitmap((1, 1))]})
            original = select.Selection.copy_selected
            def interrupt(selection, item, snapshot):
                original(selection, item, snapshot)
                if item["initial"]:
                    raise KeyboardInterrupt
            with mock.patch.object(select.Selection, "copy_selected", interrupt):
                self.assertEqual(f.run(backend), 130)
            self.assertEqual(len(backend.calls), 0)
            self.assertEqual(f.run(backend, resume=True), 0)
            self.assertEqual(len(backend.calls), 17)

    def test_checkpoint_write_interruption_reconstructs_all_shared_maps(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            backend = f.backend({"initial": [bitmap((0, 1)), bitmap((0, 2))], "candidate": [bitmap((0, 2))]})
            original, interrupted = select.Selection.append_journal, []
            def interrupt(selection, index, row):
                if index == 0 and row["calibration"]["attempts"] == 2 and not interrupted:
                    interrupted.append(True)
                    raise KeyboardInterrupt
                return original(selection, index, row)
            with mock.patch.object(select.Selection, "append_journal", interrupt):
                self.assertEqual(f.run(backend), 130)
            self.assertEqual(f.run(backend, resume=True), 0)
            self.assertEqual(len(backend.calls), 41)
            self.assertEqual(f.report()["selected"], 0)

    def test_existing_outputs_changed_settings_and_old_checkpoints_are_blocked(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            backend = f.backend({"initial": [bitmap((0, 1))], "candidate": [bitmap((1, 1))]})
            self.assertEqual(f.run(backend), 0)
            with self.assertRaises(select.SelectionBlocked):
                f.run(backend)
            args = f.config["bench"]["afl_fuzz_args"]
            original_timeout = args[args.index("-t") + 1]
            args[args.index("-t") + 1] = "30000"
            f.save()
            with self.assertRaises(select.SelectionBlocked):
                f.run(backend, resume=True)
            args[args.index("-t") + 1] = original_timeout
            f.save()
            checkpoint = f.root / "catalog/interesting_seed_analysis/checkpoint.json"
            state = select.read_json(checkpoint)
            state["rule_version"] = 3
            select.write_json(checkpoint, state)
            with self.assertRaisesRegex(select.SelectionBlocked, "incompatible"):
                f.run(backend, resume=True)

    def test_corrupt_bitmap_checkpoint_and_active_lock_block_resume(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            backend = f.backend({"initial": [bitmap((0, 1))], "candidate": [bitmap((1, 1))]})
            self.assertEqual(f.run(backend), 0)
            analysis = f.root / "catalog/interesting_seed_analysis"
            with (analysis / ".lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaisesRegex(select.SelectionBlocked, "owns"):
                    f.run(backend, resume=True)
            checkpoint = analysis / "checkpoint.json"
            original = checkpoint.read_bytes()
            state = json.loads(original)
            state["rows"][0]["calibration"]["stage_max"] = 40
            select.write_json(checkpoint, state)
            with self.assertRaisesRegex(select.SelectionBlocked, "evidence"):
                f.run(backend, resume=True)
            checkpoint.write_bytes(original)
            descriptor = f.report()["seeds"][0]["calibration"]["observations"][0]["measurement"]["bitmap"]
            path = analysis / descriptor["path"]
            original_map = path.read_bytes()
            path.write_bytes(gzip.compress(bitmap((5, 1))))
            with self.assertRaisesRegex(select.SelectionBlocked, "checksum"):
                f.run(backend, resume=True)
            path.write_bytes(original_map[:8])
            with self.assertRaisesRegex(select.SelectionBlocked, "bitmap evidence"):
                f.run(backend, resume=True)

    def test_missing_output_is_repaired_without_execution_and_orphans_removed(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            backend = f.backend({"initial": [bitmap((0, 1))], "candidate": [bitmap((1, 1))]})
            self.assertEqual(f.run(backend), 0)
            output = f.root / "catalog/unique_interesting_seed"
            for path in output.iterdir():
                path.unlink()
            orphan = output / ("f" * 64 + ".raw")
            orphan.write_bytes(b"orphan")
            calls = len(backend.calls)
            self.assertEqual(f.run(backend, resume=True), 0)
            self.assertFalse(orphan.exists())
            self.assertEqual(len(list(output.iterdir())), 2)
            self.assertEqual(len(backend.calls), calls)

    def test_missing_input_reports_incomplete_baseline_and_other_candidates_continue(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            (f.directory / (f.hashes["initial"] + ".raw")).unlink()
            backend = f.backend({"candidate": [bitmap((0, 1))]})
            self.assertEqual(f.run(backend), 1)
            self.assertEqual(f.report()["selected"], 1)
            self.assertFalse(f.report()["baseline_complete"])
            self.assertEqual(f.report()["initial_copied"], 0)
            self.assertEqual(f.report()["output_total"], 1)

    def test_output_override_and_preflight_failure_leave_originals_alone(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary) / "run")
            backend = f.backend({"initial": [bitmap((0, 1))], "candidate": [bitmap((1, 1))]})
            out = Path(temporary) / "analysis"
            self.assertEqual(f.run(backend, output_root=out), 0)
            self.assertFalse((f.root / "catalog/interesting_seed_analysis").exists())
            self.assertTrue((out / "interesting_seed_analysis/report.json").exists())
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            backend = f.backend({})
            with mock.patch.object(backend, "preflight", side_effect=select.SelectionBlocked("missing image")):
                with self.assertRaises(select.SelectionBlocked):
                    f.run(backend)
            self.assertFalse((f.root / "catalog/interesting_seed_analysis").exists())

    def test_unavailable_worker_stops_and_resumes_unfinished_calibration(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            backend = f.backend({"initial": [bitmap((0, 1))],
                                 "candidate": [bitmap((1, 1)), select.BackendUnavailable("replacement not ready")]})
            self.assertEqual(f.run(backend), 1)
            self.assertEqual(f.report()["status"], "INCOMPLETE")
            self.assertEqual(f.report()["selected"], 1)
            resumed = f.backend({"candidate": [bitmap((1, 1))]})
            self.assertEqual(f.run(resumed, resume=True), 0)
            self.assertEqual(resumed.calls[0], (f.hashes["candidate"], "calibration-1"))
            self.assertEqual(len(resumed.calls), 8)


class ReplayImageTests(unittest.TestCase):
    def prepare(self, root, tag="latest"):
        f = Fixture(root)
        f.result["image_metadata"]["target_builds"] = {"variants": {"fuzz": {"sha256": "c" * 64}}}
        f.save()
        context = select.load_context(root, tag=tag)
        caps = {"target": "bftpd", "context_sha256": "b" * 64,
                "binary": context["config"]["bench"]["target"], "binary_sha256": "c" * 64,
                "build_binary_sha256": "c" * 64, "map_size": 64,
                "semantics_sha256": select.semantics_sha256(*[(config.ROOT / name).read_text()
                    for name in ("afl-fuzz.c", "config.h", "hash.h")]), "hash_arch": "x86_64-little"}
        return f, context, caps

    def execute(self, context, caps, calls, original_available, fallback_id="sha256:" + "d" * 64):
        def command(argv, **kwargs):
            calls.append(argv)
            if argv[:3] == ["docker", "image", "ls"]:
                return context["original_image_id"] + "\n" if original_available else ""
            if argv[:3] == ["docker", "image", "inspect"]:
                self.assertEqual(argv[3], context["fallback_image"])
                if fallback_id is None:
                    raise subprocess.CalledProcessError(1, argv)
                return json.dumps([{"Id": fallback_id}])
            if argv[:2] == ["docker", "run"]:
                self.assertIn(context["image_id"], argv)
                self.assertIn("--pull=never", argv)
                return json.dumps(caps)
            if argv[:2] == ["docker", "ps"]:
                return ""  # Original container has been removed.
            raise AssertionError(f"Unexpected command: {argv}")
        return command

    def test_existing_original_image_works_without_original_container(self):
        with tempfile.TemporaryDirectory() as temporary:
            f, context, caps = self.prepare(Path(temporary), tag="unused-tag")
            context.update(container_id="f" * 64, container_removed=False)
            backend, calls = select.DockerBackend(), []
            with mock.patch.object(select.shutil, "which", return_value="docker"), \
                    mock.patch.object(backend, "execute", self.execute(context, caps, calls, True)):
                self.assertEqual(backend.preflight(context), caps)
            self.assertEqual(context["image_source"], "original")
            self.assertEqual(context["image_id"], f.result["image_id"])
            self.assertFalse(any(c[:3] == ["docker", "image", "inspect"] for c in calls))
            self.assertTrue(any(c[:2] == ["docker", "ps"] for c in calls))

    def test_missing_original_uses_requested_tag_and_pins_its_image_id(self):
        for tag in ("latest", "zsq"):
            with self.subTest(tag=tag), tempfile.TemporaryDirectory() as temporary:
                f, context, caps = self.prepare(Path(temporary), tag)
                caps.update(context_sha256="e" * 64, binary_sha256="f" * 64, build_binary_sha256="f" * 64)
                context.update(container_id="f" * 64, container_removed=False)
                backend, calls = select.DockerBackend(), []
                with mock.patch.object(select.shutil, "which", return_value="docker"), \
                        mock.patch.object(backend, "execute", self.execute(context, caps, calls, False)), \
                        contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(backend.preflight(context), caps)
                self.assertIn(["docker", "image", "inspect", "aflnet-bftpd:" + tag], calls)
                self.assertEqual(context["image_id"], "sha256:" + "d" * 64)
                self.assertEqual(context["original_image_id"], f.result["image_id"])
                self.assertEqual(context["image_source"], "fallback")
                self.assertFalse(any(c[:2] == ["docker", "ps"] for c in calls))

    def test_missing_fallback_image_reports_rebuild_command_before_output_creation(self):
        with tempfile.TemporaryDirectory() as temporary:
            f, context, caps = self.prepare(Path(temporary), "zsq")
            backend, calls = select.DockerBackend(), []
            with mock.patch.object(select.shutil, "which", return_value="docker"), \
                    mock.patch.object(backend, "execute", self.execute(context, caps, calls, False, None)):
                with self.assertRaisesRegex(select.SelectionBlocked, "rebuild bftpd --tag zsq"):
                    f.run(backend, tag="zsq")
            self.assertFalse((f.root / "catalog/interesting_seed_analysis").exists())
            self.assertFalse(any(c[:2] == ["docker", "run"] for c in calls))

    def test_docker_failure_does_not_trigger_fallback(self):
        with tempfile.TemporaryDirectory() as temporary:
            _, context, _ = self.prepare(Path(temporary))
            backend = select.DockerBackend()
            with mock.patch.object(select.shutil, "which", return_value="docker"), \
                    mock.patch.object(backend, "execute", side_effect=subprocess.CalledProcessError(1, ["docker", "image", "ls"])) as command:
                with self.assertRaises(select.SelectionBlocked):
                    backend.preflight(context)
            self.assertEqual(command.call_count, 1)

    def test_original_image_provenance_failure_does_not_trigger_fallback(self):
        with tempfile.TemporaryDirectory() as temporary:
            _, context, caps = self.prepare(Path(temporary))
            caps["context_sha256"] = "e" * 64
            backend, calls = select.DockerBackend(), []
            with mock.patch.object(select.shutil, "which", return_value="docker"), \
                    mock.patch.object(backend, "execute", self.execute(context, caps, calls, True)):
                with self.assertRaisesRegex(select.SelectionBlocked, "provenance disagree"):
                    backend.preflight(context)
            self.assertFalse(any(c[:3] == ["docker", "image", "inspect"] for c in calls))

    def test_fallback_requires_correct_target_binary_metadata_and_afl_semantics(self):
        for field, bad in (("target", "live555"), ("binary", "/wrong/binary"),
                           ("build_binary_sha256", "f" * 64), ("context_sha256", "bad"),
                           ("semantics_sha256", "e" * 64), ("hash_arch", "aarch64-little")):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as temporary:
                _, context, caps = self.prepare(Path(temporary))
                caps[field] = bad
                backend, calls = select.DockerBackend(), []
                with mock.patch.object(select.shutil, "which", return_value="docker"), \
                        mock.patch.object(backend, "execute", self.execute(context, caps, calls, False)):
                    with self.assertRaises(select.SelectionBlocked):
                        backend.preflight(context)

    def test_retargeted_fallback_tag_cannot_resume_committed_observations(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            backend = f.backend({"initial": [bitmap((0, 1))], "candidate": [bitmap((1, 1))]})
            def preflight(context):
                context.update(image_id="sha256:" + "d" * 64, image_source="fallback")
                return {"map_size": 64}
            with mock.patch.object(backend, "preflight", side_effect=preflight):
                self.assertEqual(f.run(backend, tag="zsq"), 0)
                self.assertEqual(f.run(backend, tag="zsq", resume=True), 0)
            report = f.report()
            self.assertEqual(report["image_source"], "fallback")
            self.assertEqual(report["fallback_image"], "aflnet-bftpd:zsq")
            self.assertEqual(report["original_image_id"], f.result["image_id"])
            self.assertEqual(report["image_id"], "sha256:" + "d" * 64)
            calls = len(backend.calls)
            def changed(context):
                context.update(image_id="sha256:" + "e" * 64, image_source="fallback")
                return {"map_size": 64}
            with mock.patch.object(backend, "preflight", side_effect=changed):
                with self.assertRaisesRegex(select.SelectionBlocked, "incompatible"):
                    f.run(backend, tag="zsq", resume=True)
            self.assertEqual(len(backend.calls), calls)


class DockerOwnershipTests(unittest.TestCase):
    def test_uncertain_cleanup_removes_worker_and_next_seed_gets_new_generation(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            context = select.load_context(f.root)
            analysis = f.root / "catalog/interesting_seed_analysis"
            (analysis / "control").mkdir(parents=True)
            backend = select.DockerBackend()
            backend.context, backend.analysis, backend.fingerprint = context, analysis, "fingerprint"
            generations, removed = [], []
            def start():
                backend.generation = str(len(generations) + 1)
                backend.container = "worker-" + backend.generation
                generations.append(backend.generation)
            def remove():
                removed.append(backend.container)
                backend.container = None
            original = select.write_json
            def reply(path, value):
                original(path, value)
                if path.name == "request.json":
                    measurement = failure("infrastructure_error") if len(generations) == 1 else failure("timeout")
                    measurement["cleanup_complete"] = len(generations) != 1
                    original(analysis / "control/response.json", {"job_id": value["job_id"], "measurement": measurement})
            items = select.scan_seeds(context)
            with mock.patch.object(backend, "start", start), mock.patch.object(backend, "remove_container", remove), \
                    mock.patch.object(select, "write_json", reply):
                first = backend.measure(context, items[0], "primary", analysis, "fingerprint")
                second = backend.measure(context, items[1], "primary", analysis, "fingerprint")
            self.assertFalse(first["cleanup_complete"])
            self.assertTrue(second["cleanup_complete"])
            self.assertEqual(generations, ["1", "2"])
            self.assertEqual(removed, ["worker-1"])

    def test_interrupted_create_remembers_owned_name_for_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            backend = select.DockerBackend()
            calls, created = [], []
            def execute(argv, **kwargs):
                calls.append(argv)
                if argv[1] == "create":
                    created.append(argv[argv.index("--name") + 1])
                    raise KeyboardInterrupt
                if argv[1] == "ps":
                    return created[-1] + "\n"
                if argv[1] == "inspect":
                    return json.dumps([{"Image": f.result["image_id"], "Config": {"Labels": {
                        "org.aflnet.seed-selection-owner": backend.owner()}}, "State": {"Running": False}}])
                return ""
            with mock.patch.object(backend, "preflight", return_value={"map_size": 64}), mock.patch.object(backend, "execute", execute):
                self.assertEqual(f.run(backend), 130)
            self.assertEqual(len(created), 1)
            self.assertIn(["docker", "rm", "--force", created[0]], calls)
            self.assertIsNone(backend.container)

    def test_foreign_container_is_not_stopped_or_removed(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary))
            analysis = f.root / "catalog/interesting_seed_analysis"
            analysis.mkdir()
            backend = select.DockerBackend()
            context = select.load_context(f.root)
            backend.context, backend.analysis, backend.fingerprint = context, analysis, "fingerprint"
            name = "aflnet-seeds-" + "a" * 32
            select.write_json(analysis / "container.json", {"name": name, "owner": backend.owner()})
            calls = []
            def execute(argv, **kwargs):
                calls.append(argv)
                if argv[1] == "ps":
                    return name
                if argv[1] == "inspect":
                    return json.dumps([{"Image": "sha256:" + "f" * 64, "Config": {"Labels": {}}}])
                raise AssertionError("Unexpected mutation")
            try:
                with mock.patch.object(backend, "execute", execute), self.assertRaisesRegex(select.SelectionBlocked, "foreign"):
                    backend.recover(context, analysis, "fingerprint")
            finally:
                if backend.log:
                    backend.log.close()
            self.assertFalse(any(argv[1] in {"stop", "rm"} for argv in calls))


class ParallelSelectionTests(unittest.TestCase):
    def test_cli_dedup_workers_parsing_and_validation(self):
        with mock.patch.object(select, "run", return_value=0) as run_mock, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(aflnet_bench.main(["dedup", "/tmp/run", "--workers", "4"]), 0)
            run_mock.assert_called_once_with("/tmp/run", resume=False, output_root=None, tag="latest", workers=4)

        with mock.patch.object(select, "run", return_value=0) as run_mock, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(aflnet_bench.main(["dedup", "/tmp/run"]), 0)
            run_mock.assert_called_once_with("/tmp/run", resume=False, output_root=None, tag="latest", workers=1)

        for bad in ("0", "-2"):
            with self.subTest(workers=bad), mock.patch.object(select, "run") as run_mock, \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(aflnet_bench.main(["dedup", "/tmp/run", "--workers", bad]), 2)
                run_mock.assert_not_called()

    def test_parallel_primary_runs_concurrently_and_matches_serial_order(self):
        records = [
            ("init", True, 0, 0),
            ("c1", False, 1, 0),
            ("c2", False, 2, 0),
            ("c3", False, 3, 0),
        ]
        feedback = {
            "init": [bitmap((1, 1))],
            "c1": [bitmap((2, 1))],
            "c2": [bitmap((2, 1))],
            "c3": [bitmap((3, 1))],
        }
        with tempfile.TemporaryDirectory() as serial_dir, tempfile.TemporaryDirectory() as parallel_dir:
            serial_f = Fixture(Path(serial_dir), records=records)
            self.assertEqual(serial_f.run(serial_f.backend(feedback), workers=1), 0)
            serial_report = serial_f.report()
            serial_files = sorted(p.name for p in (serial_f.root / "catalog/unique_interesting_seed").iterdir())

            parallel_f = Fixture(Path(parallel_dir), records=records)
            barrier = threading.Barrier(3, timeout=3)
            c1_hash = parallel_f.hashes["c1"]
            lock = threading.Lock()

            class ConcurrentBackend(FakeBackend):
                def measure(self, context, item, role, analysis, fingerprint):
                    if role == "primary":
                        barrier.wait()
                        if item["sha256"] == c1_hash:
                            time.sleep(0.05)
                    with lock:
                        return super().measure(context, item, role, analysis, fingerprint)

            backend = ConcurrentBackend({parallel_f.hashes[name]: vals for name, vals in feedback.items()})
            self.assertEqual(parallel_f.run(backend, workers=3), 0)
            parallel_report = parallel_f.report()
            parallel_files = sorted(p.name for p in (parallel_f.root / "catalog/unique_interesting_seed").iterdir())

            self.assertEqual(parallel_files, serial_files)
            self.assertEqual(parallel_report["virgin_sha256"], serial_report["virgin_sha256"])
            self.assertEqual(parallel_report["var_bytes_sha256"], serial_report["var_bytes_sha256"])
            self.assertEqual(
                [(s["sha256"], (s["primary"] or {}).get("decision"), s["output_included"]) for s in parallel_report["seeds"]],
                [(s["sha256"], (s["primary"] or {}).get("decision"), s["output_included"]) for s in serial_report["seeds"]],
            )
            self.assertEqual(parallel_report["selected"], 2)
            self.assertEqual(parallel_report["output_total"], 3)

    def test_parallel_failure_cleans_leftover_snapshots_and_resumes_cleanly(self):
        records = [
            ("init", True, 0, 0),
            ("c1", False, 1, 0),
            ("c2", False, 2, 0),
            ("c3", False, 3, 0),
        ]
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary), records=records)
            lock = threading.Lock()

            class ThreadSafeBackend(FakeBackend):
                def measure(self, context, item, role, analysis, fingerprint):
                    with lock:
                        return super().measure(context, item, role, analysis, fingerprint)

            first_backend = ThreadSafeBackend({
                f.hashes["init"]: [bitmap((1, 1))],
                f.hashes["c1"]: [bitmap((2, 1))],
                f.hashes["c2"]: [select.BackendUnavailable("worker crashed")],
                f.hashes["c3"]: [bitmap((3, 1))],
            })
            self.assertEqual(f.run(first_backend, workers=3), 1)
            self.assertEqual(first_backend.closed, 1)
            first_report = f.report()
            self.assertEqual(first_report["status"], "INCOMPLETE")
            self.assertEqual(first_report["completed"], 2)  # init + c1
            self.assertEqual(list((f.root / "catalog/interesting_seed_analysis/inputs").glob("*.raw")), [])

            second_backend = ThreadSafeBackend({
                f.hashes["init"]: [bitmap((1, 1))],
                f.hashes["c1"]: [bitmap((2, 1))],
                f.hashes["c2"]: [bitmap((2, 1))],
                f.hashes["c3"]: [bitmap((3, 1))],
            })
            self.assertEqual(f.run(second_backend, resume=True, workers=3), 0)
            resumed_report = f.report()
            self.assertEqual(resumed_report["status"], "COMPLETE")
            self.assertEqual(resumed_report["completed"], 4)
            self.assertEqual(resumed_report["selected"], 2)
            self.assertEqual(resumed_report["output_total"], 3)
            # c3 primary was already cached during the first run and should not be re-measured.
            self.assertNotIn((f.hashes["c3"], "primary"), second_backend.calls)

    def test_docker_backend_multi_worker_isolates_controls_and_cleans_all_containers(self):
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary), records=[("init", True, 0, 0), ("c1", False, 1, 0), ("c2", False, 2, 0)])
            context = select.load_context(f.root)
            context["capabilities"] = {"map_size": 64}
            context["timeout"] = 5.0
            analysis = f.root / "catalog/interesting_seed_analysis"
            analysis.mkdir(parents=True)
            items = select.scan_seeds(context)
            backend = select.DockerBackend(workers=2)
            created, removed = [], []
            mounts_by_container = {}
            barrier = threading.Barrier(2, timeout=3)
            lock = threading.Lock()

            def execute(argv, **kwargs):
                if argv[1] == "create":
                    name = argv[argv.index("--name") + 1]
                    control_mounts = [argv[i + 1] for i in range(len(argv) - 1)
                                      if argv[i] == "--mount" and "dst=/work/control" in argv[i + 1]]
                    with lock:
                        created.append(name)
                        mounts_by_container[name] = control_mounts
                    return ""
                if argv[1] == "start":
                    name = argv[2]
                    control_dir = Path(mounts_by_container[name][0].split("src=")[1].split(",")[0])
                    cfg = select.read_json(control_dir / "config.json")
                    select.write_json(control_dir / "ready.json", {"generation": cfg["generation"], "status": "ready"})

                    def serve_one():
                        req_path = control_dir / "request.json"
                        while not req_path.exists():
                            time.sleep(0.01)
                        req = select.read_json(req_path)
                        barrier.wait()
                        select.write_json(control_dir / "response.json", {
                            "job_id": req["job_id"],
                            "measurement": {"kind": "normal", "feedback_valid": True, "cleanup_complete": True,
                                            "complete": True, "bitmap": None},
                        })

                    threading.Thread(target=serve_one, daemon=True).start()
                    return ""
                if argv[1] == "ps":
                    target = argv[argv.index("--filter") + 1].removeprefix("name=^/").removesuffix("$")
                    with lock:
                        return target if target in created and target not in removed else ""
                if argv[1] == "inspect":
                    return json.dumps([{"Image": context["image_id"], "Config": {"Labels": {
                        "org.aflnet.seed-selection-owner": backend.owner()}}, "State": {"Running": False}}])
                if argv[1] == "rm":
                    with lock:
                        removed.append(argv[-1])
                    return ""
                return ""

            backend.recover(context, analysis, "fingerprint")
            try:
                with mock.patch.object(backend, "execute", execute):
                    with select.ThreadPoolExecutor(max_workers=2) as pool:
                        f1 = pool.submit(backend.measure, context, items[1], "primary", analysis, "fingerprint")
                        f2 = pool.submit(backend.measure, context, items[2], "primary", analysis, "fingerprint")
                        r1, r2 = f1.result(), f2.result()
                    self.assertTrue(r1["complete"] and r2["complete"])
                    self.assertEqual(len(created), 2)
                    self.assertEqual(len({mounts_by_container[n][0] for n in created}), 2)
                    lease = select.read_json(analysis / "container.json")
                    self.assertEqual(set(lease["names"]), set(created))
                    backend.close()
            finally:
                if backend.log:
                    backend.log.close()
            self.assertEqual(set(removed), set(created))

            # Verify recover() cleans up all leaked multi-worker containers from container.json.
            leaked = ["aflnet-seeds-" + "1" * 32, "aflnet-seeds-" + "2" * 32]
            select.write_json(analysis / "container.json", {"names": leaked, "owner": backend.owner()})
            recovered = []
            backend2 = select.DockerBackend(workers=2)

            def execute_recover(argv, **kwargs):
                if argv[1] == "ps":
                    target = argv[argv.index("--filter") + 1].removeprefix("name=^/").removesuffix("$")
                    return target if target in leaked else ""
                if argv[1] == "inspect":
                    return json.dumps([{"Image": context["image_id"], "Config": {"Labels": {
                        "org.aflnet.seed-selection-owner": backend2.owner()}}, "State": {"Running": False}}])
                if argv[1] == "rm":
                    recovered.append(argv[-1])
                    return ""
                return ""

            try:
                with mock.patch.object(backend2, "execute", execute_recover):
                    backend2.recover(context, analysis, "fingerprint")
            finally:
                if backend2.log:
                    backend2.log.close()
            self.assertEqual(set(recovered), set(leaked))

    def test_checkpoint_and_report_writes_do_not_rewrite_on_every_seed(self):
        records = [("init", True, 0, 0)] + [(f"c{i}", False, i, 0) for i in range(1, 31)]
        feedback = {"init": [bitmap((1, 1))]}
        for i in range(1, 31):
            feedback[f"c{i}"] = [bitmap((1, 1))]
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary), records=records)
            checkpoint_writes, report_writes = 0, 0
            orig_save = select.Selection.save
            orig_report = select.Selection.report

            def count_save(self_obj):
                nonlocal checkpoint_writes
                checkpoint_writes += 1
                return orig_save(self_obj)

            def count_report(self_obj):
                nonlocal report_writes
                report_writes += 1
                return orig_report(self_obj)

            with mock.patch.object(select.Selection, "save", count_save), \
                    mock.patch.object(select.Selection, "report", count_report):
                self.assertEqual(f.run(f.backend(feedback)), 0)
            self.assertLessEqual(checkpoint_writes, 4)
            self.assertLessEqual(report_writes, 4)
            final_report = f.report()
            self.assertEqual(final_report["status"], "COMPLETE")
            self.assertEqual(final_report["completed"], 31)
            checkpoint = select.read_json(f.root / "catalog/interesting_seed_analysis/checkpoint.json")
            self.assertEqual(len(checkpoint["rows"]), 31)

    def test_resume_recovers_committed_rows_from_append_only_journal(self):
        records = [("init", True, 0, 0), ("c1", False, 1, 0), ("c2", False, 2, 0)]
        feedback = {"init": [bitmap((1, 1))], "c1": [bitmap((2, 1))], "c2": [bitmap((2, 1))]}
        with tempfile.TemporaryDirectory() as temporary:
            f = Fixture(Path(temporary), records=records)
            self.assertEqual(f.run(f.backend(feedback)), 0)
            analysis = f.root / "catalog/interesting_seed_analysis"
            full_ckpt = select.read_json(analysis / "checkpoint.json")
            # Simulate a hard crash after init and c1 were journaled to checkpoint.jsonl,
            # before checkpoint.json was compacted.
            stale_ckpt = {**full_ckpt, "status": "RUNNING", "rows": []}
            select.write_json(analysis / "checkpoint.json", stale_ckpt)
            journal_lines = [
                json.dumps({"index": 0, "row": full_ckpt["rows"][0]}, separators=(",", ":")),
                json.dumps({"index": 1, "row": full_ckpt["rows"][1]}, separators=(",", ":")),
            ]
            (analysis / "checkpoint.jsonl").write_text("\n".join(journal_lines) + "\n")
            shutil.rmtree(analysis / "evidence" / full_ckpt["rows"][2]["id"])

            resumed_backend = f.backend(feedback)
            self.assertEqual(f.run(resumed_backend, resume=True), 0)
            # init and c1 were recovered from checkpoint.jsonl; only c2 needed measurement.
            self.assertEqual(resumed_backend.calls, [(f.hashes["c2"], "primary")])
            resumed_report = f.report()
            self.assertEqual(resumed_report["status"], "COMPLETE")
            self.assertEqual(resumed_report["completed"], 3)
            self.assertEqual(resumed_report["selected"], 1)  # c1 selected, c2 rejected against recovered virgin
            self.assertEqual(len(select.read_json(analysis / "checkpoint.json")["rows"]), 3)
