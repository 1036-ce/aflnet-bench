"""Exim filesystem/process mocks; no target service or fuzzer is started."""

import json
from pathlib import Path
import signal
import tempfile
import unittest
from unittest import mock

from bench.common import adapter, config


class EximAdapterTests(unittest.TestCase):
    def test_reexec_path_matches_each_build_variant(self):
        settings = config.load("exim")["bench"]
        for variant, expected in (("fuzz", settings["target"]),
                                  ("coverage", settings["coverage"]["target"])):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temporary:
                state = Path(temporary)
                with mock.patch.object(adapter, "STATE", state):
                    adapter.prepare("exim", variant, config.ROOT / "bench")
                self.assertIn(f"exim_path = {expected}\n", (state / "exim.conf").read_text())

    def test_previous_children_are_stopped_before_spool_is_removed(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            with mock.patch.object(adapter, "STATE", state):
                adapter.prepare("exim", "fuzz", config.ROOT / "bench")
                stale = state / "spool/input/old-message"
                stale.write_text("previous iteration")
                record = state / "exim-iteration.json"
                record.write_text(json.dumps({"pgid": 101, "sid": 100, "mount_namespace": "mnt:[11]"}))

                def stop(group, signum):
                    self.assertEqual((group, signum), (101, signal.SIGKILL))
                    self.assertTrue(stale.exists())

                with mock.patch.object(adapter.os, "getppid", return_value=202), \
                        mock.patch.object(adapter.os, "getpgid", return_value=202), \
                        mock.patch.object(adapter.os, "getsid", return_value=200), \
                        mock.patch.object(adapter.os, "readlink", return_value="mnt:[11]"), \
                        mock.patch.object(adapter, "exim_group_members", side_effect=[[102], []]) as members, \
                        mock.patch.object(adapter.os, "killpg", side_effect=stop) as kill, \
                        mock.patch.object(adapter.time, "sleep"):
                    adapter.reset("exim", iteration=True)
                kill.assert_called_once()
                self.assertEqual(members.call_args_list, [mock.call(101, 100), mock.call(101, 100)])
                self.assertFalse(stale.exists())
                self.assertEqual(json.loads(record.read_text())["pgid"], 202)
                self.assertEqual(json.loads(record.read_text())["sid"], 200)

    def test_current_or_foreign_iteration_is_never_signalled(self):
        for previous in ({"pgid": 202, "sid": 100, "mount_namespace": "mnt:[11]"},
                         {"pgid": 101, "sid": 100, "mount_namespace": "mnt:[22]"}):
            with self.subTest(previous=previous), tempfile.TemporaryDirectory() as temporary:
                state = Path(temporary)
                (state / "exim-iteration.json").write_text(json.dumps(previous))
                with mock.patch.object(adapter, "STATE", state), \
                        mock.patch.object(adapter.os, "getppid", return_value=202), \
                        mock.patch.object(adapter.os, "getpgid", return_value=202), \
                        mock.patch.object(adapter.os, "getsid", return_value=200), \
                        mock.patch.object(adapter.os, "readlink", return_value="mnt:[11]"), \
                        mock.patch.object(adapter.os, "killpg") as kill:
                    with self.assertRaisesRegex(RuntimeError, "unowned"):
                        adapter.retire_exim_iteration()
                kill.assert_not_called()

    def process(self, proc, pid, state, group, session):
        directory = proc / str(pid)
        (directory / "ns").mkdir(parents=True)
        (directory / "stat").write_text(f"{pid} (name with ) brackets) {state} 1 {group} {session}")

    def test_process_scan_ignores_other_groups_and_zombies(self):
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary)
            self.process(proc, 101, "Z", 101, 100)
            self.process(proc, 102, "S", 101, 100)
            self.process(proc, 201, "S", 201, 200)
            self.assertEqual(adapter.exim_group_members(101, 100, proc), [102])
            self.process(proc, 103, "S", 101, 200)
            with self.assertRaisesRegex(RuntimeError, "different session"):
                adapter.exim_group_members(101, 100, proc)

    def test_dropped_uid_does_not_require_access_to_namespace_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            proc = Path(temporary)
            self.process(proc, 102, "S", 101, 100)
            with mock.patch.object(adapter.os, "readlink", side_effect=PermissionError(13, "Permission denied")) as readlink:
                self.assertEqual(adapter.exim_group_members(101, 100, proc), [102])
            readlink.assert_not_called()


if __name__ == "__main__":
    unittest.main()
