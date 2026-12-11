"""Exercise launcher scheduling across real processes without namespaces or services."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
WORKER = """
import ctypes, os, subprocess, time
from pathlib import Path
from unittest import mock
from bench.common import launch
def setup(*args, **kwargs):
    Path('setup' + os.environ['AFLNET_INSTANCE_INDEX']).write_text(str(time.monotonic()))
with mock.patch.object(ctypes, 'CDLL') as libc, mock.patch.object(subprocess, 'run', side_effect=setup):
    libc.return_value.unshare.return_value = 0
    launch.main()
"""


class LaunchTests(unittest.TestCase):
    def check_launches(self, slots, interval):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            document = {"target": "live555", "commands": [[sys.executable, "-c", "pass"]] * len(slots)}
            if interval is not None:
                document["launch_interval_seconds"] = interval
            (root / "launch.json").write_text(json.dumps(document))
            processes = []
            try:
                for slot in slots:
                    env = {**os.environ, "AFLNET_INSTANCE_INDEX": str(slot), "PYTHONPATH": str(ROOT)}
                    processes.append(subprocess.Popen([sys.executable, "-c", WORKER], cwd=root, env=env,
                                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
                for process in processes:
                    stdout, stderr = process.communicate(timeout=10)
                    self.assertEqual(process.returncode, 0, stdout + stderr)
                records = json.loads((root / "launch-state.json").read_text())
                self.assertEqual([row["slot"] for row in records], sorted(slots))
                ordered = sorted(records, key=lambda row: row["launched_at_monotonic"])
                for previous, current in zip(ordered, ordered[1:]):
                    setup_at = float((root / f"setup{current['slot']}").read_text())
                    self.assertGreaterEqual(setup_at - previous["launched_at_monotonic"], interval or 0)
            finally:
                for process in processes:
                    if process.poll() is None:
                        process.kill()
                    process.wait()

    def test_concurrent_out_of_order_slots_wait_before_namespace_setup(self):
        self.check_launches([3, 1, 0, 2], 0.05)

    def test_legacy_config_and_zero_interval_still_launch_all_slots(self):
        for interval in (None, 0):
            with self.subTest(interval=interval):
                self.check_launches([1, 0], interval)

    def test_single_instance_does_not_wait_even_with_large_interval(self):
        self.check_launches([0], 100)


if __name__ == "__main__":
    unittest.main()
