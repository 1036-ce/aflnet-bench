"""ProFTPD effective configuration checks; no service, client or fuzzer."""

import getopt
import json
from pathlib import Path
import re
import select
import shutil
import signal
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

from bench.common import adapter, config
from bench.tests.profuzzbench_reference import REFERENCE


class ProftpdAdapterTests(unittest.TestCase):
    def test_execution_limits_match_original_profuzzbench_defaults(self):
        expected = REFERENCE["targets"]["proftpd"]["fuzz"]
        arguments = config.load("proftpd")["bench"]["afl_fuzz_args"]
        options, _ = getopt.getopt(arguments, "i:N:P:D:t:m:x:q:s:EKR")
        selected = dict(options)
        self.assertEqual(selected["-t"], expected["-t"])
        self.assertEqual(selected["-D"], expected["-D"])

    def test_default_address_uses_the_isolated_loopback_in_both_variants(self):
        original = config.ROOT / "bench/proftpd/assets/basic.conf"
        before = original.read_bytes()
        for variant in ("fuzz", "coverage"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temporary:
                state = Path(temporary)
                with mock.patch.object(adapter, "STATE", state):
                    adapter.prepare("proftpd", variant, config.ROOT / "bench")
                effective = (state / "basic.conf").read_text()
                self.assertEqual(re.findall(r'^DefaultAddress\s+(\S+)\s*$', effective, re.MULTILINE),
                                 ["127.0.0.1"])
                self.assertRegex(effective, r'(?m)^DefaultServer\s+on\s*$')
                self.assertIn("/opt/aflnet-state/proftpd.scoreboard", effective)
                self.assertNotIn("/home/ubuntu/", effective)
                transforms = json.loads((state / "asset-transforms.json").read_text())
                self.assertTrue(any("DefaultAddress" in row["to"] for row in transforms))
        self.assertEqual(original.read_bytes(), before)


@unittest.skipUnless(shutil.which("gcc-13") and shutil.which("patch"),
                     "gcc-13 and patch are required for the pipe fixture")
class ProftpdPassiveWaitTests(unittest.TestCase):
    def test_shutdown_during_passive_wait_and_signal_check_race(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "src").mkdir()
            with tarfile.open(config.ROOT / "bench/proftpd/src/source.tar.gz") as archive:
                original = archive.extractfile("src/inet.c").read().decode()
            (root / "src/inet.c").write_text(original)
            subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i",
                            str(config.ROOT / "bench/proftpd/patches/00-common.patch")],
                           cwd=root, check=True, capture_output=True)
            patched = (root / "src/inet.c").read_text()
            helper = re.search(r'^static int wait_for_passive_connection\(int fd\) \{.*?^\}',
                               patched, re.MULTILINE | re.DOTALL)[0]
            self.assertIn("wait_for_passive_connection(d->listen_fd)", patched)
            (root / "passive_wait.inc").write_text(helper + "\n")
            executable = root / "passive-wait"
            subprocess.run(["gcc-13", "-Wall", "-Werror", "-I", str(root),
                            str(config.ROOT / "bench/tests/fixtures/proftpd_passive_wait.c"),
                            "-o", str(executable)], check=True, capture_output=True)
            subprocess.run([str(executable), "ready"], check=True, capture_output=True, timeout=2)
            for mode in ("baseline", "signal", "race"):
                with self.subTest(mode=mode):
                    process = subprocess.Popen([str(executable), mode], stdout=subprocess.PIPE,
                                               stderr=subprocess.PIPE)
                    try:
                        self.assertTrue(select.select([process.stdout], [], [], 2)[0])
                        self.assertEqual(process.stdout.readline(), b"ready\n")
                        if mode != "race":
                            process.send_signal(signal.SIGTERM)
                        if mode == "baseline":
                            with self.assertRaises(subprocess.TimeoutExpired):
                                process.communicate(timeout=.3)
                        else:
                            _, error = process.communicate(timeout=2)
                            self.assertEqual(process.returncode, 0, error)
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.communicate(timeout=2)


if __name__ == "__main__":
    unittest.main()
