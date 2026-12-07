"""BFTPD configuration and filesystem checks; no server or fuzzer is started."""

import getopt
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock

from bench.common import adapter, config
from bench.tests.profuzzbench_reference import REFERENCE


class BftpdAdapterTests(unittest.TestCase):
    def test_execution_limits_match_original_profuzzbench_defaults(self):
        expected = REFERENCE["targets"]["bftpd"]["fuzz"]
        arguments = config.load("bftpd")["bench"]["afl_fuzz_args"]
        options, unused = getopt.getopt(arguments, "i:N:P:D:t:m:x:q:s:EKR")
        self.assertEqual(dict(options)["-t"], expected["-t"])
        self.assertEqual(dict(options)["-D"], expected["-D"])

    def test_effective_login_directory_is_private_and_writable(self):
        for variant in ("fuzz", "coverage"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temporary:
                state = Path(temporary)
                with mock.patch.object(adapter, "STATE", state):
                    adapter.prepare("bftpd", variant, config.ROOT / "bench")
                fields = dict(re.findall(r'^\s*(ROOTDIR|AUTO_CHDIR|DO_CHROOT)\s*=\s*"([^"]*)"',
                                         (state / "basic.conf").read_text(), re.MULTILINE))
                self.assertEqual(fields["DO_CHROOT"], "no")
                self.assertEqual(fields["AUTO_CHDIR"], fields["ROOTDIR"])
                self.assertEqual(fields["AUTO_CHDIR"], "/opt/aflnet-state/ftpshare")
                self.assertEqual((state / "ftpshare").stat().st_mode & 0o777, 0o777)
                transforms = json.loads((state / "asset-transforms.json").read_text())
                self.assertTrue(any(row["from"] == 'AUTO_CHDIR="/"' for row in transforms))

    def test_iteration_reset_clears_files_but_keeps_login_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            with mock.patch.object(adapter, "STATE", state):
                adapter.prepare("bftpd", "fuzz", config.ROOT / "bench")
                (state / "ftpshare/test.txt").write_text("old iteration")
                original_config = (state / "basic.conf").read_bytes()
                adapter.reset("bftpd")
            self.assertEqual(list((state / "ftpshare").iterdir()), [])
            self.assertEqual((state / "basic.conf").read_bytes(), original_config)
            self.assertEqual((state / "ftpshare").stat().st_mode & 0o777, 0o777)


if __name__ == "__main__":
    unittest.main()
