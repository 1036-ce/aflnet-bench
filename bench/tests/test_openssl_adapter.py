"""Configuration and plain stdin checks; never starts TLS, AFLNet or AFL."""

import getopt
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from bench.common import config
from bench.tests.profuzzbench_reference import REFERENCE


class OpenSSLConfigTests(unittest.TestCase):
    def test_timing_matches_original_profuzzbench(self):
        expected = REFERENCE["targets"]["openssl"]["fuzz"]
        options, _ = getopt.getopt(config.load("openssl")["bench"]["afl_fuzz_args"], "i:N:P:D:W:t:m:x:q:s:EKR")
        selected = dict(options)
        for option in ("-t", "-D", "-W"):
            self.assertEqual(selected[option], expected[option])


@unittest.skipUnless(shutil.which("gcc-13"), "gcc-13 is required for the stdin fixture")
class OpenSSLStdinTests(unittest.TestCase):
    def test_eof_is_replaced_with_an_idle_console(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = root / "stdin-probe"
            subprocess.run(["gcc-13", "-pthread", "-Wl,--wrap=open",
                            str(config.ROOT / "bench/tests/fixtures/openssl_stdin.c"), "-o", str(executable)],
                           check=True, capture_output=True)
            empty = root / ".cur_input"
            empty.touch()
            for source in (empty, Path("/dev/null")):
                with self.subTest(stdin=str(source)), source.open("rb") as stream:
                    result = subprocess.run([str(executable)], stdin=stream, capture_output=True, timeout=5)
                    self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
