"""Native gcov checkpoints and synthetic signals; no DTLS, sockets or fuzzers."""

from pathlib import Path
import re
import shutil
import signal
import subprocess
import tarfile
import tempfile
import unittest

from bench.common import build_target, config


@unittest.skipUnless(all(shutil.which(tool) for tool in ("gcc-13", "gcov-13", "patch")),
                     "gcc-13, gcov-13 and patch are required for the checkpoint fixture")
class TinyDTLSCoverageTests(unittest.TestCase):
    def test_checkpoint_survives_signal_and_counts_each_execution_once(self):
        for variant in ("fuzz", "coverage"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "tests").mkdir()
                with tarfile.open(config.ROOT / "bench/tinydtls/src/source.tar.gz") as archive:
                    original = archive.extractfile("tests/dtls-server.c").read()
                source = root / "tests/dtls-server.c"
                source.write_bytes(original)
                patches = list(build_target.patches_for_variant("tinydtls", variant))
                self.assertEqual(bool(patches), variant == "coverage")
                for patch in patches:
                    subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i", str(patch)],
                                   cwd=root, check=True, capture_output=True)
                if variant == "coverage":
                    patched = source.read_text()
                    helper = re.search(r'^static void coverage_checkpoint\(void\) \{.*?^\}',
                                       patched, re.MULTILINE | re.DOTALL)[0]
                    self.assertRegex(patched, r'coverage_checkpoint\(\);\s*result = dtls_handle_message\('
                                              r'.*?;\s*coverage_checkpoint\(\);')
                else:
                    self.assertEqual(source.read_bytes(), original)
                    helper = "static void coverage_checkpoint(void) {}"
                probe = root / "probe.c"
                probe.write_text("#include <gcov.h>\n#include <signal.h>\n#include <sys/resource.h>\n" + helper +
                                 "\nstatic volatile int count;\nstatic void counted(void) {\n  ++count;\n}\n"
                                 "int main(int argc, char **argv) {\n"
                                 "  struct rlimit limit = {0, 0};\n  (void)argv;\n"
                                 "  setrlimit(RLIMIT_CORE, &limit);\n"
                                 "  counted(); coverage_checkpoint();\n"
                                 "  counted(); coverage_checkpoint();\n"
                                 "  if (argc > 1) raise(SIGSEGV);\n  return 0;\n}\n")
                binary = root / "probe"
                subprocess.run(["gcc-13", "--coverage", str(probe), "-o", str(binary)],
                               check=True, capture_output=True)
                for arguments in (["signal"], []):
                    with self.subTest(arguments=arguments):
                        for profile in root.glob("*.gcda"):
                            profile.unlink()
                        result = subprocess.run([str(binary), *arguments], capture_output=True, timeout=5)
                        self.assertEqual(result.returncode, -signal.SIGSEGV if arguments else 0, result.stderr)
                        saved = any(p.stat().st_size for p in root.glob("*.gcda"))
                        self.assertEqual(saved, variant == "coverage" or not arguments)
                        if saved:
                            subprocess.run(["gcov-13", str(probe)], cwd=root, check=True, capture_output=True)
                            record = re.search(r'^\s*(\d+):\s*\d+:\s*\+\+count;',
                                               (root / "probe.c.gcov").read_text(), re.MULTILINE)
                            self.assertIsNotNone(record)
                            self.assertEqual(int(record[1]), 2)


if __name__ == "__main__":
    unittest.main()
