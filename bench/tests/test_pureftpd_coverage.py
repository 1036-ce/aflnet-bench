"""Run only PureFTPD's extracted exit routine; no server, client or fuzzer."""

from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

from bench.common import build_target, config


@unittest.skipUnless(shutil.which("gcc-13") and shutil.which("patch"),
                     "gcc-13 and patch are required for the exit fixture")
class PureftpdCoverageTests(unittest.TestCase):
    def test_original_session_exit_bypasses_gcov_but_coverage_exit_flushes(self):
        for variant in ("fuzz", "coverage"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "src").mkdir()
                with tarfile.open(config.ROOT / "bench/pureftpd/src/source.tar.gz") as archive:
                    for name in ("src/ftpd.c", "src/alt_arc4random.c"):
                        (root / name).write_bytes(archive.extractfile(name).read())
                patches = list(build_target.patches_for_variant("pureftpd", variant))
                self.assertEqual("coverage-exit.patch" in [p.name for p in patches], variant == "coverage")
                for patch in patches:
                    subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i", str(patch)],
                                   cwd=root, check=True, capture_output=True)
                source = (root / "src/ftpd.c").read_text()
                routine = re.search(r'^void _EXIT\(const int status\)\n\{.*?^\}',
                                    source, re.MULTILINE | re.DOTALL)[0]
                probe = root / "probe.c"
                probe.write_text("#include <stdlib.h>\n#include <unistd.h>\n"
                                 "static void delete_atomic_file(void) {}\n" + routine +
                                 "\nint main(void) { _EXIT(7); return 1; }\n")
                executable = root / "probe"
                subprocess.run(["gcc-13", "--coverage", str(probe), "-o", str(executable)],
                               check=True, capture_output=True)
                result = subprocess.run([str(executable)], capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 7, result.stderr)
                profiles = [p for p in root.glob("*.gcda") if p.stat().st_size]
                self.assertEqual(bool(profiles), variant == "coverage")


if __name__ == "__main__":
    unittest.main()
