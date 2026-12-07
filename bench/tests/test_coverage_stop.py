"""Native coverage-control regression; never starts a server, AFLNet or AFL."""

import os
from pathlib import Path
import resource
import select
import shutil
import signal
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(shutil.which("gcc-13"), "gcc-13 is required for the native coverage fixture")
class CoverageStopTests(unittest.TestCase):
    def test_proftpd_shutdown_runs_without_an_auxiliary_thread(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            hook = root / "hook.o"
            binary = root / "probe"
            subprocess.run(["gcc-13", "-c", "-DAFLNET_COVERAGE_STOP",
                            str(ROOT / "bench/common/target_runtime.c"), "-o", str(hook)],
                           check=True, capture_output=True)
            subprocess.run(["gcc-13", "--coverage", str(ROOT / "bench/tests/fixtures/proftpd_credentials.c"),
                            str(hook), "-Wl,--wrap=close", "-Wl,--wrap=closefrom", "-pthread", "-lcap",
                            "-o", str(binary)], check=True, capture_output=True)
            env = {**os.environ, "AFLNET_BENCH_TARGET": "proftpd"}
            process = subprocess.Popen([str(binary)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            try:
                self.assertTrue(select.select([process.stdout], [], [], 5)[0])
                self.assertEqual(process.stdout.readline(), b"ready\n")
                self.assertEqual(len(list(Path(f"/proc/{process.pid}/task").iterdir())), 1)
                process.send_signal(signal.SIGRTMIN + 4)
                _, error = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0, error)
                self.assertTrue(any(path.stat().st_size for path in root.glob("*.gcda")))
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=5)

    def test_shutdown_and_gcda_under_small_descriptor_limits_and_bulk_close(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            hook = root / "hook.o"
            subprocess.run(["gcc-13", "-c", "-DAFLNET_COVERAGE_STOP", str(ROOT / "bench/common/target_runtime.c"),
                            "-o", str(hook)], check=True, capture_output=True)
            binary = root / "probe"
            subprocess.run(["gcc-13", "--coverage", str(ROOT / "bench/tests/fixtures/coverage_stop.c"), str(hook),
                            "-Wl,--wrap=main", "-Wl,--wrap=chroot", "-Wl,--wrap=close", "-Wl,--wrap=closefrom",
                            "-pthread", "-o", str(binary)], check=True, capture_output=True)
            for limit in (64, 1024, 4096):
                for mode in ([], ["closefrom"]):
                    with self.subTest(limit=limit, mode=mode):
                        for path in root.glob("*.gcda"):
                            path.unlink()
                        env = {key: value for key, value in os.environ.items() if key != "AFLNET_BENCH_TARGET"}

                        def set_limit():
                            resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit))

                        process = subprocess.Popen([str(binary), *mode], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                                   env=env, preexec_fn=set_limit)
                        try:
                            self.assertTrue(select.select([process.stdout], [], [], 5)[0], "Fixture startup timed out")
                            line = process.stdout.readline()
                            if line != b"ready\n":
                                _, error = process.communicate(timeout=5)
                                self.fail(f"Fixture exited during startup: {process.returncode}, stderr={error!r}")
                            process.send_signal(signal.SIGRTMIN + 4)
                            _, error = process.communicate(timeout=5)
                            self.assertEqual(process.returncode, 0, error)
                            self.assertTrue(any(path.stat().st_size for path in root.glob("*.gcda")))
                        finally:
                            if process.poll() is None:
                                process.kill()
                                process.communicate(timeout=5)


if __name__ == "__main__":
    unittest.main()
