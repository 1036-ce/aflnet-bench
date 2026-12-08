"""Opt-in Docker context checks: AFLNET_TEST_DOCKER_CONTEXT=1 enables them."""

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from bench.common.config import ROOT, SUPPORTED_TARGETS


@unittest.skipUnless(os.environ.get("AFLNET_TEST_DOCKER_CONTEXT") == "1" and shutil.which("docker"),
                     "set AFLNET_TEST_DOCKER_CONTEXT=1 with Docker available")
@unittest.skipIf(os.geteuid() == 0, "unreadable directory checks require a non-root client")
class DockerContextTests(unittest.TestCase):
    def test_all_targets_skip_unreadable_results_and_keep_build_inputs(self):
        sources = sorted([*ROOT.glob("*.c"), *ROOT.glob("*.h")])
        for target in sorted(SUPPORTED_TARGETS):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary)
                context = base / "context"
                recipe = context / "bench" / target
                recipe.mkdir(parents=True)
                (recipe / "Dockerfile").write_text("FROM scratch\nCOPY . /\n")
                shutil.copyfile(ROOT / "bench" / target / "Dockerfile.dockerignore",
                                recipe / "Dockerfile.dockerignore")
                required = ["Makefile", "llvm_mode/runtime.c", "bench/__init__.py",
                            "bench/common/module.py", f"bench/{target}/src/source.tar.gz",
                            f"bench/{target}/assets/target-visible.txt", *(path.name for path in sources)]
                excluded = ["target/previous/result.json", "llvm_mode/target/generated.h",
                            "bench/common/target/generated.py", f"bench/{target}/target/result.json"]
                for name in required + excluded:
                    path = context / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(name)
                protected = context / "target/previous/out"
                protected.mkdir()
                protected.chmod(0)
                try:
                    result = subprocess.run(
                        ["docker", "build", "--progress=plain", "--file", str(recipe / "Dockerfile"),
                         "--output", f"type=local,dest={base / 'export'}", str(context)],
                        capture_output=True, text=True, timeout=60)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    for name in required:
                        self.assertEqual((base / "export" / name).read_text(), name)
                    for name in excluded:
                        self.assertFalse((base / "export" / name).exists(), name)
                    self.assertFalse((base / "export/target").exists())
                finally:
                    protected.chmod(0o755)


if __name__ == "__main__":
    unittest.main()
