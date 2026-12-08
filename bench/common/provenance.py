"""Describe the source files actually copied into a target image."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys


IGNORED_SUFFIXES = {".pyc", ".pyo", ".o", ".a", ".so", ".gcda", ".gcno"}


def inputs(root, target):
    paths = [root / "Makefile", root / "bench/__init__.py"]
    paths.extend(root.glob("*.c"))
    paths.extend(root.glob("*.h"))
    for relative in ("llvm_mode", "bench/common", f"bench/{target}"):
        paths.extend((root / relative).rglob("*"))
    result = {}
    for path in sorted(set(paths)):
        if {"__pycache__", "target"}.intersection(path.relative_to(root).parts) or path.suffix in IGNORED_SUFFIXES:
            continue
        name = path.relative_to(root).as_posix()
        if path.is_symlink():
            result[name] = {"symlink": str(path.readlink())}
        elif path.is_file():
            result[name] = {"sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    return result


def fingerprint(manifest):
    return hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def write_image_metadata(root, target, output):
    from .config import load
    config = load(target, root)
    manifest = inputs(root, target)
    build = json.loads(Path(f"/opt/{target}-builds/build.json").read_text())
    if build["status"] != "PASS":
        raise RuntimeError(f"{target} builds did not pass")
    expected = {"fuzz": config["bench"]["target"], "coverage": config["bench"]["coverage"]["target"]}
    for variant, binary in expected.items():
        if build["variants"][variant]["binary"] != binary or not Path(binary).is_file():
            raise RuntimeError(f"Configured target does not match built {variant} binary")
    tools = {name: subprocess.check_output([name, "--version"], text=True).splitlines()[0]
             for name in ("gcc-13", "g++-13", "clang-18", "llvm-config-18", "gcov-13", "gcovr", "python3")}
    packages = subprocess.check_output(["dpkg-query", "-W", "-f=${Package}=${Version}\n"], text=True).splitlines()
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({"context_sha256": fingerprint(manifest), "manifest": manifest,
                                  "tools": tools, "packages": packages, "target_builds": build}, indent=2) + "\n")


if __name__ == "__main__":
    write_image_metadata(Path.cwd(), sys.argv[1], Path(sys.argv[2]))
