#!/usr/bin/env python3
"""Build Live555 AFL and gcov variants from the same pristine local source."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time


TARGET = Path(__file__).resolve().parents[1]
ROOT = TARGET.parents[1]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_digest(directory):
    manifest = "".join(
        f"{sha256(path)}  {path.relative_to(directory).as_posix()}\n"
        for path in sorted(directory.rglob("*")) if path.is_file()
    )
    return hashlib.sha256(manifest.encode()).hexdigest()


def run(command, cwd, env, log):
    log.write(json.dumps({"cwd": str(cwd), "argv": command}) + "\n")
    log.flush()
    subprocess.run(command, cwd=cwd, env=env, stdout=log,
                   stderr=subprocess.STDOUT, check=True)


def build(variant, output, aflnet_bin, jobs, summary):
    directory = output / variant
    directory.mkdir()
    source = directory / "source"
    shutil.copytree(TARGET / "src", source)
    env = os.environ.copy()
    for name in ("MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES"):
        env.pop(name, None)
    flags = ["CFLAGS=-O1 -g", "CXXFLAGS=-O1 -g -std=gnu++11",
             "CPPFLAGS=", "LDFLAGS="]
    if variant == "fuzz":
        env.update(AFL_CC="clang-18", AFL_CXX="clang++-18",
                   AFL_PATH=str(aflnet_bin), AFL_QUIET="1")
        compilers = [f"C_COMPILER={aflnet_bin / 'afl-clang-fast'}",
                     f"CPLUSPLUS_COMPILER={aflnet_bin / 'afl-clang-fast++'}",
                     f"LINK={aflnet_bin / 'afl-clang-fast++'} -o"]
    else:
        compilers = ["C_COMPILER=gcc-13", "CPLUSPLUS_COMPILER=g++-13",
                     "LINK=g++-13 -o"]
        flags = ["CFLAGS=-O1 -g --coverage",
                 "CXXFLAGS=-O1 -g -std=gnu++11 --coverage",
                 "CPPFLAGS=", "LDFLAGS=--coverage"]
    with (directory / "build.log").open("w") as log:
        run(["patch", "--batch", "--fuzz=0", "-p1", "-i",
             str(TARGET / "patches/common.patch")], source, env, log)
        if variant == "coverage":
            run(["patch", "--batch", "--fuzz=0", "-p1", "-i",
                 str(TARGET / "patches/coverage-stop.patch")], source, env, log)
        run(["sh", "./genMakefiles", "linux"], source, env, log)
        for module in ("liveMedia", "groupsock", "UsageEnvironment",
                       "BasicUsageEnvironment"):
            run(["make", "-C", module, f"-j{jobs}", *compilers, *flags],
                source, env, log)
        run(["make", "-C", "testProgs", f"-j{jobs}", *compilers, *flags,
             "testOnDemandRTSPServer"], source, env, log)
    binary = source / "testProgs/testOnDemandRTSPServer"
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise RuntimeError(f"Missing executable: {binary}")
    if variant == "fuzz" and b"__AFL_SHM_ID" not in binary.read_bytes():
        raise RuntimeError("Fuzz target has no AFL shared-memory signature")
    notes = list(source.rglob("*.gcno"))
    if variant == "coverage" and not notes:
        raise RuntimeError("Coverage build generated no .gcno files")
    summary[variant] = {
        "status": "PASS", "binary": str(binary), "sha256": sha256(binary),
        "gcno_files": len(notes), "source": str(source),
        "compiler_overrides": compilers, "flag_overrides": flags,
        "log": str(directory / "build.log"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path,
                        help="New build directory; existing directories are refused")
    parser.add_argument("--aflnet-bin", type=Path, default=ROOT,
                        help="Directory containing previously built AFLNet tools")
    parser.add_argument("--variant", choices=("all", "fuzz", "coverage"), default="all")
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    variants = ("fuzz", "coverage") if args.variant == "all" else (args.variant,)
    required = ["patch", "make", "sh"]
    required += ["clang-18", "clang++-18"] if "fuzz" in variants else []
    required += ["gcc-13", "g++-13"] if "coverage" in variants else []
    missing = [name for name in required if shutil.which(name) is None]
    if missing:
        parser.error("Missing tools: " + ", ".join(missing))
    if not (TARGET / "src/genMakefiles").is_file():
        parser.error("Pristine Live555 source is missing; see SOURCE.md")
    aflnet_bin = args.aflnet_bin.resolve()
    if "fuzz" in variants:
        for name in ("afl-clang-fast", "afl-clang-fast++", "afl-llvm-pass.so",
                     "afl-llvm-rt.o"):
            if not (aflnet_bin / name).is_file():
                parser.error(f"Missing AFLNet instrumentation tool: {aflnet_bin / name}")
    output = args.output.resolve()
    if output.exists():
        parser.error(f"Output directory already exists: {output}")
    output.mkdir(parents=True)
    started = time.monotonic()
    summary = {
        "status": "FAIL", "source_sha256": source_digest(TARGET / "src"),
        "common_patch_sha256": sha256(TARGET / "patches/common.patch"),
        "coverage_stop_patch_sha256": sha256(TARGET / "patches/coverage-stop.patch"),
        "tools": {name: subprocess.check_output([name, "--version"], text=True).splitlines()[0]
                  for name in required if name not in ("sh", "patch")},
        "variants": {},
    }
    try:
        for variant in variants:
            print(f"Building {variant}: {output / variant / 'build.log'}", flush=True)
            build(variant, output, aflnet_bin, args.jobs, summary["variants"])
        summary["status"] = "PASS"
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        summary["error"] = str(error)
        print(f"Build failed: {error}; logs: {output}", file=sys.stderr)
    finally:
        summary["duration_seconds"] = time.monotonic() - started
        (output / "build.json").write_text(json.dumps(summary, indent=2) + "\n")
    return 0 if summary["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
