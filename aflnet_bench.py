#!/usr/bin/env python3
"""Build pinned ProFuzzBench target images and run AFLNet with gcov replay."""

import argparse
import json
import math
import sys

from bench.common.config import ConfigError, ROOT, SUPPORTED_TARGETS, image_name, load
from bench.common.execution import new_output, run
from bench.common.images import Blocked, rebuild
from bench.common.preflight import inspect
from bench.common.state import write_json


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    tasks = parser.add_subparsers(dest="task", required=True)
    tasks.add_parser("list", help="List available target adapters (not runtime acceptance status)")
    preflight = tasks.add_parser("preflight", help="Read-only config, resource and local source checksum checks")
    preflight.add_argument("target", choices=["all", *sorted(SUPPORTED_TARGETS)])
    build = tasks.add_parser("rebuild", help="Build the target image from local current sources")
    build.add_argument("target")
    build.add_argument("--tag", default="latest")
    bench = tasks.add_parser("bench", help="Run isolated AFLNet fuzzers, then replay the queue for gcov")
    bench.add_argument("target")
    bench.add_argument("duration", type=float)
    bench.add_argument("--tag", default="latest")
    bench.add_argument("--instances", type=int)
    bench.add_argument("--output")
    args = parser.parse_args(argv)
    try:
        if args.task == "list":
            print("\n".join(sorted(SUPPORTED_TARGETS)))
            return 0
        if args.task == "preflight":
            targets = sorted(SUPPORTED_TARGETS) if args.target == "all" else [args.target]
            rows = []
            for target in targets:
                try:
                    rows.append(inspect(target))
                except (OSError, ValueError) as error:
                    rows.append({"target": target, "status": "BLOCKED", "reason": str(error)})
            print(json.dumps(rows, indent=2))
            return 2 if any(row["status"] == "BLOCKED" for row in rows) else 0
        if args.target == "all":
            # Validate every request before the first image mutation or container.
            for target in sorted(SUPPORTED_TARGETS):
                load(target)
                image_name(target, args.tag)
            if args.task == "bench" and (not math.isfinite(args.duration) or args.duration <= 0 or
                                         args.instances is not None and not 1 <= args.instances <= 128):
                raise ConfigError("Invalid batch duration or instance count")
            output = new_output(ROOT, "all", getattr(args, "output", None))
            rows = []
            for target in sorted(SUPPORTED_TARGETS):
                try:
                    code = rebuild(target, args.tag) if args.task == "rebuild" else run(
                        target, args.duration, args.tag, args.instances, str(output / target))
                    row = {"target": target, "status": {0: "PASS", 1: "FAIL", 2: "BLOCKED"}[code]}
                except (OSError, ValueError, Blocked) as error:
                    row = {"target": target, "status": "BLOCKED", "reason": str(error)}
                rows.append(row)
                write_json(output / "batch.json", {"task": args.task, "targets": rows})
            print(f"Batch report: {output / 'batch.json'}")
            return 1 if any(row["status"] == "FAIL" for row in rows) else 2 if any(
                row["status"] == "BLOCKED" for row in rows) else 0
        config = load(args.target)
        image_name(args.target, args.tag)
        if args.task == "rebuild":
            return rebuild(args.target, args.tag)
        if not math.isfinite(args.duration) or args.duration <= 0:
            raise ConfigError("Bench duration must be finite and positive seconds")
        instances = config["bench"]["instances"] if args.instances is None else args.instances
        if not 1 <= instances <= 128:
            raise ConfigError("--instances must be between 1 and 128")
        return run(args.target, args.duration, args.tag, instances, args.output)
    except (ValueError, Blocked) as error:
        print(f"{args.task}: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
