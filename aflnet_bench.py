#!/usr/bin/env python3
"""Build target images, run AFLNet benchmarks, deduplicate seeds and merge state graphs."""

import argparse
from concurrent.futures import as_completed, ThreadPoolExecutor, wait
import json
import math
from pathlib import Path
import sys
import threading

from bench.common.config import ConfigError, ROOT, SUPPORTED_TARGETS, image_name, load
from bench.common import interesting_seeds
from bench.common.execution import new_output, run
from bench.common.images import Blocked, rebuild
from bench.common.preflight import inspect
from bench.common.state import write_json


def rebuild_all(targets, tag, jobs, output):
    targets = sorted(targets)
    jobs = min(jobs, len(targets))
    cancelled = threading.Event()
    rows = {}
    interrupted = False

    def build(target):
        if cancelled.is_set():
            return {"target": target, "status": "BLOCKED", "reason": "Interrupted before build started"}
        try:
            code = rebuild(target, tag, cancel_event=cancelled)
            row = {"target": target, "status": {0: "PASS", 1: "FAIL", 2: "BLOCKED"}[code]}
            if code == 1 and cancelled.is_set():
                row["reason"] = "Interrupted during build"
            return row
        except (OSError, ValueError, Blocked) as error:
            return {"target": target, "status": "BLOCKED", "reason": str(error)}
        except Exception as error:
            return {"target": target, "status": "FAIL", "reason": str(error)}

    def save():
        write_json(output / "batch.json", {"task": "rebuild", "jobs": jobs, "interrupted": interrupted,
                                           "targets": [rows[target] for target in sorted(rows)]})

    save()
    print(f"[rebuild all] {len(targets)} targets; jobs: {jobs}; report: {output / 'batch.json'}", flush=True)
    pool = ThreadPoolExecutor(max_workers=jobs)
    futures = {}
    try:
        for target in targets:
            futures[pool.submit(build, target)] = target
        for future in as_completed(futures):
            rows[futures[future]] = future.result()
            save()
    except KeyboardInterrupt:
        interrupted = True
        cancelled.set()
    except BaseException:
        cancelled.set()
        raise
    finally:
        # Poll completion before joining threads so repeated Ctrl+C still signals
        # cancellation without interrupting a long Thread.join().
        while True:
            if cancelled.is_set():
                for future in futures:
                    future.cancel()
            try:
                if all(future.done() for future in futures):
                    pool.shutdown(wait=True, cancel_futures=cancelled.is_set())
                    break
                wait(futures, timeout=.2)
            except KeyboardInterrupt:
                interrupted = True
                cancelled.set()
        for future, target in futures.items():
            rows[target] = ({"target": target, "status": "BLOCKED", "reason": "Interrupted before build started"}
                            if future.cancelled() else future.result())
        for target in targets:
            rows.setdefault(target, {"target": target, "status": "BLOCKED", "reason": "Interrupted before build started"})
        save()
    return 130 if interrupted else 1 if any(row["status"] == "FAIL" for row in rows.values()) else 2 if any(
        row["status"] == "BLOCKED" for row in rows.values()) else 0


def dedup(directory, resume=False, output=None, tag="latest", workers=1):
    try:
        if isinstance(workers, bool) or not isinstance(workers, int) or workers < 1:
            raise interesting_seeds.SelectionBlocked("--workers must be a positive integer")
        code = interesting_seeds.run(directory, resume=resume, output_root=output, tag=tag, workers=workers)
        print(f"[dedup] exit: {code}", flush=True)
        return code
    except interesting_seeds.SelectionBlocked as error:
        print(f"[dedup] BLOCKED: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, RuntimeError) as error:
        print(f"[dedup] FAIL: {error}", file=sys.stderr)
        return 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    tasks = parser.add_subparsers(dest="task", required=True)
    tasks.add_parser("list", help="List available target adapters (not runtime acceptance status)")
    preflight = tasks.add_parser("preflight", help="Read-only config, resource and local source checksum checks")
    preflight.add_argument("target", choices=["all", *sorted(SUPPORTED_TARGETS)])
    build = tasks.add_parser("rebuild", help="Build the target image from local current sources")
    build.add_argument("target")
    build.add_argument("--tag", default="latest")
    build.add_argument("--jobs", type=int,
                       help="Maximum concurrent image builds for rebuild all (default: all targets); 1 runs serially")
    bench = tasks.add_parser("bench", help="Run isolated AFLNet fuzzers, then replay the queue for gcov")
    bench.add_argument("target")
    bench.add_argument("duration", type=float)
    bench.add_argument("--tag", default="latest")
    bench.add_argument("--instances", type=int)
    bench.add_argument("--output")
    union = tasks.add_parser("union-ipsm", help="Merge recorded instance state graphs into union_ipsm.dot")
    union.add_argument("directory", help="Experiment directory containing runtime/out")
    seeds = tasks.add_parser("dedup", help="Select seeds with AFLNet admission and calibration rules from a completed run")
    seeds.add_argument("directory", help="Directory containing request.json, result.json and catalog; any name or location")
    seeds.add_argument("--resume", action="store_true", help="Continue unfinished observations from a compatible checkpoint")
    seeds.add_argument("--output", help="Output root for selected seeds and analysis (default: <directory>/catalog)")
    seeds.add_argument("--tag", default="latest", help="Local aflnet-<target> image tag used if the original image is missing (default: latest)")
    seeds.add_argument("--workers", type=int, default=1, help="Number of parallel measurement workers for dedup (default: 1)")
    args = parser.parse_args(argv)
    try:
        if args.task == "union-ipsm":
            from bench.common.union_ipsm import run as merge_graphs
            return merge_graphs(Path(args.directory))
        if args.task == "dedup":
            return dedup(args.directory, args.resume, args.output, args.tag, args.workers)
        if args.task == "rebuild" and args.jobs is not None:
            if args.target != "all" or args.jobs <= 0:
                raise ConfigError("--jobs must be positive and is only supported for rebuild all")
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
            if args.task == "rebuild":
                code = rebuild_all(SUPPORTED_TARGETS, args.tag, args.jobs or len(SUPPORTED_TARGETS), output)
                print(f"Batch report: {output / 'batch.json'}")
                return code
            rows = []
            for target in sorted(SUPPORTED_TARGETS):
                try:
                    code = run(target, args.duration, args.tag, args.instances, str(output / target))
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
