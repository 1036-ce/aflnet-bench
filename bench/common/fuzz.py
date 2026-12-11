"""Run isolated real AFLNet fuzzers inside one benchmark container."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import time

from .catalog import Catalog
from .state import ProcessTree, info, rchar, stats, write_json


TOOLS = Path("/opt/aflnet")


def stats_path(runtime, count, slot):
    if count == 1:
        return runtime / "out/fuzzer_stats"
    return runtime / f"out/fuzzer{slot}/fuzzer_stats"


def queue_dirs(runtime, count):
    if count == 1:
        return [runtime / "out/replayable-queue"]
    return [runtime / f"out/fuzzer{slot}/replayable-queue" for slot in range(count)]


def build_commands(settings, runtime, count, tools=TOOLS):
    out_dir = runtime / "out"
    commands = []
    for slot in range(count):
        variables = {"input_dir": f"input{slot}", "run_dir": str(runtime)}
        sync_args = ["-d"] if count == 1 else (["-M", "fuzzer0"] if slot == 0 else ["-S", f"fuzzer{slot}"])
        commands.append([
            str(tools / "afl-fuzz"),
            *(value.format(**variables) for value in settings["afl_fuzz_args"]),
            "-o", str(out_dir),
            *sync_args,
            settings["target"],
            *(value.format(**variables) for value in settings["target_args"]),
        ])
    return commands


def snapshot_metrics(runtime, count):
    values = [stats(stats_path(runtime, count, sid)) for sid in range(count)]
    files = []
    for qdir in queue_dirs(runtime, count):
        if qdir.is_dir():
            files.extend(path for path in qdir.glob("*") if path.is_file() and not path.name.startswith("."))
    return {"per_instance": values,
            "totals": {key: sum(int(row[key]) for row in values)
                       for key in ("execs_done", "paths_found", "paths_imported", "paths_total",
                                   "unique_crashes", "unique_hangs")},
            "replayable_queue_files": len(files),
            "replayable_queue_unique_sha256": len({hashlib.sha256(path.read_bytes()).hexdigest() for path in files})}


def stop_trees(trees, grace, sidecar_identities=None):
    for tree in trees:
        tree.collect()
    timed_out = False
    for tree in trees:
        if tree.process.poll() is None:
            tree.process.send_signal(signal.SIGINT)
    deadline = time.monotonic() + grace
    for tree in trees:
        if tree.process.poll() is None:
            try:
                tree.process.wait(timeout=max(.01, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out = True
    # Private service children receive PDEATHSIG when their fuzzer exits, but
    # privilege-dropping daemons (e.g. dbus-daemon --system) may ignore or
    # clear PDEATHSIG; send them SIGTERM explicitly before checking for leaks.
    for pid, identity in (sidecar_identities or {}).items():
        try:
            current = info(pid)
            if current["start"] == identity and current["state"] not in "ZX":
                os.kill(pid, signal.SIGTERM)
        except (FileNotFoundError, ProcessLookupError):
            pass
    settle_deadline = time.monotonic() + min(2, grace)
    while any(tree.live() for tree in trees) and time.monotonic() < settle_deadline:
        time.sleep(.05)
    forced = []
    for tree in trees:
        for pid in tree.live():
            forced.append(pid)
            try:
                if info(pid)["start"] == tree.identities[pid]:
                    os.kill(pid, signal.SIGKILL)
            except (FileNotFoundError, ProcessLookupError):
                pass
    for tree in trees:
        if tree.process.poll() is None:
            tree.process.wait(timeout=5)
    cleanup_deadline = time.monotonic() + 2
    while any(tree.live() for tree in trees) and time.monotonic() < cleanup_deadline:
        time.sleep(.05)
    exit_codes = [tree.process.returncode for tree in trees]
    remaining = [pid for tree in trees for pid in tree.live()]
    return {"exit_codes": exit_codes, "exit_code": 0 if all(code == 0 for code in exit_codes) else 1,
            "shutdown_timeout": timed_out, "forced_cleanup_pids": forced, "remaining_live_pids": remaining}


def run(config, count, duration, output, target_name):
    settings = config["bench"]
    runtime = Path(settings["workdir"].format(run_dir=str(output / "runtime"))).resolve()
    if not runtime.is_relative_to(output) or runtime == output:
        raise ValueError("bench.workdir must be a fresh directory under this run's /work")
    runtime.mkdir(parents=True)
    target = Path("/opt/aflnet/bench") / target_name
    for asset in (target / "assets").iterdir():
        if asset.is_file():
            (runtime / asset.name).symlink_to(asset)
    for slot in range(count):
        shutil.copytree(target / "corpus", runtime / f"input{slot}")
    if count >= 2:
        (runtime / "out").mkdir()
    commands = build_commands(settings, runtime, count)
    launcher = runtime / "launch.py"
    shutil.copy2(Path(__file__).with_name("launch.py"), launcher)
    launcher.chmod(0o755)
    write_json(runtime / "launch.json", {"commands": commands, "target": target_name,
                                       "launch_interval_seconds": settings.get("launch_interval_seconds", 0)})
    # Probe only a disposable network namespace, never the host namespace.
    subprocess.run(["unshare", "--net", "ip", "link", "set", "lo", "up"], check=True, timeout=10)
    base_env = os.environ.copy()
    base_env.update(settings["env"])
    result = {"status": "FAIL", "mode": "single" if count == 1 else "parallel_sync",
              "commands": commands, "runtime": str(runtime), "instances": count,
              "requested_seconds": duration, "environment": settings["env"]}
    catalog = Catalog(runtime, output / "catalog")
    trees = []
    sidecar_identities = {}
    stopped = False
    try:
        processes = []
        for slot in range(count):
            env = base_env.copy()
            env["AFLNET_INSTANCE_INDEX"] = str(slot)
            with (runtime / f"fuzzer{slot}.log").open("w") as log:
                process = subprocess.Popen([str(launcher)], cwd=runtime, env=env,
                                           stdout=log, stderr=log, start_new_session=True)
            processes.append(process)
            trees.append(ProcessTree(process))
        started = time.monotonic()
        pids = []
        while True:
            for tree in trees:
                tree.collect()
            if list(runtime.glob("instances/*/infrastructure-error")):
                raise RuntimeError("Target reset or required sidecar failed; see instances/* logs")
            for slot, process in enumerate(processes):
                if process.poll() is not None:
                    raise RuntimeError(f"Fuzzer {slot} exited during startup: {process.returncode}")
            state_path = runtime / "launch-state.json"
            records = json.loads(state_path.read_text()) if state_path.exists() else []
            for record in records:
                if info(record["pid"])["state"] in "ZTXt":
                    raise RuntimeError("A launcher or fuzzer exited during startup")
            pids = [record["pid"] for record in records]
            write_json(output / "state.json", {"phase": "startup", "started_instances": len(pids),
                                              "instances": count})
            catalog.scan("startup", pids)
            current = []
            for sid in range(count):
                path = stats_path(runtime, count, sid)
                if not path.exists():
                    break
                item = stats(path)
                if not {"fuzzer_pid", "execs_done"} <= item.keys():
                    break
                current.append(item)
            if len(current) == count and len(records) == count:
                if {int(item["fuzzer_pid"]) for item in current} != set(pids):
                    raise RuntimeError("Fuzzer PIDs do not match the direct launch records")
                namespaces = {record["network_namespace"] for record in records}
                if len(namespaces) != count:
                    raise RuntimeError("Fuzzers are sharing a network namespace")
                break
            if time.monotonic() - started >= settings["startup_timeout_seconds"]:
                raise RuntimeError("Not all fuzzers entered their loops before the startup timeout")
            time.sleep(.2)
        result["startup_seconds"] = time.monotonic() - started
        result["launch_records"] = records
        if target_name != "live555" and len({record["mount_namespace"] for record in records}) != count:
            raise RuntimeError("Target instances are sharing a mount namespace")
        pids = [int(item["fuzzer_pid"]) for item in current]
        sidecar_identities = {pid: info(pid)["start"] for record in records for pid in record.get("sidecar_pids", [])}
        result["fuzzer_pids"] = pids
        result["initial_execs"] = [int(item["execs_done"]) for item in current]
        identities = [info(pid)["start"] for pid in pids]
        previous = [rchar(pid) for pid in pids]
        start = time.monotonic()
        catalog.origin = start
        changed = [start] * count
        samples = []
        while True:
            now = time.monotonic()
            for tree in trees:
                tree.collect()
            if list(runtime.glob("instances/*/infrastructure-error")):
                raise RuntimeError("Target reset or required sidecar failed; see instances/* logs")
            for pid, identity in sidecar_identities.items():
                current_sidecar = info(pid)
                if current_sidecar["start"] != identity or current_sidecar["state"] in "ZTXt":
                    raise RuntimeError(f"Required target sidecar {pid} exited or stopped")
            for index, pid in enumerate(pids):
                if processes[index].poll() is not None:
                    raise RuntimeError(f"Fuzzer {index} (PID {pid}) exited before the requested time")
                identity = info(pid)
                if identity["state"] in "ZTXt" or identity["start"] != identities[index]:
                    raise RuntimeError(f"Fuzzer {pid} exited, stopped or changed identity")
                if Path(f"/proc/{pid}/exe").resolve() != TOOLS / "afl-fuzz":
                    raise RuntimeError(f"PID {pid} is not the image's real afl-fuzz")
                if Path(f"/proc/{pid}/ns/net").readlink().as_posix() not in namespaces:
                    raise RuntimeError(f"Fuzzer {pid} changed its network namespace")
                value = rchar(pid)
                if value != previous[index]:
                    previous[index], changed[index] = value, now
                elif now - changed[index] >= settings["stalled_timeout_seconds"]:
                    raise RuntimeError(f"Fuzzer {pid} has stopped making read progress")
            catalog.scan("fuzzing", pids)
            elapsed = time.monotonic() - start
            samples.append({"seconds": elapsed, "rchar": previous.copy()})
            write_json(output / "state.json", {"phase": "fuzzing", "seconds": elapsed,
                                                "instances": count, "unique_sequences": len(catalog.records)})
            if elapsed >= duration:
                break
            time.sleep(min(1, duration - elapsed))
        result.update(stable_seconds=elapsed, progress_samples=samples)
        result.update(stop_trees(trees, settings["shutdown_timeout_seconds"], sidecar_identities))
        stopped = True
        if result["exit_code"] != 0 or result["forced_cleanup_pids"] or result["remaining_live_pids"] or result["shutdown_timeout"]:
            raise RuntimeError("AFLNet fuzzers did not exit normally without forced cleanup")
        result["metrics"] = snapshot_metrics(runtime, count)
        if list(runtime.glob("instances/*/infrastructure-error")):
            raise RuntimeError("A target infrastructure failure was recorded")
        final = [int(item["execs_done"]) for item in result["metrics"]["per_instance"]]
        result["final_execs"] = final
        markers = sum((runtime / f"fuzzer{slot}.log").read_bytes().count(b"We're done here. Have a nice day!")
                      for slot in range(count))
        result["normal_exit_markers"] = markers
        if markers != count or any(end <= begin for begin, end in zip(result["initial_execs"], final)):
            raise RuntimeError("Not all fuzzers finished normally with execution growth")
        result["status"] = "PASS"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        result["reason"] = str(error) or "Interrupted"
    finally:
        if trees and not stopped:
            result.update(stop_trees(trees, settings["shutdown_timeout_seconds"], sidecar_identities))
        catalog.scan("final_snapshot", final=True)
        result["catalog_sequences"] = len(catalog.records)
        write_json(output / "fuzzing.json", result)
    return result, catalog.save()
