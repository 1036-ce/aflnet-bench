#!/usr/bin/env python3
"""Give each real fuzzer its own network/mount namespace and keep shared output files."""

import ctypes
import fcntl
import json
import os
from pathlib import Path
import subprocess
import time


def main():
    runtime = Path.cwd()
    config = json.loads((runtime / "launch.json").read_text())
    with (runtime / "launch.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = runtime / "launch-state.json"
        records = json.loads(state.read_text()) if state.exists() else []
        env_slot = os.environ.get("AFLNET_INSTANCE_INDEX")
        if env_slot is not None:
            if not env_slot.isdigit():
                raise RuntimeError(f"Invalid AFLNET_INSTANCE_INDEX: {env_slot!r}")
            slot = int(env_slot)
            if not 0 <= slot < len(config["commands"]):
                raise RuntimeError(f"AFLNET_INSTANCE_INDEX out of range: {slot}")
            if any(record["slot"] == slot for record in records):
                raise RuntimeError(f"Duplicate launch for AFLNET_INSTANCE_INDEX={slot}")
        else:
            slot = len(records)
            if slot >= len(config["commands"]):
                raise RuntimeError("Launcher started more fuzzers than requested")
        # Keep the lock while waiting: launchers can arrive in any slot order.
        # Space the next namespace/sidecar setup from the previous command handoff.
        interval = config.get("launch_interval_seconds", 0)
        if records and interval:
            deadline = max(record["launched_at_monotonic"] for record in records) + interval
            while (remaining := deadline - time.monotonic()) > 0:
                time.sleep(remaining)
        libc = ctypes.CDLL(None, use_errno=True)
        adapted = config.get("target", "live555") != "live555"
        flags = 0x40000000 | (0x00020000 if adapted else 0)  # NEWNET, optionally NEWNS; retain IPC.
        if libc.unshare(flags) != 0:
            raise OSError(ctypes.get_errno(), "unshare(network/mount namespaces)")
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        sidecars = []
        if adapted:
            subprocess.run(["mount", "--make-rprivate", "/"], check=True)
            state_dir = runtime / "instances" / str(slot)
            state_dir.mkdir(parents=True)
            subprocess.run(["mount", "--bind", str(state_dir), "/opt/aflnet-state"], check=True)
            # The launcher is copied into /work; explicitly use the image package.
            import sys
            sys.path.insert(0, "/opt/aflnet")
            from bench.common.adapter import prepare, start_sidecars
            prepare(config["target"], "fuzz")
            for name, destination in (("run", "/run"), ("tmp", "/tmp")):
                subprocess.run(["mount", "--bind", f"/opt/aflnet-state/{name}", destination], check=True)
            sidecars = start_sidecars(config["target"], "fuzz")
        command = config["commands"][slot]
        records.append({"slot": slot, "pid": os.getpid(), "command": command,
                        "launched_at_monotonic": time.monotonic(),
                        "network_namespace": os.readlink("/proc/self/ns/net"),
                        "mount_namespace": os.readlink("/proc/self/ns/mnt"),
                        "sidecar_pids": [process.pid for process in sidecars]})
        records.sort(key=lambda record: record["slot"])
        temporary = state.with_suffix(".tmp")
        temporary.write_text(json.dumps(records, indent=2) + "\n")
        temporary.replace(state)
    os.execv(command[0], command)


if __name__ == "__main__":
    main()
