"""Small Linux process and atomic-report helpers for container experiments."""

import json
import os
from pathlib import Path
import signal
import subprocess
import time


def write_json(path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def info(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return {"state": fields[0], "ppid": int(fields[1]), "start": int(fields[19])}


def stats(path):
    return dict((key.strip(), value.strip()) for line in path.read_text().splitlines()
                if ":" in line for key, value in [line.split(":", 1)])


def rchar(pid):
    return int(stats(Path(f"/proc/{pid}/io"))["rchar"])


class ProcessTree:
    def __init__(self, process):
        self.process = process
        self.identities = {process.pid: info(process.pid)["start"]}

    def collect(self):
        pending, seen = [self.process.pid], set()
        while pending:
            pid = pending.pop()
            if pid in seen:
                continue
            seen.add(pid)
            try:
                current = info(pid)
                if pid == self.process.pid and current["start"] != self.identities[pid]:
                    continue
                self.identities[pid] = current["start"]
                pending.extend(map(int, Path(f"/proc/{pid}/task/{pid}/children").read_text().split()))
            except (FileNotFoundError, ProcessLookupError):
                pass

    def live(self):
        result = []
        for pid, identity in self.identities.items():
            try:
                current = info(pid)
                if current["start"] == identity and current["state"] not in "ZX":
                    result.append(pid)
            except (FileNotFoundError, ProcessLookupError):
                pass
        return result

    def stop(self, grace):
        self.collect()
        timed_out = False
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGINT)
            try:
                self.process.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                timed_out = True
        # Private service children receive PDEATHSIG when their fuzzer exits.
        # Allow their ordinary shutdown before deciding forced cleanup is needed.
        deadline = time.monotonic() + min(2, grace)
        while self.live() and time.monotonic() < deadline:
            time.sleep(.05)
        forced = self.live()
        for pid in forced:
            try:
                if info(pid)["start"] == self.identities[pid]:
                    os.kill(pid, signal.SIGKILL)
            except (FileNotFoundError, ProcessLookupError):
                pass
        if self.process.poll() is None:
            self.process.wait(timeout=5)
        deadline = time.monotonic() + 2
        while self.live() and time.monotonic() < deadline:
            time.sleep(.05)
        return {"exit_code": self.process.returncode, "shutdown_timeout": timed_out,
                "forced_cleanup_pids": forced, "remaining_live_pids": self.live()}
