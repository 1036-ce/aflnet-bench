"""Snapshot completed structured queue files and retain observation provenance."""

import hashlib
from pathlib import Path
import struct
import time

from .state import write_json


def messages(data):
    result, offset = [], 0
    while offset < len(data):
        if len(data) - offset < 4:
            raise ValueError("Truncated message-length header")
        length = struct.unpack_from("<I", data, offset)[0]
        offset += 4
        if length > len(data) - offset:
            raise ValueError("Message length exceeds remaining file bytes")
        result.append(data[offset:offset + length])
        offset += length
    return result


def writing_files(pids):
    result = set()
    for pid in pids:
        try:
            for fd in Path(f"/proc/{pid}/fd").iterdir():
                try:
                    details = Path(f"/proc/{pid}/fdinfo/{fd.name}").read_text()
                    flags = next(line.split()[1] for line in details.splitlines() if line.startswith("flags:"))
                    if int(flags, 8) & 3:
                        result.add(str(fd.readlink()))
                except (OSError, StopIteration):
                    pass
        except OSError:
            pass
    return result


class Catalog:
    def __init__(self, runtime, output, patterns=("out/replayable-queue/*", "out/fuzzer*/replayable-queue/*")):
        self.runtime, self.output, self.patterns = runtime, output, patterns
        (output / "sequences").mkdir(parents=True)
        self.records, self.observed, self.pending = {}, {}, {}
        self.origin = time.monotonic()

    def scan(self, phase, pids=(), final=False):
        busy = writing_files(pids)
        candidates = sorted({path for pattern in self.patterns for path in self.runtime.glob(pattern)})
        for path in candidates:
            if not path.is_file() or path.name.startswith(".") or str(path) in busy:
                continue
            relative = path.relative_to(self.runtime).as_posix()
            try:
                before = path.stat()
                stamp = (before.st_size, before.st_mtime_ns)
                if self.observed.get(relative) == stamp:
                    continue
                if before.st_size > 16 * 1024 * 1024:
                    raise ValueError("Structured seed exceeds 16 MiB")
                data = path.read_bytes()
                after = path.stat()
                if stamp != (after.st_size, after.st_mtime_ns) or str(path) in writing_files(pids):
                    continue
                if not data:
                    raise ValueError("Empty structured seed")
                parts = messages(data)
                sha = hashlib.sha256(data).hexdigest()
                when = time.monotonic()
                if sha not in self.records:
                    (self.output / "sequences" / f"{sha}.raw").write_bytes(data)
                    self.records[sha] = {"sha256": sha, "bytes": len(data), "messages": len(parts),
                                         "first_observed_monotonic": when, "phase": phase, "sources": []}
                self.records[sha]["sources"].append({"path": relative, "phase": phase,
                                                     "observed_monotonic": when,
                                                     "initial": ",orig:" in path.name})
                self.observed[relative] = stamp
                self.pending.pop(relative, None)
            except (OSError, ValueError) as error:
                self.pending[relative] = str(error)
        if final:
            # Revisit every invalid file after all writers have exited; never skip it silently.
            self.save()

    def save(self):
        records = []
        for original in self.records.values():
            row = dict(original)
            row["first_observed_seconds"] = row.pop("first_observed_monotonic") - self.origin
            row["sources"] = [dict(source, observed_seconds=source["observed_monotonic"] - self.origin)
                              for source in row["sources"]]
            for source in row["sources"]:
                source.pop("observed_monotonic")
            records.append(row)
        records.sort(key=lambda row: (row["first_observed_seconds"], row["sha256"]))
        value = {"format": "AFLNet little-endian u32 length followed by message bytes",
                 "observation_resolution_seconds": 1, "sequences": records,
                 "invalid_files": self.pending}
        write_json(self.output / "manifest.json", value)
        return value
