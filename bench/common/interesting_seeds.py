"""Offline AFLNet corpus selection, evidence journal, and immutable-image backend."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import copy
from datetime import datetime, timezone
import fcntl
import getopt
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import queue
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid

from .catalog import messages
from .config import ROOT, SUPPORTED_TARGETS, image_name, validate
from .seed_feedback import Calibration, has_new_bits, semantics_sha256, timeout_ms, validate_bitmap
from .state import write_json


RULE_VERSION = 4
SNAPSHOT_INTERVAL = 100
MAX_SEED_BYTES = 16 * 1024 * 1024
SHA = re.compile(r"[0-9a-f]{64}")
SOURCE = re.compile(r"out/(?:fuzzer([0-9]+)/)?replayable-queue/id:([0-9]+)(?:,|$)")
MODULES = Path(__file__).resolve().parent


class SelectionBlocked(ValueError):
    pass


class BackendUnavailable(RuntimeError):
    pass


def now():
    return datetime.now(timezone.utc).isoformat()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def signature(value):
    return sha(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())


def read_json(path):
    return json.loads(path.read_text())


def bounded_seed(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_SEED_BYTES + 1)
    if not data or len(data) > MAX_SEED_BYTES:
        raise ValueError("Empty structured seed or seed exceeds 16 MiB")
    messages(data)
    return data


def load_context(directory, output_root=None, tag="latest"):
    run = Path(directory).resolve()
    try:
        request, result = read_json(run / "request.json"), read_json(run / "result.json")
        manifest = read_json(run / "catalog/manifest.json")
        if not all(isinstance(v, dict) for v in (request, result, manifest)):
            raise ValueError("Run metadata must contain JSON objects")
        if not result.get("finished_at"):
            raise ValueError("Only completed benchmark runs can be analyzed")
        datetime.fromisoformat(result["finished_at"])
        target = request["target"]
        if target not in SUPPORTED_TARGETS:
            raise ValueError("Unsupported target")
        fallback_image = image_name(target, tag)
        config = copy.deepcopy(validate(request["config"]))
        if result.get("config") != config:
            raise ValueError("Request and result configurations disagree")
        image = result["image_id"]
        if not isinstance(image, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
            raise ValueError("Original immutable image_id is missing")
        metadata = result["image_metadata"]
        if not isinstance(metadata, dict) or not metadata.get("context_sha256"):
            raise ValueError("Original image provenance is missing")
        options, unused = getopt.getopt(config["bench"]["afl_fuzz_args"], "i:f:m:t:T:nCB:S:M:x:QN:D:W:w:e:P:Fc:l:o:dq:s:EKR")
        selected = dict(options)
        original_timeout = selected.get("-t", "")
        if not re.fullmatch(r"[0-9]+\+?", original_timeout):
            raise ValueError("A recorded positive AFL -t is required")
        budget_ms = int(original_timeout.rstrip("+"))
        if budget_ms < 1:
            raise ValueError("Recorded AFL -t must be positive milliseconds")
        budget_seconds = budget_ms / 1000
        if any(flag in selected for flag in ("-n", "-C", "-Q")):
            raise ValueError("Offline selection supports only the instrumented normal queue")
        delay = selected.get("-D", "0")
        if not re.fullmatch(r"[0-9]+", delay):
            raise ValueError("Invalid recorded AFL -D")
        server_delay = int(delay) / 1_000_000
        source_port = int(selected.get("-l", "0"))
        if source_port and not 1024 <= source_port <= 65535:
            raise ValueError("Invalid recorded AFL source port")
        poll_wait, socket_wait = int(selected.get("-W", "1")), int(selected.get("-w", "1000"))
        if min(poll_wait, socket_wait) < 0 or max(poll_wait, socket_wait) > 0xffffffff:
            raise ValueError("Invalid recorded AFL socket timeouts")
        replay_args = [selected["-P"], selected["-N"].rsplit("/", 1)[1], str(poll_wait), str(socket_wait)]
        signature(manifest)  # Reject non-finite JSON values before reserving output.
        known = {}
        if not isinstance(manifest["sequences"], list):
            raise ValueError("Invalid manifest sequence array")
        for entry in manifest["sequences"]:
            key = entry["sha256"]
            if not isinstance(key, str) or not SHA.fullmatch(key) or key in known:
                raise ValueError("Invalid or duplicate manifest SHA-256")
            if not isinstance(entry["sources"], list) or any(not isinstance(s, dict) for s in entry["sources"]):
                raise ValueError("Invalid manifest sources")
            known[key] = entry
        if not (run / "catalog/sequences").is_dir():
            raise ValueError("catalog/sequences is missing")
        destination = Path(output_root).resolve() if output_root else run / "catalog"
    except (OSError, ValueError, KeyError, TypeError, OverflowError) as error:
        raise SelectionBlocked(str(error)) from error
    return {"run": run, "output_root": destination, "target": target, "image_id": image,
            "original_image_id": image, "image_source": "original", "fallback_image": fallback_image,
            "config": config, "metadata": metadata, "manifest": manifest, "known": known,
            "timeout": budget_seconds, "timeout_ms": budget_ms,
            "skip_initial_timeouts": original_timeout.endswith("+"),
            "server_delay_seconds": server_delay,
            "client_source_port": source_port, "replay_args": replay_args,
            "terminate_child": "-K" in selected, "container_id": result.get("container_id"),
            "container_removed": result.get("container_removed", False)}


def source_key(entry, count):
    keys = []
    for source in entry.get("sources", []):
        path = source.get("path")
        match = SOURCE.match(path) if isinstance(path, str) else None
        if match and (match[1] is not None or count == 1):
            slot = int(match[1] or 0)
            if slot < count:
                keys.append((int(match[2]), slot))
    return min(keys) if keys else None


def scan_seeds(context):
    directory, known = context["run"] / "catalog/sequences", context["known"]
    grouped = {}
    for path in sorted(directory.iterdir()):
        error, key, size = None, None, None
        try:
            if path.is_symlink() or not path.is_file():
                raise ValueError("Expected a regular file in the flat sequences directory")
            data = bounded_seed(path)
            key, size = sha(data), len(data)
            if path.suffix == ".raw" and SHA.fullmatch(path.stem) and path.stem != key:
                key = None
                raise ValueError("Catalog filename and content SHA-256 disagree")
        except (OSError, ValueError) as exc:
            error = str(exc)
        identifier = key or "invalid-" + sha(os.fsencode(path.name))
        entry = known.get(key, {})
        ordering = source_key(entry, context["config"]["bench"]["instances"])
        item = grouped.setdefault(identifier, {"id": identifier, "sha256": key, "paths": [], "bytes": size,
            "initial": any(s.get("initial") is True for s in entry.get("sources", [])),
            "sources": entry.get("sources", []), "order_key": list(ordering) if ordering else None,
            "order_degraded": ordering is None, "registered": key in known, "error": error})
        item["paths"].append(path.name)
    present = {item["sha256"] for item in grouped.values()}
    for key, entry in known.items():
        if key not in present:
            ordering = source_key(entry, context["config"]["bench"]["instances"])
            grouped[key] = {"id": key, "sha256": key, "paths": [], "bytes": entry.get("bytes"),
                "initial": any(s.get("initial") is True for s in entry["sources"]), "sources": entry["sources"],
                "order_key": list(ordering) if ordering else None, "order_degraded": ordering is None,
                "registered": True, "error": "Manifest sequence file is missing"}
    return sorted(grouped.values(), key=lambda s: (not s["initial"], s["order_key"] is None,
                                                  s["order_key"] or [], s["id"]))


def identity(context, seeds):
    code = {name: sha((MODULES / name).read_bytes()) for name in
            ("interesting_seeds.py", "seed_worker.py", "seed_feedback.py", "seed_replay.c")}
    return {"rule_version": RULE_VERSION, "code": code, "run": str(context["run"]),
            "output_root": str(context["output_root"]), "target": context["target"],
            "image_id": context["image_id"], "config": context["config"],
            "original_image_id": context["original_image_id"], "image_source": context["image_source"],
            "capabilities": context["capabilities"], "timeout": context["timeout"],
            "manifest": context["manifest"], "seeds": seeds}


def read_bitmap(analysis, measurement, size):
    descriptor = measurement.get("bitmap")
    if not isinstance(descriptor, dict):
        raise ValueError("Measurement has no bitmap evidence")
    path = PurePosixPath(descriptor["path"])
    if path.is_absolute() or ".." in path.parts or not path.parts or path.parts[0] != "evidence":
        raise ValueError("Bitmap evidence path is outside this analysis")
    file = analysis.joinpath(*path.parts)
    if file.is_symlink() or not file.resolve().is_relative_to(analysis.resolve()):
        raise ValueError("Bitmap evidence must not be a symlink")
    try:
        with gzip.open(file, "rb") as stream:
            data = stream.read(size + 1)
    except (OSError, EOFError) as error:
        raise ValueError(f"Cannot read bitmap evidence: {error}") from error
    validate_bitmap(data, size)
    if descriptor["size"] != size or descriptor["sha256"] != sha(data):
        raise ValueError("Bitmap evidence checksum mismatch")
    return data


def usable(measurement):
    return measurement.get("kind") == "normal" and measurement.get("feedback_valid") is True and measurement.get("cleanup_complete") is True


def include_in_output(item, primary):
    return (primary is not None and primary["decision"] == "selected") or (
        item["initial"] and item["sha256"] is not None and not item["error"])


class DockerBackend:
    def __init__(self, workers=1):
        # Enables command()'s process-group cleanup on interruption.
        self.workers = workers
        self.cancelled = threading.Event()
        self.container = None
        self.log = None
        self.context = self.analysis = self.fingerprint = None
        self.generation = None
        self._state_lock = threading.Lock()
        self._pool = queue.Queue()
        self._slots = {slot: {"container": None, "generation": None} for slot in range(workers)}
        for slot in range(workers):
            self._pool.put(slot)

    def execute(self, argv, capture=False, timeout=30, log=None):
        from .images import command
        return command(argv, self.log if log is None else log, capture=capture, timeout=timeout, cancel_event=self.cancelled)

    @staticmethod
    def mounts():
        return ["--mount", f"type=bind,src={MODULES},dst=/opt/seed-tool,readonly"]

    def select_image(self, context, log):
        # Listing IDs distinguishes a missing image from a Docker failure.
        # Include untagged/intermediate images: an existing original ID wins.
        images = self.execute(["docker", "image", "ls", "--all", "--quiet", "--no-trunc"], capture=True, log=log)
        original = context["original_image_id"]
        if original in images.splitlines():
            context.update(image_id=original, image_source="original")
            return
        reference = context["fallback_image"]
        try:
            details = json.loads(self.execute(["docker", "image", "inspect", reference], capture=True, log=log))[0]
        except subprocess.CalledProcessError as error:
            raise ValueError(f"Original image {original} is missing and {reference} is unavailable; "
                             f"run aflnet_bench.py rebuild {context['target']} --tag {reference.rsplit(':', 1)[1]}") from error
        image = details["Id"]
        if not isinstance(image, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
            raise ValueError("Fallback image has no immutable ID")
        context.update(image_id=image, image_source="original" if image == original else "fallback")

    def preflight(self, context):
        if shutil.which("docker") is None:
            raise SelectionBlocked("Docker CLI is missing")
        with tempfile.TemporaryFile(mode="w+") as log:
            try:
                self.select_image(context, log)
                caps = json.loads(self.execute(["docker", "run", "--rm", "--pull=never", "--network=none",
                    *self.mounts(), context["image_id"], "python3", "/opt/seed-tool/seed_worker.py", "--probe"], capture=True, log=log))
                if caps["target"] != context["target"] or caps["binary"] != context["config"]["bench"]["target"]:
                    raise ValueError("Selected image target/binary disagrees with the recorded run")
                if not isinstance(caps["context_sha256"], str) or not SHA.fullmatch(caps["context_sha256"]):
                    raise ValueError("Selected image provenance is missing")
                if caps["binary_sha256"] != caps["build_binary_sha256"]:
                    raise ValueError("Selected fuzz binary disagrees with its image build metadata")
                expected = semantics_sha256((ROOT / "afl-fuzz.c").read_text(),
                                           (ROOT / "config.h").read_text(), (ROOT / "hash.h").read_text())
                if caps["semantics_sha256"] != expected or caps["hash_arch"] != "x86_64-little":
                    raise ValueError("Image AFL feedback/calibration/hash semantics are unsupported")
                if context["image_source"] == "original":
                    product = context["metadata"]["target_builds"]["variants"]["fuzz"]
                    if caps["context_sha256"] != context["metadata"]["context_sha256"] or caps["binary_sha256"] != product["sha256"]:
                        raise ValueError("Run and original image provenance disagree")
                if context["image_source"] == "original" and context["container_id"] and not context["container_removed"]:
                    running = self.execute(["docker", "ps", "--quiet", "--filter", f"id={context['container_id']}"], capture=True, log=log)
                    if running.strip():
                        raise ValueError("Original benchmark container is still running")
                if context["image_source"] == "fallback":
                    print(f"[dedup] original image missing; using {context['fallback_image']} ({context['image_id']})", flush=True)
                return caps
            except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
                log.seek(0)
                detail = log.read().strip().splitlines()
                raise SelectionBlocked(f"Replay image unavailable/incompatible: {error}; {detail[-1] if detail else ''}") from error

    def owner(self):
        return signature({"run": str(self.context["run"]), "analysis": str(self.analysis), "fingerprint": self.fingerprint})

    def _write_lease(self):
        if self.workers == 1:
            if self.container:
                write_json(self.analysis / "container.json", {"name": self.container, "owner": self.owner()})
            return
        names = [info["container"] for info in self._slots.values() if info["container"]]
        write_json(self.analysis / "container.json", {"names": names, "owner": self.owner()})

    def _remove_named_container(self, name):
        found = self.execute(["docker", "ps", "-a", "--filter", f"name=^/{name}$", "--format", "{{.Names}}"], capture=True)
        if found.strip():
            details = json.loads(self.execute(["docker", "inspect", name], capture=True))[0]
            if details["Image"] != self.context["image_id"] or details["Config"].get("Labels", {}).get("org.aflnet.seed-selection-owner") != self.owner():
                raise SelectionBlocked("Refusing to stop a foreign container")
            try:
                if details["State"]["Running"]:
                    grace = min(55, self.context["config"]["bench"]["shutdown_timeout_seconds"] + 5)
                    self.execute(["docker", "stop", "--signal=SIGINT", f"--timeout={int(grace)}", name], timeout=grace + 5)
            finally:
                self.execute(["docker", "rm", "--force", name], timeout=20)

    def recover(self, context, analysis, fingerprint):
        self.context, self.analysis, self.fingerprint = context, analysis, fingerprint
        self.log = (analysis / "docker.log").open("a")
        lease = analysis / "container.json"
        if lease.exists():
            record = read_json(lease)
            if record.get("owner") != self.owner():
                raise SelectionBlocked("Container lease ownership mismatch")
            names = record.get("names")
            if names is None:
                single = record.get("name", "")
                names = [single] if single else []
            if not isinstance(names, list) or any(not isinstance(n, str) or not re.fullmatch(r"aflnet-seeds-[0-9a-f]{32}", n) for n in names):
                raise SelectionBlocked("Container lease ownership mismatch")
            for name in names:
                self._remove_named_container(name)

    def remove_container(self, slot=None):
        if slot is None:
            if not self.container:
                return
            name = self.container
            self._remove_named_container(name)
            self.container = None
            return
        with self._state_lock:
            name = self._slots[slot]["container"]
        if not name:
            return
        try:
            self._remove_named_container(name)
        finally:
            with self._state_lock:
                self._slots[slot]["container"] = None
                self._slots[slot]["generation"] = None
                self._write_lease()

    def _control_dir(self, slot=None):
        base = self.analysis / "control"
        base.mkdir(exist_ok=True)
        if slot is None:
            return base
        worker_dir = base / f"worker-{slot}"
        worker_dir.mkdir(exist_ok=True)
        return worker_dir

    def start(self, slot=None):
        context, analysis = self.context, self.analysis
        generation = uuid.uuid4().hex
        control = self._control_dir(slot)
        worker_config = {key: context[key] for key in ("target", "config", "capabilities", "server_delay_seconds", "terminate_child", "client_source_port", "replay_args")}
        worker_config.update(fingerprint=self.fingerprint, generation=generation, uid=os.getuid(), gid=os.getgid())
        write_json(control / "config.json", worker_config)
        name = "aflnet-seeds-" + uuid.uuid4().hex
        if slot is None:
            self.generation = generation
            self.container = name
            self._write_lease()
        else:
            with self._state_lock:
                self._slots[slot]["generation"] = generation
                self._slots[slot]["container"] = name
                self._write_lease()
        argv = ["docker", "create", "--name", name, "--label", f"org.aflnet.seed-selection-owner={self.owner()}",
                "--pull=never", "--init", "--network=none", "--cap-add=SYS_ADMIN", "--cap-add=NET_ADMIN",
                "--stop-signal=SIGINT", *self.mounts(), "--mount", f"type=bind,src={analysis},dst=/work"]
        if slot is not None:
            argv += ["--mount", f"type=bind,src={control},dst=/work/control"]
        argv += ["--security-opt", "apparmor=unconfined"]
        argv += [context["image_id"], "python3", "/opt/seed-tool/seed_worker.py", "/work/control/config.json"]
        try:
            self.execute(argv, capture=True)
            self.execute(["docker", "start", name], capture=True)
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                ready = control / "ready.json"
                if ready.exists():
                    state = read_json(ready)
                    if state.get("generation") == generation:
                        if state["status"] != "ready":
                            raise BackendUnavailable(state.get("reason", "Worker startup failed"))
                        return
                time.sleep(.05)
            raise BackendUnavailable("Worker startup deadline exceeded; see control/compile.log and docker.log")
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            self.remove_container() if slot is None else self.remove_container(slot)
            raise BackendUnavailable(str(error)) from error

    def _measure_in_slot(self, context, item, role, analysis, fingerprint, slot=None):
        evidence = analysis / "evidence" / item["id"] / role
        measurement_path = evidence / "measurement.json"
        control = self._control_dir(slot)
        if slot is None:
            if self.container is None:
                self.start()
            container_name, generation = self.container, self.generation
        else:
            if self._slots[slot]["container"] is None:
                self.start(slot)
            container_name, generation = self._slots[slot]["container"], self._slots[slot]["generation"]
        job = {"generation": generation, "job_id": uuid.uuid4().hex, "fingerprint": fingerprint,
               "seed_id": item["id"], "sha256": item["sha256"], "role": role,
               "timeout": context["timeout"]}
        write_json(control / "request.json", job)
        bench = context["config"]["bench"]
        deadline = time.monotonic() + bench["startup_timeout_seconds"] + context["timeout"] + 2 * bench["shutdown_timeout_seconds"] + 60
        next_inspect = time.monotonic() + 2
        while time.monotonic() < deadline:
            reply = control / "response.json"
            if reply.exists():
                value = read_json(reply)
                if value.get("job_id") == job["job_id"]:
                    result = value["measurement"]
                    if not result.get("cleanup_complete"):
                        self.remove_container() if slot is None else self.remove_container(slot)
                    return result
            if time.monotonic() >= next_inspect:
                running = self.execute(["docker", "inspect", "--format", "{{.State.Running}}", container_name], capture=True)
                if running.strip() != "true":
                    self.remove_container() if slot is None else self.remove_container(slot)
                    if measurement_path.exists():
                        value = read_json(measurement_path)
                        if value.get("complete") and value.get("fingerprint") == fingerprint:
                            return value
                    return {"kind": "infrastructure_error", "reason": "Worker exited before completing measurement",
                            "feedback_valid": False, "cleanup_complete": False, "bitmap": None, "complete": True}
                next_inspect = time.monotonic() + 2
            time.sleep(.02)
        self.remove_container() if slot is None else self.remove_container(slot)
        return {"kind": "infrastructure_error", "reason": "Worker request deadline exceeded", "feedback_valid": False,
                "cleanup_complete": False, "bitmap": None, "complete": True}

    def measure(self, context, item, role, analysis, fingerprint):
        if self.workers == 1:
            return self._measure_in_slot(context, item, role, analysis, fingerprint, slot=None)
        slot = self._pool.get()
        try:
            return self._measure_in_slot(context, item, role, analysis, fingerprint, slot=slot)
        finally:
            self._pool.put(slot)

    def close(self):
        first_error = None
        try:
            if self.workers == 1:
                self.remove_container()
            else:
                for slot in range(self.workers):
                    try:
                        self.remove_container(slot)
                    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                        if first_error is None:
                            first_error = error
                if first_error is not None:
                    raise first_error
        finally:
            if self.log:
                self.log.close()


class Selection:
    """Journal the same queue admission and calibration transitions as AFLNet."""

    def __init__(self, context, seeds, backend, resume=False, workers=1):
        self.context, self.seeds, self.backend, self.resume, self.workers = context, seeds, backend, resume, workers
        root = context["output_root"]
        self.analysis, self.output = root / "interesting_seed_analysis", root / "unique_interesting_seed"
        self.fingerprint = signature(identity(context, seeds))
        self.size = context["capabilities"]["map_size"]
        self.virgin = bytearray(b"\xff" * self.size)
        self.var_bytes = bytearray(self.size)
        environment = {**context["capabilities"].get("afl_environment", {}), **context["config"]["bench"]["env"]}
        self.fast_cal = "AFL_FAST_CAL" in environment
        self.skip_crashes = "AFL_SKIP_CRASHES" in environment
        self.state = self.active_calibration = None

    def execution_timeout(self, item, role):
        return (self.context["timeout_ms"] if role == "primary" else
                timeout_ms(self.context["timeout_ms"], item["initial"])) / 1000

    def validate_measurement(self, value, item, role):
        if not isinstance(value, dict) or value.get("complete") is not True:
            raise ValueError("Incomplete measurement cannot be committed")
        expected = {"fingerprint": self.fingerprint, "seed_id": item["id"], "role": role,
                    "execution_timeout_seconds": self.execution_timeout(item, role)}
        if any(value.get(k) != v for k, v in expected.items()):
            raise ValueError("Measurement identity/timeout mismatch")
        if value.get("kind") not in {"normal", "timeout", "crash", "infrastructure_error", "startup_error",
                                      "input_error", "replay_error", "invalid_feedback"}:
            raise ValueError("Invalid execution classification")
        if type(value.get("feedback_valid")) is not bool or type(value.get("cleanup_complete")) is not bool:
            raise ValueError("Invalid measurement flags")
        trace = None
        if value.get("bitmap"):
            if value["bitmap"]["path"] != f"evidence/{item['id']}/{role}/bitmap.bin.gz":
                raise ValueError("Measurement refers to another observation's bitmap")
            trace = read_bitmap(self.analysis, value, self.size)
        if value["feedback_valid"] and (not usable(value) or trace is None):
            raise ValueError("Invalid usable measurement")
        return trace

    def begin_row(self, item, measurement, virgin):
        primary, engine = None, None
        if item["initial"]:
            engine = Calibration(True, fast=self.fast_cal)
        else:
            trace = self.validate_measurement(measurement, item, "primary")
            result, changes = has_new_bits(trace, virgin) if usable(measurement) else (None, [])
            decision = "selected" if result else "no_new_feedback" if result == 0 else "unmeasurable"
            primary = {"measurement": measurement, "hnb": result, "new_feedback": changes, "decision": decision}
            if result:
                engine = Calibration(False, trace, result, self.fast_cal)
        row = {"id": item["id"], "primary": primary,
               "calibration": {"observations": [], **engine.summary()} if engine else None,
               "output_included": include_in_output(item, primary), "complete": engine is None}
        return row, engine

    def advance_row(self, item, row, engine, measurement, virgin, var_bytes):
        number = len(row["calibration"]["observations"]) + 1
        trace = self.validate_measurement(measurement, item, f"calibration-{number}")
        kind = measurement["kind"] if usable(measurement) else (
            measurement["kind"] if measurement["kind"] != "normal" else "invalid_feedback")
        event = engine.observe(trace, kind, virgin, var_bytes)
        observations = [*row["calibration"]["observations"], {"measurement": measurement, **event}]
        row["calibration"] = {"observations": observations, **engine.summary()}
        row["complete"] = engine.done

    def initial_action(self, row):
        if not row["complete"]:
            return "pending"
        fault = row["calibration"]["fault"]
        if fault in {"normal", "no_new_bits"}:
            return "accept"
        if fault == "timeout":
            return "skip" if self.context["skip_initial_timeouts"] else "fatal"
        if fault == "crash":
            return "skip" if self.skip_crashes else "fatal"
        return "fatal" if fault == "no_instrumentation" else "unavailable"

    def initialize(self):
        if self.resume:
            try:
                state = read_json(self.analysis / "checkpoint.json")
                if state["rule_version"] != RULE_VERSION or state["fingerprint"] != self.fingerprint:
                    raise ValueError("Input, image, configuration, tool code or rules changed; incompatible checkpoints cannot resume")
                rows = state["rows"]
                if not isinstance(rows, list) or len(rows) > len(self.seeds):
                    raise ValueError("Invalid checkpoint rows")
                journal = self.analysis / "checkpoint.jsonl"
                if journal.exists():
                    if journal.is_symlink():
                        raise ValueError("Checkpoint journal must not be a symlink")
                    for raw_line in journal.read_text().splitlines():
                        if not raw_line.strip():
                            continue
                        entry = json.loads(raw_line)
                        idx, entry_row = entry["index"], entry["row"]
                        if not isinstance(idx, int) or idx < 0 or idx > len(rows) or idx >= len(self.seeds):
                            raise ValueError("Invalid checkpoint journal index")
                        if idx == len(rows):
                            rows.append(entry_row)
                        else:
                            rows[idx] = entry_row
                virgin, variable, engine = bytearray(self.virgin), bytearray(self.var_bytes), None
                for index, row in enumerate(rows):
                    item = self.seeds[index]
                    if row["id"] != item["id"] or (index < len(rows) - 1 and not row["complete"]):
                        raise ValueError("Checkpoint order mismatch")
                    primary = row["primary"]["measurement"] if row["primary"] else None
                    expected, engine = self.begin_row(item, primary, virgin)
                    if row["calibration"] is not None:
                        for observation in row["calibration"]["observations"]:
                            if engine is None:
                                raise ValueError("Rejected candidate must not be calibrated")
                            self.advance_row(item, expected, engine, observation["measurement"], virgin, variable)
                    if row != expected:
                        raise ValueError("Checkpoint decision/calibration does not match its evidence")
                    if item["initial"] and self.initial_action(row) == "fatal" and index != len(rows) - 1:
                        raise ValueError("Checkpoint continued after fatal dry run")
                self.virgin, self.var_bytes, self.state, self.active_calibration = virgin, variable, state, engine
                if self.output.is_symlink():
                    raise ValueError("Selected output must not be a symlink")
                self.output.mkdir(exist_ok=True)
                self.reconcile()
            except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
                raise SelectionBlocked(f"Cannot resume: {error}") from error
        else:
            try:
                self.output.mkdir()
            except OSError as error:
                raise SelectionBlocked(f"Cannot reserve seed output: {error}") from error
            self.state = {"rule_version": RULE_VERSION, "fingerprint": self.fingerprint,
                          "started_at": now(), "status": "RUNNING", "rows": []}
        self.state["status"] = "RUNNING"
        self.state.pop("reason", None)
        self.save()
        self.report()

    def snapshot(self, item):
        if item["error"]:
            raise ValueError(item["error"])
        data = bounded_seed(self.context["run"] / "catalog/sequences" / item["paths"][0])
        if sha(data) != item["sha256"]:
            raise ValueError("Input changed after analysis snapshot")
        directory = self.analysis / "inputs"
        directory.mkdir(exist_ok=True)
        path = directory / (item["id"] + ".raw")
        path.write_bytes(data)
        return path

    def copy_selected(self, item, snapshot):
        data = snapshot.read_bytes()
        if sha(data) != item["sha256"]:
            raise ValueError("Frozen seed checksum mismatch")
        destination = self.output / (item["sha256"] + ".raw")
        temporary = destination.with_suffix(".tmp")
        temporary.write_bytes(data)
        temporary.replace(destination)

    def reconcile(self):
        expected = {self.seeds[index]["sha256"]: self.seeds[index] for index, row in enumerate(self.state["rows"])
                    if row["output_included"]}
        for path in self.output.iterdir():
            if path.is_symlink() or not path.is_file() or path.suffix not in {".raw", ".tmp"} or not SHA.fullmatch(path.stem):
                raise SelectionBlocked(f"Unexpected selected output: {path.name}")
        for path in self.output.iterdir():
            if path.suffix == ".tmp" or path.stem not in expected:
                path.unlink()
        for key, item in expected.items():
            path = self.output / (key + ".raw")
            if not path.exists() or sha(path.read_bytes()) != key:
                self.copy_selected(item, self.snapshot(item))

    def measure(self, item, role, input_error=None):
        directory = self.analysis / "evidence" / item["id"] / role
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / "measurement.json"
        if path.exists():
            cached = read_json(path)
            if not isinstance(cached, dict):
                raise ValueError("Invalid cached measurement object")
            if cached.get("complete"):
                self.validate_measurement(cached, item, role)
                return cached
        if input_error:
            value = {"kind": "input_error", "reason": input_error, "feedback_valid": False,
                     "cleanup_complete": True, "complete": True, "bitmap": None}
        else:
            try:
                context = {**self.context, "timeout": self.execution_timeout(item, role)}
                value = self.backend.measure(context, item, role, self.analysis, self.fingerprint)
            except BackendUnavailable:
                raise
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                value = {"kind": "infrastructure_error", "reason": str(error), "feedback_valid": False,
                         "cleanup_complete": False, "complete": True, "bitmap": None}
        if not isinstance(value, dict):
            raise ValueError("Backend returned an invalid measurement object")
        value.setdefault("fingerprint", self.fingerprint)
        value.setdefault("seed_id", item["id"])
        value.setdefault("role", role)
        value.setdefault("execution_timeout_seconds", self.execution_timeout(item, role))
        self.validate_measurement(value, item, role)
        write_json(path, value)
        return value

    def append_journal(self, index, row):
        journal = self.analysis / "checkpoint.jsonl"
        with journal.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps({"index": index, "row": row}, separators=(",", ":")) + "\n")
            stream.flush()

    def save(self):
        # Compact full state into checkpoint.json and clear the incremental journal.
        destination = self.analysis / "checkpoint.json"
        temporary = destination.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(self.state, separators=(",", ":")) + "\n")
        temporary.replace(destination)
        (self.analysis / "checkpoint.jsonl").unlink(missing_ok=True)

    def report(self):
        rows = self.state["rows"]
        primaries = [r["primary"] for r in rows if r["primary"]]
        calibrations = [r["calibration"] for r in rows if r["calibration"] is not None]
        observations = [o for c in calibrations for o in c["observations"]]
        baseline = [r for s, r in zip(self.seeds, rows) if s["initial"]]
        initial_count = sum(s["initial"] for s in self.seeds)
        complete_baseline = bool(initial_count) and len(baseline) == initial_count and all(
            self.initial_action(r) == "accept" for r in baseline)
        primary_failures = sum(not usable(p["measurement"]) for p in primaries)
        calibration_failures = sum(c["complete"] and c["fault"] not in {"normal", "no_new_bits"} for c in calibrations)
        report = {"rule_version": RULE_VERSION, "criterion": "AFLNet normal queue admission and calibrate_case",
            "fingerprint": self.fingerprint, "status": self.state["status"], "reason": self.state.get("reason"),
            "run": str(self.context["run"]), "target": self.context["target"], "image_id": self.context["image_id"],
            "original_image_id": self.context["original_image_id"], "image_source": self.context["image_source"],
            "fallback_image": self.context["fallback_image"] if self.context["image_source"] == "fallback" else None,
            "image_context_sha256": self.context["capabilities"].get("context_sha256"),
            "image_binary_sha256": self.context["capabilities"].get("binary_sha256"),
            "started_at": self.state["started_at"], "updated_at": now(), "map_size": self.size,
            "timeout_seconds": self.context["timeout"], "fast_cal": self.fast_cal,
            "candidate_calibration_timeout_seconds": timeout_ms(self.context["timeout_ms"], False) / 1000,
            "skip_initial_timeouts": self.context["skip_initial_timeouts"], "skip_initial_crashes": self.skip_crashes,
            "replay_args": self.context["replay_args"], "client_source_port": self.context["client_source_port"],
            "total": len(self.seeds), "primary_completed": len(primaries),
            "completed": sum(r["complete"] for r in rows),
            "selected": sum(p["decision"] == "selected" for p in primaries),
            "output_policy": "initial_and_interesting", "output_rule_version": RULE_VERSION,
            "initial_copied": sum(s["initial"] and r["output_included"] for s, r in zip(self.seeds, rows)),
            "output_total": sum(r["output_included"] for r in rows),
            "primary_failures": primary_failures, "calibration_failures": calibration_failures,
            "calibration_completed": sum(c["complete"] for c in calibrations),
            "calibration_executions": len(observations),
            "primary_execution_kinds": dict(Counter(p["measurement"]["kind"] for p in primaries)),
            "calibration_execution_kinds": dict(Counter(o["measurement"]["kind"] for o in observations)),
            "variable_seeds": sum(c["variable"] for c in calibrations),
            "variable_positions": sum(bool(v) for v in self.var_bytes),
            "baseline_complete": complete_baseline, "initial_seeds": initial_count,
            "initial_actions": [self.initial_action(r) for r in baseline],
            "selection_reasons": dict(Counter(str(p["hnb"]) for p in primaries if p["decision"] == "selected")),
            "order_degraded": sum(s["order_degraded"] for s in self.seeds),
            "observed_positions": sum(v != 255 for v in self.virgin),
            "observed_count_classes": sum(8 - v.bit_count() for v in self.virgin),
            "virgin_sha256": sha(self.virgin), "var_bytes_sha256": sha(self.var_bytes),
            "seeds": [{**self.seeds[index], **row} for index, row in enumerate(rows)]}
        report["complete"] = report["completed"] == report["total"]
        if not complete_baseline:
            report["baseline_note"] = "Initial calibration is incomplete; available feedback is retained."
        if self.state.get("cleanup_error"):
            report["cleanup_error"] = self.state["cleanup_error"]
        write_json(self.analysis / "report.json", report)
        return report

    def run(self):
        self.initialize()
        code = 1
        progress_shown = False
        pool = ThreadPoolExecutor(max_workers=self.workers) if self.workers > 1 else None
        prefetch = {}
        next_submit = 0
        current_snapshot = None

        def fill_prefetch(current_index):
            nonlocal next_submit
            if pool is None:
                return
            if next_submit < current_index:
                next_submit = current_index
            while len(prefetch) < self.workers and next_submit < len(self.seeds):
                candidate = self.seeds[next_submit]
                if candidate["initial"]:
                    break
                cand_error, cand_snapshot = None, None
                try:
                    cand_snapshot = self.snapshot(candidate)
                except (OSError, ValueError) as error:
                    cand_error = str(error)
                future = pool.submit(self.measure, candidate, "primary", cand_error)
                prefetch[next_submit] = (future, cand_snapshot, cand_error)
                next_submit += 1

        try:
            self.backend.recover(self.context, self.analysis, self.fingerprint)
            self.state.pop("cleanup_error", None)
            selected_count = sum(1 for r in self.state["rows"] if r["primary"] and r["primary"]["decision"] == "selected")
            output_total = sum(1 for r in self.state["rows"] if r["output_included"])
            while True:
                rows = self.state["rows"]
                # Check even a resumed, already-completed initial calibration.
                for item, row in zip(self.seeds, rows):
                    if item["initial"] and self.initial_action(row) == "fatal":
                        raise RuntimeError(f"Fatal AFLNet initial calibration: {row['calibration']['fault']}")
                initials = [r for s, r in zip(self.seeds, rows) if s["initial"]]
                if initials and len(initials) == sum(s["initial"] for s in self.seeds) and all(
                        self.initial_action(r) == "skip" for r in initials):
                    raise RuntimeError("All initial seeds were skipped by AFLNet dry-run policy")
                index = len(rows) - 1 if rows and not rows[-1]["complete"] else len(rows)
                if index == len(self.seeds):
                    break
                item = self.seeds[index]
                if index == len(rows) and not item["initial"]:
                    fill_prefetch(index)
                if index in prefetch:
                    future, snapshot, input_error = prefetch.pop(index)
                    current_snapshot = snapshot
                    measurement = future.result()
                    fill_prefetch(index + 1)
                else:
                    input_error, snapshot = None, None
                    try:
                        snapshot = self.snapshot(item)
                    except (OSError, ValueError) as error:
                        input_error = str(error)
                    current_snapshot = snapshot
                    measurement = None if (item["initial"] or index < len(rows)) else self.measure(item, "primary", input_error)
                if index == len(rows):
                    virgin = bytearray(self.virgin)
                    row, engine = self.begin_row(item, measurement, virgin)
                    if row["output_included"]:
                        if snapshot is None:
                            raise ValueError("Output seed bytes are unavailable")
                        self.copy_selected(item, snapshot)
                    updated = {**self.state, "rows": [*rows, row]}
                    self.state, self.virgin, self.active_calibration = updated, virgin, engine
                    self.append_journal(index, row)
                    if row["primary"] and row["primary"]["decision"] == "selected":
                        selected_count += 1
                    if row["output_included"]:
                        output_total += 1
                while not self.state["rows"][index]["complete"]:
                    engine = copy.deepcopy(self.active_calibration)
                    row = copy.deepcopy(self.state["rows"][index])
                    role = f"calibration-{len(row['calibration']['observations']) + 1}"
                    value = self.measure(item, role, input_error)
                    virgin, variable = bytearray(self.virgin), bytearray(self.var_bytes)
                    self.advance_row(item, row, engine, value, virgin, variable)
                    updated = {**self.state, "rows": [*self.state["rows"][:index], row]}
                    self.state, self.virgin, self.var_bytes, self.active_calibration = updated, virgin, variable, engine
                    self.append_journal(index, row)
                if snapshot is not None:
                    snapshot.unlink(missing_ok=True)
                current_snapshot = None
                if (index + 1) % SNAPSHOT_INTERVAL == 0:
                    self.save()
                    self.report()
                progress_shown = True
                print(f"\r[dedup] {index + 1}/{len(self.seeds)}; selected: {selected_count}; output: {output_total}",
                      end="", flush=True)
            report = self.report()
            code = 1 if report["primary_failures"] or report["calibration_failures"] or not report["baseline_complete"] else 0
            self.state["status"] = "COMPLETE_WITH_ERRORS" if code else "COMPLETE"
        except KeyboardInterrupt:
            code, self.state["status"] = 130, "INTERRUPTED"
        except SelectionBlocked:
            raise
        except BackendUnavailable as error:
            code = 1 if self.state["rows"] else 2
            self.state.update(status="INCOMPLETE", reason=str(error))
        except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
            self.state.update(status="INCOMPLETE", reason=str(error))
        finally:
            if pool is not None:
                pool.shutdown(wait=True, cancel_futures=True)
                for unused_future, leftover_snapshot, unused_error in prefetch.values():
                    if leftover_snapshot is not None:
                        leftover_snapshot.unlink(missing_ok=True)
            if current_snapshot is not None:
                current_snapshot.unlink(missing_ok=True)
            if progress_shown:
                print(flush=True)
            try:
                self.backend.close()
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                self.state["cleanup_error"] = str(error)
                if code != 130:
                    code, self.state["status"] = 1, "INCOMPLETE"
            self.save()
            self.report()
        return code


def run(directory, resume=False, output_root=None, backend=None, tag="latest", workers=1):
    if isinstance(workers, bool) or not isinstance(workers, int) or workers < 1:
        raise SelectionBlocked("--workers must be a positive integer")
    context = load_context(directory, output_root, tag)
    try:
        seeds = scan_seeds(context)
    except OSError as error:
        raise SelectionBlocked(f"Cannot scan sequences: {error}") from error
    if not seeds:
        raise SelectionBlocked("No sequences or manifest records to analyze")
    analysis = context["output_root"] / "interesting_seed_analysis"
    output = context["output_root"] / "unique_interesting_seed"
    if analysis.is_symlink() or output.is_symlink():
        raise SelectionBlocked("Output directories must not be symlinks")
    if not resume and (analysis.exists() or output.exists()):
        raise SelectionBlocked("Output already exists; use --resume or a new --output")
    if resume and not analysis.is_dir():
        raise SelectionBlocked("No analysis checkpoint to resume")
    backend = DockerBackend(workers=workers) if backend is None else backend
    context["capabilities"] = backend.preflight(context)
    selection = Selection(context, seeds, backend, resume, workers=workers)
    try:
        context["output_root"].mkdir(parents=True, exist_ok=True)
        analysis.mkdir(exist_ok=resume)
        lock = (analysis / ".lock").open("a")
    except OSError as error:
        raise SelectionBlocked(str(error)) from error
    with lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise SelectionBlocked("Another selection process owns this output") from error
        return selection.run()
