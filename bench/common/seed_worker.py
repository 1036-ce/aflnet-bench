"""Image-side, serial AFL feedback worker; mounted read-only into original images."""

import ctypes
import gzip
import hashlib
import json
import os
import platform
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time

if __package__:
    from .seed_feedback import classify_counts, semantics_sha256
else:
    from seed_feedback import classify_counts, semantics_sha256


def sha(data):
    return hashlib.sha256(data).hexdigest()


def atomic_bytes(path, data):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_bytes(data)
    temporary.replace(path)


def write_json(path, data):
    atomic_bytes(path, (json.dumps(data, sort_keys=True) + "\n").encode())


class SharedBitmap:
    def __init__(self, size):
        self.size, self.identifier, self.address = size, None, None
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.shmget.argtypes = [ctypes.c_int, ctypes.c_size_t, ctypes.c_int]
        self.libc.shmat.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
        self.libc.shmat.restype = ctypes.c_void_p
        self.libc.shmdt.argtypes = [ctypes.c_void_p]
        self.identifier = self.libc.shmget(0, size, 0o1000 | 0o2000 | 0o600)
        if self.identifier < 0:
            raise OSError(ctypes.get_errno(), "shmget")
        self.address = self.libc.shmat(self.identifier, None, 0)
        if self.address == ctypes.c_void_p(-1).value:
            self.libc.shmctl(self.identifier, 0, None)
            raise OSError(ctypes.get_errno(), "shmat")

    def clear(self):
        ctypes.memset(self.address, 0, self.size)

    def read(self):
        return ctypes.string_at(self.address, self.size)

    def close(self):
        if self.address is not None:
            self.libc.shmdt(self.address)
            self.address = None
        if self.identifier is not None:
            self.libc.shmctl(self.identifier, 0, None)  # IPC_RMID
            self.identifier = None


def execution_kind(returncode, timed_out=False, uses_asan=False):
    if timed_out:
        return "timeout"
    if returncode is None:
        return "infrastructure_error"
    if returncode < 0:
        return "normal" if returncode == -signal.SIGTERM else "crash"
    if uses_asan and returncode == 86:
        return "crash"
    return "normal"


def inventory():
    result = {}
    for path in Path("/proc").iterdir():
        if not path.name.isdecimal():
            continue
        try:
            fields = (path / "stat").read_text().rsplit(")", 1)[1].split()
            if fields[0] not in "ZX":
                result[int(path.name)] = fields[19]
        except (OSError, IndexError):
            pass
    return result


def new_processes(baseline):
    return {pid: identity for pid, identity in inventory().items() if baseline.get(pid) != identity}


def signal_processes(processes, number):
    current = inventory()
    for pid, identity in processes.items():
        if current.get(pid) == identity:
            try:
                os.kill(pid, number)
            except ProcessLookupError:
                pass


def cleanup(baseline, grace):
    """This worker owns every process outside its idle container inventory."""
    processes = new_processes(baseline)
    signal_processes(processes, signal.SIGTERM)
    deadline = time.monotonic() + grace
    while new_processes(baseline) and time.monotonic() < deadline:
        time.sleep(.02)
    remaining = new_processes(baseline)
    forced = bool(remaining)
    signal_processes(remaining, signal.SIGKILL)
    deadline = time.monotonic() + 3
    while new_processes(baseline) and time.monotonic() < deadline:
        signal_processes(new_processes(baseline), signal.SIGKILL)
        time.sleep(.02)
    return not new_processes(baseline), forced


def restore_ownership(directory, uid, gid):
    for path in [directory, *directory.rglob("*")]:
        os.chown(path, uid, gid, follow_symlinks=False)


def isolate_target_mounts():
    """Keep the worker writable, but protect its journal and image from targets."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(0x00020000) != 0:  # CLONE_NEWNS; retain private network/IPC.
        raise OSError(ctypes.get_errno(), "unshare target mounts")
    for path in (b"/", b"/work"):
        if libc.mount(None, path, None, 4096 | 32 | 1, None) != 0:  # bind remount read-only
            raise OSError(ctypes.get_errno(), "protect target filesystem")


def probe():
    from bench.common import adapter, replay
    from bench.common.config import load
    metadata = json.loads(Path("/opt/aflnet-metadata/build.json").read_text())
    product = metadata["target_builds"]["variants"]["fuzz"]["binary"]
    target = metadata["target_builds"].get("target")
    if target is None and product == load("live555")["bench"]["target"]:
        target = "live555"
    if not target or not callable(adapter.prepare) or not callable(replay.listening):
        raise ValueError("Image lacks compatible target adapters")
    data = Path(product).read_bytes()
    if b"__AFL_SHM_ID" not in data:
        raise ValueError("Original fuzz binary has no AFL instrumentation")
    source = Path("/opt/aflnet")
    power = int(re.search(r"^#define\s+MAP_SIZE_POW2\s+(\d+)", (source / "config.h").read_text(), re.M)[1])
    if not 8 <= power <= 24:
        raise ValueError("Unsupported AFL bitmap size")
    compiler = shutil.which("gcc-13") or shutil.which("gcc")
    if not compiler or not (source / "aflnet.o").is_file() or not (source / "aflnet-replay.c").is_file():
        raise ValueError("Image lacks original replay objects or a C compiler")
    return {"target": target, "context_sha256": metadata["context_sha256"],
            "binary": product, "binary_sha256": sha(data), "map_size": 1 << power,
            "build_binary_sha256": metadata["target_builds"]["variants"]["fuzz"]["sha256"],
            "semantics_sha256": semantics_sha256((source / "afl-fuzz.c").read_text(),
                (source / "config.h").read_text(), (source / "hash.h").read_text()),
            "hash_arch": platform.machine() + "-" + sys.byteorder,
            "afl_environment": {k: os.environ[k] for k in ("AFL_FAST_CAL", "AFL_SKIP_CRASHES") if k in os.environ},
            "compiler": compiler, "uses_asan": b"__asan_init" in data or b"__msan_init" in data}


class Failure(RuntimeError):
    def __init__(self, kind, reason, phase):
        super().__init__(reason)
        self.kind, self.phase = kind, phase


class Worker:
    def __init__(self, config, work=Path("/work")):
        self.config, self.work = config, work
        self.settings = config["config"]["bench"]
        self.target = config["target"]
        self.adapted = self.target != "live555"
        self.capabilities = probe()
        if self.capabilities != config["capabilities"]:
            raise ValueError("Worker image capabilities changed after preflight")
        self.bitmap = SharedBitmap(self.capabilities["map_size"])
        self.replayer = work / "control/seed-replay"
        try:
            self.compile_replayer()
            subprocess.run(["ip", "link", "set", "lo", "up"], check=True, timeout=10)
            subprocess.run(["mount", "--make-rprivate", "/"], check=True, timeout=10)
            ctypes.CDLL(None).prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER
        except BaseException:
            self.bitmap.close()
            raise

    def compile_replayer(self):
        command = [self.capabilities["compiler"], "-O2", "-w", "-I/opt/aflnet",
                   str(Path(__file__).with_name("seed_replay.c")), "/opt/aflnet/aflnet.o",
                   "-Wl,--wrap=send", "-Wl,--wrap=connect", "-Wl,--wrap=recv",
                   "-o", str(self.replayer), "-ldl", "-lgvc", "-lcgraph", "-lm", "-lcap"]
        with (self.work / "control/compile.log").open("w") as log:
            environment = os.environ.copy()
            # Image PATH exposes AFL's assembler wrapper. This telemetry client
            # must use the system assembler and must not become instrumented.
            environment["PATH"] = "/usr/bin:/bin"
            subprocess.run(command, stdout=log, stderr=log, env=environment, check=True, timeout=60)

    def measure(self, job):
        from bench.common import adapter, replay
        from bench.common.catalog import messages

        if job["fingerprint"] != self.config["fingerprint"]:
            raise ValueError("Request fingerprint mismatch")
        if not re.fullmatch(r"(?:[0-9a-f]{64}|invalid-[0-9a-f]{64})", job["seed_id"]) or not re.fullmatch(
                r"primary|calibration-[1-9][0-9]*", job["role"]):
            raise ValueError("Invalid measurement identity")
        budget = job["timeout"]
        if not isinstance(budget, (int, float)) or not 0 < budget < float("inf"):
            raise ValueError("Invalid observation timeout")
        directory = self.work / "evidence" / job["seed_id"] / job["role"]
        directory.mkdir(parents=True, exist_ok=True)
        result = {"fingerprint": job["fingerprint"], "seed_id": job["seed_id"], "role": job["role"],
                  "kind": "infrastructure_error", "feedback_valid": False,
                  "cleanup_complete": False, "complete": False, "bitmap": None,
                  "worker_generation": self.config["generation"], "worker_pid": os.getpid()}
        result["execution_timeout_seconds"] = budget
        baseline = inventory()
        mounts, sidecars, server, client = [], [], None, None
        started = time.monotonic()
        runtime = directory / "runtime"
        if runtime.exists():
            shutil.rmtree(runtime)
        runtime.mkdir()
        (directory / "bitmap.bin.gz").unlink(missing_ok=True)
        self.bitmap.clear()
        interrupted = False
        try:
            sample = self.work / "inputs" / (job["seed_id"] + ".raw")
            data = sample.read_bytes()
            if len(data) > 16 * 1024 * 1024 or sha(data) != job["sha256"]:
                raise Failure("input_error", "Frozen seed checksum/size mismatch", "input")
            sequence = messages(data)
            result["messages_total"] = len(sequence)
            root = Path("/opt/aflnet/bench") / self.target
            for asset in (root / "assets").iterdir():
                if asset.is_file():
                    (runtime / asset.name).symlink_to(asset)
            state = runtime / "state"
            state.mkdir()
            for name in ("run", "tmp"):
                (state / name).mkdir()
            (state / "tmp").chmod(0o1777)
            adapter.STATE.mkdir(exist_ok=True)
            for source, destination in ((state, adapter.STATE), (state / "run", "/run"), (state / "tmp", "/tmp")):
                subprocess.run(["mount", "--bind", str(source), str(destination)], check=True, timeout=10)
                mounts.append(str(destination))
            if self.adapted:
                adapter.prepare(self.target, "fuzz")
                sidecars = adapter.start_sidecars(self.target, "fuzz")
            variables = {"run_dir": str(runtime), "input_dir": str(self.work / "inputs")}
            argv = [self.settings["target"], *[v.format(**variables) for v in self.settings["target_args"]]]
            env = os.environ.copy()
            env.update(self.settings["env"])
            env["__AFL_SHM_ID"] = str(self.bitmap.identifier)
            env["AFLNET_BENCH_VARIANT"] = "fuzz"
            env.setdefault("ASAN_OPTIONS", "abort_on_error=1:detect_leaks=0:symbolize=0:allocator_may_return_null=1")
            env.setdefault("MSAN_OPTIONS", "exit_code=86:symbolize=0:msan_track_origins=0")
            result["feedback_zero_before_exec"] = not any(self.bitmap.read())
            if not result["feedback_zero_before_exec"]:
                raise Failure("infrastructure_error", "Feedback was contaminated before execution", "reset")
            replay_args = self.config["replay_args"]
            transport = "udp" if replay_args[0] in {"DNS", "DTLS12", "SIP"} else "tcp"
            with (directory / "server.log").open("wb") as log:
                server = subprocess.Popen(argv, cwd=runtime, env=env, stdout=log, stderr=log,
                                          start_new_session=True, restore_signals=False,
                                          preexec_fn=isolate_target_mounts)
            result["target_filesystem_protected"] = True
            result["target_pid"] = server.pid
            server_started = time.monotonic()
            deadline = server_started + self.settings["startup_timeout_seconds"]
            while not replay.listening(os.getpid(), int(replay_args[1]), transport):
                if time.monotonic() >= server_started + budget:
                    raise Failure("timeout", "Execution budget exceeded before readiness", "startup")
                if server.poll() is not None:
                    kind = execution_kind(server.returncode, uses_asan=self.capabilities["uses_asan"])
                    raise Failure(kind if kind == "crash" else "startup_error", "Target exited before listening", "startup")
                if time.monotonic() >= deadline:
                    raise Failure("startup_error", "Target did not become ready", "startup")
                if any(p.poll() is not None for p in sidecars):
                    raise Failure("infrastructure_error", "Required sidecar exited", "startup")
                time.sleep(.01)
            delay = max(0, server_started + self.config["server_delay_seconds"] - time.monotonic())
            if delay:
                remaining = server_started + budget - time.monotonic()
                if delay >= remaining:
                    time.sleep(max(0, remaining))
                    raise Failure("timeout", "Execution budget exceeded during server delay", "startup")
                time.sleep(delay)
            result["startup_seconds"] = time.monotonic() - server_started
            client_env = os.environ.copy()
            client_env["AFLNET_SEED_TELEMETRY"] = str(directory / "telemetry.json")
            client_env["AFLNET_SEED_SOURCE_PORT"] = str(self.config["client_source_port"])
            deadline = server_started + budget
            with (directory / "replay.log").open("wb") as log:
                client = subprocess.Popen([str(self.replayer), str(sample), *replay_args], cwd=runtime,
                                          env=client_env, stdout=log, stderr=log, start_new_session=True)
            while client.poll() is None:
                if time.monotonic() >= deadline:
                    raise Failure("timeout", "Execution budget exceeded", "replay")
                if server.poll() is not None and execution_kind(server.returncode,
                        uses_asan=self.capabilities["uses_asan"]) == "crash":
                    raise Failure("crash", "Target crashed during replay", "replay")
                time.sleep(.005)
            result["replayer_exit_code"] = client.returncode
            if server.poll() is not None and execution_kind(server.returncode,
                    uses_asan=self.capabilities["uses_asan"]) == "crash":
                raise Failure("crash", "Target crashed during replay", "replay")
            if client.returncode != 0:
                raise Failure("replay_error", "Replay process failed", "replay")
            telemetry = json.loads((directory / "telemetry.json").read_text())
            result["interaction"] = telemetry
            if not telemetry["connected"]:
                raise Failure("replay_error", "Connection was not established", "replay")
            result["interaction"]["outcome"] = "early_end" if (telemetry["send_error"] or
                telemetry["messages_sent"] + telemetry["zero_length_messages"] < len(sequence)) else (
                "peer_closed" if telemetry["receive_eof"] else "receive_error" if telemetry["receive_error"] else "replayed")
            result["response_codes"] = replay.response_codes((directory / "replay.log").read_bytes())
            if self.config["terminate_child"] and server.poll() is None:
                server.send_signal(signal.SIGTERM)
            while server.poll() is None:
                if time.monotonic() >= deadline:
                    raise Failure("timeout", "Target did not terminate", "shutdown")
                time.sleep(.01)
            result["kind"] = execution_kind(server.returncode, uses_asan=self.capabilities["uses_asan"])
            if any(p.poll() is not None for p in sidecars):
                raise Failure("infrastructure_error", "Required sidecar exited unexpectedly", "replay")
        except Failure as error:
            result.update(kind=error.kind, reason=str(error), phase=error.phase)
        except KeyboardInterrupt:
            interrupted = True
            result.update(kind="interrupted", reason="Worker interrupted")
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as error:
            result.update(kind="infrastructure_error", reason=str(error))
        finally:
            if server is not None:
                result["target_execution_kind"] = execution_kind(server.poll(), result["kind"] == "timeout", self.capabilities["uses_asan"])
            complete, forced = cleanup(baseline, self.settings["shutdown_timeout_seconds"])
            result["forced_cleanup"] = forced
            for process in [server, client, *sidecars]:
                if process is not None:
                    try:
                        process.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        complete = False
            if server is not None:
                result["server_exit_code"] = server.returncode
            telemetry_path = directory / "telemetry.json"
            if "interaction" not in result and telemetry_path.is_file():
                try:
                    result["interaction"] = json.loads(telemetry_path.read_text())
                except (OSError, ValueError):
                    pass
            if not complete or forced:
                result.update(kind="infrastructure_error", reason="Cleanup required force or left live processes")
            if self.adapted:
                state = runtime / "state"
                if (state / "infrastructure-error").exists():
                    result.update(kind="infrastructure_error", reason="Target adapter reported infrastructure failure")
                for name in ("avahi.log", "dbus.log", "reset-error.log", "infrastructure-error"):
                    path = state / name
                    if path.is_file():
                        shutil.copyfile(path, directory / ("adapter-" + name))
            for destination in reversed(mounts):
                try:
                    subprocess.run(["umount", destination], check=True, timeout=10,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                except (OSError, subprocess.SubprocessError):
                    complete = False
                    result.update(kind="infrastructure_error", reason="Private mount cleanup failed")
            result["cleanup_complete"] = complete and not forced
            raw = self.bitmap.read()
            if any(raw) or result["kind"] == "normal":
                classified = classify_counts(raw)
                bitmap_path = directory / "bitmap.bin.gz"
                atomic_bytes(bitmap_path, gzip.compress(classified, mtime=0))
                result["bitmap"] = {"path": str(bitmap_path.relative_to(self.work)), "sha256": sha(classified),
                                    "size": len(classified), "nonzero_positions": sum(bool(n) for n in classified)}
            result["feedback_valid"] = result["kind"] == "normal" and result["bitmap"] is not None and result["cleanup_complete"]
            result["complete"] = not interrupted
            result["elapsed_seconds"] = time.monotonic() - started
            restore_ownership(directory, self.config["uid"], self.config["gid"])
            if complete:
                shutil.rmtree(runtime)
            write_json(directory / "measurement.json", result)
            restore_ownership(directory, self.config["uid"], self.config["gid"])
            while True:
                try:
                    if os.waitpid(-1, os.WNOHANG)[0] == 0:
                        break
                except ChildProcessError:
                    break
        if interrupted:
            raise KeyboardInterrupt
        return result


def serve(config_path):
    config = json.loads(Path(config_path).read_text())
    work, worker = Path("/work"), None
    try:
        worker = Worker(config, work)
        for name in ("compile.log", "seed-replay"):
            os.chown(work / "control" / name, config["uid"], config["gid"])
        write_json(work / "control/ready.json", {"generation": config["generation"], "status": "ready"})
        os.chown(work / "control/ready.json", config["uid"], config["gid"])
        previous = None
        while True:
            path = work / "control/request.json"
            if path.is_file():
                job = json.loads(path.read_text())
                if job.get("generation") == config["generation"] and job.get("job_id") != previous:
                    result = worker.measure(job)
                    write_json(work / "control/response.json", {"job_id": job["job_id"], "measurement": result})
                    os.chown(work / "control/response.json", config["uid"], config["gid"])
                    previous = job["job_id"]
                    if not result["cleanup_complete"]:
                        return 1
            time.sleep(.02)
    except KeyboardInterrupt:
        return 130
    except Exception as error:
        write_json(work / "control/ready.json", {"generation": config["generation"], "status": "failed", "reason": str(error)})
        os.chown(work / "control/ready.json", config["uid"], config["gid"])
        return 1
    finally:
        if worker is not None:
            worker.bitmap.close()


if __name__ == "__main__":
    if sys.argv[1:] == ["--probe"]:
        print(json.dumps(probe(), sort_keys=True))
    else:
        raise SystemExit(serve(sys.argv[1]))
