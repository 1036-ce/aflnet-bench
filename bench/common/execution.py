"""Host-side orchestration for an existing immutable target image."""

import copy
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

from .config import ROOT, image_name, load, validate
from .images import Blocked, command
from .state import write_json


class Progress:
    """Render stage snapshots without using host startup time as fuzzing progress."""

    def __init__(self, duration, stream=None):
        self.duration = duration
        self.stream = sys.stdout if stream is None else stream
        self.phase = None
        self.line = ""

    @staticmethod
    def percent(completed, total):
        if any(isinstance(value, bool) or not isinstance(value, (int, float))
               for value in (completed, total)):
            return None
        try:
            if not math.isfinite(completed) or not math.isfinite(total) or total <= 0:
                return None
            return min(1, max(0, completed / total)) * 100
        except OverflowError:
            return None

    def update(self, state):
        if not isinstance(state, dict) or not isinstance(state.get("phase"), str) or not state["phase"]:
            return
        phase = state["phase"]
        detail = None
        if phase == "fuzzing":
            seconds = state.get("seconds")
            percentage = self.percent(seconds, self.duration)
            if percentage is not None:
                remaining = math.ceil(self.duration - min(self.duration, max(0, seconds)))
                hours, remaining = divmod(remaining, 3600)
                minutes, seconds = divmod(remaining, 60)
                detail = f"{percentage:.1f}% ETA {hours:02d}:{minutes:02d}:{seconds:02d}"
        elif phase == "coverage":
            replayed, total = state.get("replayed"), state.get("total")
            if type(replayed) is int and type(total) is int and 0 <= replayed <= total:
                detail = f"{replayed}/{total}"
        elif phase == "startup":
            started, total = state.get("started_instances"), state.get("instances")
            if type(started) is int and type(total) is int and 0 <= started <= total and total > 0:
                detail = f"{started}/{total}"
        if phase == self.phase and detail is None:
            return
        line = f"[bench] {phase}"
        if detail is not None:
            line += f" {detail}"
        if phase != self.phase:
            self.finish()
            self.phase = phase
        if line != self.line:
            print("\r" + line + " " * max(0, len(self.line) - len(line)),
                  end="", file=self.stream, flush=True)
            self.line = line

    def read(self, path):
        try:
            state = json.loads(path.read_text())
        except (OSError, ValueError):
            return
        self.update(state)

    def finish(self):
        if self.line:
            print(file=self.stream, flush=True)
        self.phase, self.line = None, ""


def new_output(root, target, requested):
    path = Path(requested).resolve() if requested else root / "target/bench" / target / datetime.now().strftime("%Y-%m-%d-%H-%M-%S-%f")
    if path.exists():
        raise ValueError(f"Output directory already exists: {path}")
    path.mkdir(parents=True)
    return path


def run(target, duration, tag="latest", instances=None, output=None, root=ROOT):
    config = copy.deepcopy(load(target, root))
    config["bench"]["instances"] = config["bench"]["instances"] if instances is None else instances
    validate(config)
    image = image_name(target, tag)
    if shutil.which("docker") is None:
        raise Blocked("Docker CLI is not installed")
    output = new_output(root, target, output)
    result = {"task": "bench", "status": "FAIL", "image": image, "output": str(output),
              "started_at": datetime.now(timezone.utc).isoformat(), "config": config,
              "duration_seconds": duration, "instances": config["bench"]["instances"],
              "host_runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    request = {"target": target, "duration": duration, "instances": config["bench"]["instances"],
               "config": config, "uid": os.getuid(), "gid": os.getgid()}
    write_json(output / "request.json", request)
    write_json(output / "result.json", result)
    container_id, attach = None, None
    progress = Progress(duration)
    print(f"[bench] {image}; results: {output}", flush=True)
    try:
        with (output / "docker.log").open("w") as log:
            try:
                command(["docker", "info", "--format", "{{.ServerVersion}}"], log, capture=True, timeout=30)
                existing = command(["docker", "image", "ls", "--quiet", "--no-trunc", "--filter", f"reference={image}"],
                                   log, capture=True, timeout=30).strip()
            except (OSError, subprocess.SubprocessError) as error:
                raise Blocked("Docker daemon is unavailable; see docker.log") from error
            if not existing:
                raise Blocked(f"Image {image} does not exist; run rebuild {target} --tag {tag}")
            inspect = json.loads(command(["docker", "image", "inspect", image], log, capture=True, timeout=30))[0]
            image_id = result["image_id"] = inspect["Id"]
            probe = ("import json; from pathlib import Path; from bench.common.container import API; "
                     "print(json.dumps({'api':API, 'metadata':json.loads(Path('/opt/aflnet-metadata/build.json').read_text())}))")
            try:
                metadata = json.loads(command(["docker", "run", "--rm", "--pull=never", "--network=none", image_id,
                                               "python3", "-c", probe], log, capture=True, timeout=30))
            except subprocess.SubprocessError as error:
                raise Blocked("Image lacks a compatible bench runner; rebuild this tag before bench") from error
            if metadata["api"] != 1:
                raise Blocked("Unsupported image bench runner API; rebuild this tag")
            result["image_metadata"] = metadata["metadata"]
            mount = f"type=bind,src={output},dst=/work"
            argv = ["docker", "create", "--pull=never", "--init", "--network=none",
                    "--cap-add=SYS_ADMIN", "--cap-add=NET_ADMIN", "--stop-signal=SIGINT",
                    "--mount", mount, image_id, "python3", "-m", "bench.common.container", "/work/request.json"]
            if target != "live555":
                # docker-default AppArmor prohibits bind mounts even with SYS_ADMIN.
                # Keep the default seccomp policy; only the mount-capable adapters
                # need this profile setting, never privileged/host namespaces.
                argv[2:2] = ["--security-opt", "apparmor=unconfined"]
            result["create_command"] = argv
            container_id = command(argv, log, capture=True, timeout=30).strip()
            result["container_id"] = container_id
            with (output / "container.log").open("w") as transcript:
                attach = subprocess.Popen(["docker", "start", "--attach", container_id], stdout=transcript,
                                          stderr=transcript, start_new_session=True)
                progress.update({"phase": "starting container"})
                while attach.poll() is None:
                    progress.read(output / "state.json")
                    time.sleep(.5)
                progress.read(output / "state.json")
            state = json.loads(command(["docker", "inspect", "--format", "{{json .State}}", container_id],
                                       log, capture=True, timeout=30))
            result["container_exit_code"] = state["ExitCode"]
            path = output / "container-result.json"
            if not path.is_file():
                raise RuntimeError("Container produced no result; see container.log")
            result["execution"] = json.loads(path.read_text())
            if attach.returncode != 0 or state["ExitCode"] != 0 or result["execution"]["status"] != "PASS":
                raise RuntimeError(result["execution"].get("reason", "Bench container failed"))
            result["status"] = "PASS"
    except Blocked as error:
        result.update(status="BLOCKED", reason=str(error))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        result["reason"] = str(error) or "Interrupted by user"
    finally:
        progress.finish()
        if container_id:
            try:
                with (output / "docker.log").open("a") as log:
                    running = command(["docker", "inspect", "--format", "{{.State.Running}}", container_id],
                                      log, capture=True, timeout=30).strip()
                    if running == "true":
                        result["status"] = "FAIL"
                        result["interrupted_container"] = True
                        command(["docker", "stop", "--signal=SIGINT", "--timeout=30", container_id], log, timeout=40)
                    command(["docker", "rm", container_id], log, timeout=30)
                    result["container_removed"] = True
            except (OSError, subprocess.SubprocessError) as error:
                result.update(status="FAIL", cleanup_error=str(error))
        if attach and attach.poll() is None:
            try:
                attach.wait(timeout=5)
            except subprocess.TimeoutExpired:
                attach.terminate()
                attach.wait(timeout=5)
        result["finished_at"] = datetime.now(timezone.utc).isoformat()
        write_json(output / "result.json", result)
    print(f"[bench] {result['status']}: {result.get('reason', 'fuzzing and gcov replay completed')}", flush=True)
    return {"PASS": 0, "FAIL": 1, "BLOCKED": 2}[result["status"]]
