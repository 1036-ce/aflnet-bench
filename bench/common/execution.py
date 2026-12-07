"""Host-side orchestration for an existing immutable target image."""

import copy
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from .config import ROOT, image_name, load, validate
from .images import Blocked, command
from .state import write_json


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
                next_report = time.monotonic() + 20
                while attach.poll() is None:
                    if time.monotonic() >= next_report:
                        path = output / "state.json"
                        state = json.loads(path.read_text()) if path.exists() else {"phase": "starting container"}
                        print("[bench] " + json.dumps(state), flush=True)
                        next_report = time.monotonic() + 20
                    time.sleep(.5)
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
