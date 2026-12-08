"""Build target images, preserving source provenance and failures."""

from datetime import datetime, timezone
from functools import partial
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import threading
import time

from .config import ROOT, image_name, load
from .provenance import fingerprint, inputs
from .sources import check as check_sources


class Blocked(RuntimeError):
    pass


class BuildCancelled(RuntimeError):
    pass


_REPORT_LOCK = threading.Lock()


def report(message):
    with _REPORT_LOCK:
        print(message, flush=True)


def stop_command(process):
    """Stop only this command's private process group and drain captured output."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.communicate()


def command(argv, log, capture=False, timeout=None, cancel_event=None):
    if cancel_event is not None and cancel_event.is_set():
        raise BuildCancelled("Interrupted by user")
    log.write(json.dumps({"argv": argv}) + "\n")
    log.flush()
    if cancel_event is not None:
        process = subprocess.Popen(argv, stdout=subprocess.PIPE if capture else log,
                                   stderr=log, text=True, start_new_session=True)
        deadline = time.monotonic() + timeout if timeout is not None else None
        try:
            while True:
                if cancel_event.is_set():
                    raise BuildCancelled("Interrupted by user")
                interval = .2
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(argv, timeout)
                    interval = min(interval, remaining)
                try:
                    stdout, _ = process.communicate(timeout=interval)
                    break
                except subprocess.TimeoutExpired:
                    pass
        except BaseException:
            stop_command(process)
            raise
        if process.returncode:
            raise subprocess.CalledProcessError(process.returncode, argv, output=stdout)
        return stdout if capture else None
    result = subprocess.run(argv, stdout=subprocess.PIPE if capture else log,
                            stderr=log, text=True, check=True, timeout=timeout)
    if capture:
        return result.stdout


def rebuild(target, tag="latest", root=ROOT, *, cancel_event=None):
    config = load(target, root)
    image = image_name(target, tag)
    if shutil.which("docker") is None:
        raise Blocked("Docker CLI is not installed")
    directory = root / "bench" / target
    required = [directory / path for path in ("Dockerfile", "Dockerfile.dockerignore", "apt-packages.lock")]
    if target == "live555":
        required += [directory / path for path in ("src/genMakefiles", "patches/common.patch", "patches/coverage-stop.patch")]
    else:
        try:
            check_sources(directory)
        except (OSError, ValueError) as error:
            raise Blocked(str(error)) from error
    for path in required:
        if not path.is_file():
            raise Blocked(f"Required local build input is missing: {path}")
    for relative in (("corpus", "dictionary", "assets") if target == "live555" else ("corpus", "assets")):
        if not any(path.is_file() for path in (directory / relative).glob("*")):
            raise Blocked(f"Required local resources are missing: {directory / relative}")
    output = root / "target/bench" / target / datetime.now().strftime("%Y-%m-%d-%H-%M-%S-%f")
    output.mkdir(parents=True)
    before = inputs(root, target)
    context_sha256 = fingerprint(before)
    result = {"task": "rebuild", "status": "FAIL", "image": image, "output": str(output),
              "started_at": datetime.now(timezone.utc).isoformat(),
              "config": config, "context_sha256": context_sha256, "source_manifest": before}
    started = time.monotonic()
    report(f"[rebuild] {image}; logs: {output / 'build.log'}")
    execute = partial(command, cancel_event=cancel_event)
    try:
        with (output / "build.log").open("w") as log:
            try:
                execute(["docker", "info", "--format", "{{.ServerVersion}}"], log, capture=True, timeout=30)
            except (subprocess.SubprocessError, OSError) as error:
                raise Blocked("Docker daemon is unavailable; see build.log") from error
            existing = execute(["docker", "image", "ls", "--no-trunc", "--quiet",
                                "--filter", f"reference={image}"], log, capture=True).strip()
            if existing:
                result["previous_image_id"] = existing
                # Deliberately omit --force. Failure must stop before any build.
                execute(["docker", "image", "rm", image], log)
            argv = ["docker", "build", "--progress=plain", "--file", str(directory / "Dockerfile"),
                    "--tag", image, "--build-arg", f"AFLNET_CONTEXT_SHA256={context_sha256}", str(root)]
            result["build_command"] = argv
            execute(argv, log)
            inspect = json.loads(execute(["docker", "image", "inspect", image], log, capture=True))[0]
            image_id = inspect["Id"]
            result["image_id"] = image_id
            if inspect["Config"].get("Labels", {}).get("org.aflnet.context-sha256") != context_sha256:
                raise RuntimeError("Built image has the wrong context label")
            metadata = json.loads(execute(["docker", "run", "--rm", "--pull=never", "--network=none",
                                           image_id, "cat", "/opt/aflnet-metadata/build.json"], log, capture=True))
            if metadata["manifest"] != before or metadata["context_sha256"] != context_sha256:
                raise RuntimeError("Image sources differ from the recorded local build inputs")
            if inputs(root, target) != before:
                raise RuntimeError("Build inputs changed while rebuilding; rerun after edits finish")
            if cancel_event is not None and cancel_event.is_set():
                raise BuildCancelled("Interrupted by user")
            result["image_metadata"] = metadata
            result["status"] = "PASS"
    except Blocked as error:
        result.update(status="BLOCKED", reason=str(error))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        result["reason"] = str(error) or "Interrupted by user"
    finally:
        result["duration_seconds"] = time.monotonic() - started
        result["finished_at"] = datetime.now(timezone.utc).isoformat()
        (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    report(f"[rebuild] {result['status']}: {result.get('reason', result.get('image_id'))}")
    return {"PASS": 0, "FAIL": 1, "BLOCKED": 2}[result["status"]]
