"""Replay all unique structured queue sequences and collect cumulative gcov data."""

import csv
import json
import math
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tarfile
import time

from . import adapter
from .catalog import messages
from .gcov_sources import restore_line_sources
from .state import ProcessTree, write_json
from .targets import GCOV_AMALGAMATIONS, GCOV_FUNCTION_MERGE_MODES, GCOV_WORKDIRS


def listening(pid, port, transport):
    """Observe the bound socket without consuming a single-session TCP server."""
    for family in (transport, transport + "6"):
        path = Path(f"/proc/{pid}/net/{family}")
        try:
            lines = path.read_text().splitlines()[1:]
        except FileNotFoundError:
            # IPv6 may be disabled, or the server may have exited since poll().
            # The caller checks the process again and reports its actual status.
            continue
        for line in lines:
            fields = line.split()
            expected = "0A" if transport == "tcp" else "07"
            if int(fields[1].rsplit(":", 1)[1], 16) == port and fields[3] == expected:
                return True
    return False


def profiles(source):
    return {str(path): (path.stat().st_mtime_ns, path.stat().st_size)
            for path in source.rglob("*.gcda")}


def response_codes(content):
    # aflnet-replay writes codes on the header line; accept a newline as well.
    match = re.search(rb"Responses from server:[ \t]*(?:\r?\n)?([0-9-]+)", content)
    return [int(value) for value in match.group(1).split(b"-") if value] if match else []


def counts(report):
    if "line_covered" in report and "line_total" in report:
        result = {"lines_covered": int(report["line_covered"]), "lines_total": int(report["line_total"]),
                  "branches_covered": int(report.get("branch_covered", 0)),
                  "branches_total": int(report.get("branch_total", 0))}
    else:
        lines = [line for file in report["files"] for line in file["lines"]]
        branches = [branch for line in lines for branch in line.get("branches", [])]
        result = {"lines_covered": sum(line["count"] > 0 for line in lines), "lines_total": len(lines),
                  "branches_covered": sum(branch["count"] > 0 for branch in branches), "branches_total": len(branches)}
    for name in ("lines", "branches"):
        total = result[f"{name}_total"]
        result[f"{name}_percent"] = 100 * result[f"{name}_covered"] / total if total else 0
    return result


DEFAULT_MAX_TIMELINE_POINTS = 100


def gcovr_jobs():
    override = os.environ.get("AFLNET_GCOVR_JOBS")
    if override is not None:
        if not override.isdecimal() or int(override) < 1:
            raise ValueError(f"AFLNET_GCOVR_JOBS must be a positive integer: {override!r}")
        return int(override)
    return min(16, os.cpu_count() or 1)


def max_timeline_points():
    override = os.environ.get("AFLNET_COVERAGE_MAX_POINTS")
    if override is not None:
        if not override.isdecimal() or int(override) < 1:
            raise ValueError(f"AFLNET_COVERAGE_MAX_POINTS must be a positive integer: {override!r}")
        return int(override)
    return DEFAULT_MAX_TIMELINE_POINTS


def effective_sample_every(configured_every, total_sequences):
    limit = max_timeline_points()
    if limit == 1:
        return total_sequences + 1
    return max(configured_every, math.ceil(total_sequences / limit))


def collect(source, destination, html=False, object_directory=None, merge_mode_functions=None, summary_only=False):
    flag = "--json-summary" if summary_only else "--json"
    command = [sys.executable, "-m", "bench.common.gcovr_compat", "--root", str(source), "--gcov-executable", "gcov-13",
               "-j", str(gcovr_jobs()), flag, str(destination)]
    if object_directory is not None:
        if not object_directory.is_dir():
            raise RuntimeError(f"gcov working directory is missing: {object_directory}")
        command += ["--gcov-object-directory", str(object_directory)]
    if merge_mode_functions is not None:
        command += ["--merge-mode-functions", merge_mode_functions]
    if html:
        command += ["--html-details", str(destination.parent / "index.html")]
    log_path = destination.with_suffix(".log")
    with log_path.open("w") as log:
        subprocess.run(command, cwd=source, stdout=log, stderr=log, check=True, timeout=120)
    values = counts(json.loads(destination.read_text()))
    if summary_only:
        destination.unlink(missing_ok=True)
        log_path.unlink(missing_ok=True)
    return values


def note_timeout(row, phase):
    row["timed_out"] = True
    if phase not in row["timeout_phases"]:
        row["timeout_phases"].append(phase)


def stop_server(server, tree, adapted, binary, grace, row):
    """Flush coverage after replay, including replay timeout, then reap the server."""
    deadline = time.monotonic() + grace
    if tree:
        tree.collect()
    if server.poll() is None:
        if tree:
            for pid in tree.live():
                try:
                    try:
                        is_target = Path(f"/proc/{pid}/exe").resolve() == Path(binary)
                    except PermissionError:
                        # uid changes protect exe links even from container root.
                        # tree.live() has checked the descendant's start time;
                        # comm stays readable and distinguishes target children
                        # from helpers. Linux truncates comm to 15 bytes.
                        is_target = Path(f"/proc/{pid}/comm").read_text().rstrip("\n") == Path(binary).name[:15]
                        if is_target:
                            row.setdefault("coverage_signal_fallback_pids", []).append(pid)
                    if is_target:
                        os.kill(pid, signal.SIGRTMIN + 4)
                except (FileNotFoundError, ProcessLookupError):
                    pass
        else:
            server.send_signal(signal.SIGRTMIN + 4 if adapted else signal.SIGUSR1)
    try:
        server.wait(timeout=max(.01, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        note_timeout(row, "server_shutdown")
    if tree:
        while tree.live() and time.monotonic() < deadline:
            time.sleep(.01)
        remaining = tree.live()
        if remaining:
            note_timeout(row, "server_shutdown")
            row["forced_cleanup"] = True
            for pid in remaining:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
    elif server.poll() is None:
        row["forced_cleanup"] = True
        os.killpg(server.pid, signal.SIGKILL)
    server.wait(timeout=5)
    if tree:
        cleanup_deadline = time.monotonic() + 5
        while tree.live() and time.monotonic() < cleanup_deadline:
            time.sleep(.01)
        if tree.live():
            raise RuntimeError("Coverage target cleanup left live descendants")
    row["server_exit_code"] = server.returncode


def replay_one(config, sample, runtime, logs, number, source):
    sequence = messages(sample.read_bytes())
    server_command = [config["target"], *config["target_args"]]
    client_command = [config["replayer"], str(sample), *config["replay_args"]]
    port = int(config["replay_args"][1])
    adapted = config.get("_target_name", "live555") != "live555"
    before = profiles(source)
    started = time.monotonic()
    budget = config["per_sample_timeout_seconds"]
    shutdown_grace = config.get("_shutdown_timeout_seconds", 5)
    row = {"status": "FAIL", "server_command": server_command, "replay_command": client_command,
           "messages": len(sequence), "sample": str(sample), "server_timeout_seconds": budget,
           "timed_out": False, "timeout_phases": []}
    server = None
    tree = None
    sidecars = []
    try:
        env = os.environ.copy()
        env.update(config.get("_env", {}))
        if adapted:
            target_name = config["_target_name"]
            adapter.prepare(target_name, "coverage")
            sidecars = adapter.start_sidecars(target_name, "coverage")
            env["AFLNET_BENCH_TARGET"] = target_name
            env["AFLNET_BENCH_VARIANT"] = "coverage"
            if target_name == "forked-daapd":
                env["LD_LIBRARY_PATH"] = "/opt/forked-daapd-builds/coverage/ffmpeg-install/lib"
        with (logs / f"{number:06d}-server.log").open("wb") as server_log:
            # AFL ignores SIGPIPE and targets inherit that disposition. Python
            # also ignores it, but Popen normally resets it before exec. Keep
            # inheritance here so closed client sockets cannot terminate the
            # coverage server before it writes its gcov counters.
            server = subprocess.Popen(server_command, cwd=runtime, stdout=server_log, stderr=server_log,
                                      start_new_session=True, env=env, restore_signals=False)
            server_started = time.monotonic()
            deadline = server_started + budget if budget else None
            startup_deadline = server_started + config.get("_startup_timeout_seconds", 45)
            if deadline is not None:
                startup_deadline = min(startup_deadline, deadline)
            if adapted:
                tree = ProcessTree(server)
            while True:
                if server.poll() is not None:
                    raise RuntimeError(f"Coverage server exited during startup: {server.returncode}")
                if adapted:
                    tree.collect()
                    transport = "udp" if config["replay_args"][0] in {"DNS", "DTLS12", "SIP"} else "tcp"
                    if listening(server.pid, port, transport):
                        break
                else:
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=.1):
                            break
                    except OSError:
                        pass
                if time.monotonic() >= startup_deadline:
                    note_timeout(row, "server_startup")
                    break
                time.sleep(.01)
            if not row["timed_out"]:
                # Original DAAP replay sleeps one second from server launch.
                # Other targets need only a brief post-listen initialization wait.
                delay = max(.05, server_started + 1 - time.monotonic()) if config.get("_target_name") == "forked-daapd" else .05
                time.sleep(min(delay, max(0, deadline - time.monotonic())) if deadline is not None else delay)
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    note_timeout(row, "replayer")
                else:
                    with (logs / f"{number:06d}-replay.log").open("wb") as client_log:
                        try:
                            client = subprocess.run(client_command, cwd=runtime, stdout=client_log, stderr=client_log,
                                                    timeout=remaining)
                            row["replayer_exit_code"] = client.returncode
                            if client.returncode != 0:
                                raise RuntimeError(f"Replay process failed: {client.returncode}")
                        except subprocess.TimeoutExpired:
                            # subprocess.run has killed and reaped the replay client.
                            # Still give the server its own shutdown grace to flush gcov.
                            note_timeout(row, "replayer")
                            row["replayer_exit_code"] = None
                            row["replayer_stopped_on_timeout"] = True
                time.sleep(.05)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        row["reason"] = str(error)
    finally:
        try:
            if server is not None:
                stop_server(server, tree, adapted, config["target"], shutdown_grace, row)
            if any(process.poll() is not None for process in sidecars):
                raise RuntimeError("A required coverage sidecar exited")
            if adapted and (adapter.STATE / "infrastructure-error").exists():
                raise RuntimeError("Target reset or required callee failed; see private state logs")
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            row.setdefault("reason", str(error))
        try:
            adapter.stop_sidecars(sidecars)
        except subprocess.TimeoutExpired:
            note_timeout(row, "sidecar_shutdown")
            for process in sidecars:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
            row["forced_cleanup"] = True
        after = profiles(source)
        row["gcov_flushed"] = any(value[1] > 0 and before.get(path) != value for path, value in after.items())
        if row["gcov_flushed"] and row.get("server_exit_code", 0) < 0:
            row["coverage_partial"] = True
            row["coverage_note"] = "Target terminated by a signal; coverage contains only data saved before termination."
        # A timed-out sequence contributes whatever coverage was saved; absent
        # fresh data for that sequence does not turn the timeout into a failure.
        if not row["gcov_flushed"] and not row["timed_out"]:
            row.setdefault("reason", "Coverage target did not flush fresh .gcda data")
        client_log = logs / f"{number:06d}-replay.log"
        content = client_log.read_bytes() if client_log.exists() else b""
        row["messages_attempted"] = content.count(b"Size of the current packet")
        row["response_codes"] = response_codes(content)
        row["outcome"] = ("timeout" if row["timed_out"] else "protocol_responses"
                          if any(code != 0 for code in row["response_codes"]) else "no_protocol_response")
        if "reason" not in row:
            row["status"] = "PASS"
        row["duration_seconds"] = time.monotonic() - started
    return row


def run(config, manifest, output, target_name, target_root=Path("/opt/aflnet/bench")):
    settings = config["bench"]["coverage"]
    write_json(output / "state.json", {"phase": "coverage", "replayed": 0, "total": len(manifest["sequences"])})
    directory = output / "coverage"
    directory.mkdir()
    runtime, logs, snapshots = directory / "runtime", directory / "logs", directory / "samples"
    for path in (runtime, logs, snapshots):
        path.mkdir()
    for asset in (target_root / target_name / "assets").iterdir():
        if asset.is_file():
            (runtime / asset.name).symlink_to(asset)
    source = Path(settings["source_root"])
    gcov_workdir = source / GCOV_WORKDIRS[target_name] if target_name in GCOV_WORKDIRS else None
    collect_options = {"object_directory": gcov_workdir}
    if target_name in GCOV_FUNCTION_MERGE_MODES:
        collect_options["merge_mode_functions"] = GCOV_FUNCTION_MERGE_MODES[target_name]
    variables = {"run_dir": str(runtime), "input_dir": str(output / "catalog/sequences")}
    settings = dict(settings, target_args=[value.format(**variables) for value in settings["target_args"]],
                    replay_args=[value.format(**variables) for value in settings["replay_args"]],
                    _target_name=target_name, _env=config["bench"]["env"],
                    _startup_timeout_seconds=config["bench"]["startup_timeout_seconds"],
                    _shutdown_timeout_seconds=config["bench"]["shutdown_timeout_seconds"])
    result = {"status": "FAIL", "source_root": str(source), "sample_every": settings["sample_every"],
              "scope": "Deduplicated AFLNet replayable-queue union; crashes/hangs excluded",
              "invalid_files": manifest["invalid_files"], "samples": [], "timeline": []}
    if gcov_workdir is not None:
        result["gcov_object_directory"] = str(gcov_workdir)
    if "merge_mode_functions" in collect_options:
        result["gcov_merge_mode_functions"] = collect_options["merge_mode_functions"]
    started = time.monotonic()
    try:
        if target_name != "live555":
            state = runtime / "state"
            state.mkdir()
            for name in ("run", "tmp"):
                (state / name).mkdir()
            (state / "tmp").chmod(0o1777)
            subprocess.run(["mount", "--make-rprivate", "/"], check=True, timeout=10)
            subprocess.run(["mount", "--bind", str(state), str(adapter.STATE)], check=True, timeout=10)
            for name in ("run", "tmp"):
                subprocess.run(["mount", "--bind", str(state / name), f"/{name}"], check=True, timeout=10)
        if not list(source.rglob("*.gcno")):
            raise RuntimeError("Coverage build has no .gcno files")
        for path in source.rglob("*.gcda"):
            path.unlink()
        recovered = {relative: restore_line_sources(source / relative)
                     for relative in GCOV_AMALGAMATIONS.get(target_name, ())}
        if recovered:
            write_json(directory / "source-maps.json", recovered)
            result["recovered_source_files"] = sum(len(files) for files in recovered.values())
        sequences = manifest["sequences"]
        if not sequences:
            raise RuntimeError("No structured queue sequences were collected")
        step = effective_sample_every(settings["sample_every"], len(sequences))
        result["effective_sample_every"] = step
        for number, entry in enumerate(sequences, 1):
            sample = output / "catalog/sequences" / f"{entry['sha256']}.raw"
            row = replay_one(settings, sample, runtime, logs, number, source)
            row.update(sha256=entry["sha256"], first_observed_seconds=entry["first_observed_seconds"], phase=entry["phase"])
            result["samples"].append(row)
            write_json(output / "state.json", {"phase": "coverage", "replayed": number, "total": len(sequences)})
            if number % step == 0 and number < len(sequences):
                values = collect(source, snapshots / f"{number:06d}.json", summary_only=True, **collect_options)
                result["timeline"].append({"observed_seconds": max(0, entry["first_observed_seconds"]),
                                            "phase": entry["phase"], "replayed": number, **values})
                write_json(directory / "result.json", result)
        result["final"] = collect(source, directory / "coverage.json", html=True, **collect_options)
        last_entry = sequences[-1]
        result["timeline"].append({"observed_seconds": max(0, last_entry["first_observed_seconds"]),
                                    "phase": last_entry["phase"], "replayed": len(sequences), **result["final"]})
        with (directory / "coverage.csv").open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(result["timeline"][0]))
            writer.writeheader()
            writer.writerows(result["timeline"])
        failed = sum(row["status"] != "PASS" for row in result["samples"])
        result.update(replayed=len(sequences), failed=failed,
                      partial_samples=sum(row.get("coverage_partial", False) for row in result["samples"]),
                      timed_out=sum(row.get("timed_out", False) for row in result["samples"]),
                      timed_out_without_new_gcov=sum(row.get("timed_out", False) and not row.get("gcov_flushed", False)
                                                    for row in result["samples"]))
        if failed or manifest["invalid_files"]:
            first = next((row.get("reason", "Unknown replay failure") for row in result["samples"]
                          if row["status"] != "PASS"), "Invalid structured samples")
            raise RuntimeError(f"Replay incomplete: {failed} failed samples and {len(manifest['invalid_files'])} invalid files; first failure: {first}")
        if not result["final"]["lines_covered"] or not result["final"]["branches_covered"]:
            raise RuntimeError("Coverage report contains no executed target lines or branches")
        result["status"] = "PASS"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        result["reason"] = str(error) or "Interrupted"
    finally:
        with tarfile.open(directory / "gcov-data.tar.gz", "w:gz") as archive:
            for path in sorted(source.rglob("*")):
                if path.suffix in (".gcda", ".gcno"):
                    archive.add(path, arcname=path.relative_to(source))
        result["duration_seconds"] = time.monotonic() - started
        write_json(directory / "result.json", result)
    return result
