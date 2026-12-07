#!/usr/bin/env python3
"""Check Live555 protocol parity, AFL feedback and gcov shutdown after a build."""

import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import time


TARGET = Path(__file__).resolve().parents[1]


def receive_response(connection, buffer):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if buffer.startswith(b"$") and len(buffer) >= 4:
            size = 4 + int.from_bytes(buffer[2:4], "big")
            if len(buffer) >= size:
                del buffer[:size]
                continue
        elif buffer.startswith(b"RTSP/") and b"\r\n\r\n" in buffer:
            end = buffer.index(b"\r\n\r\n") + 4
            lines = bytes(buffer[:end]).decode("latin1").split("\r\n")
            headers = dict(line.split(":", 1) for line in lines[1:] if ":" in line)
            headers = {key.lower(): value.strip() for key, value in headers.items()}
            size = end + int(headers.get("content-length", "0"))
            if len(buffer) >= size:
                del buffer[:size]
                return int(lines[0].split()[1]), headers
        data = connection.recv(65536)
        if not data:
            raise RuntimeError("Target closed connection before completing response")
        buffer.extend(data)
    raise RuntimeError("RTSP response deadline exceeded")


def exercise(binary, directory, showmap=None, full=True):
    directory.mkdir()
    for asset in (TARGET / "assets").iterdir():
        shutil.copy2(asset, directory / asset.name)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    command = [str(binary), str(port)]
    if showmap:
        command = [str(showmap), "-m", "none", "-t", "15000", "-o",
                   str(directory / "afl.map"), "--", *command]
    statuses = []
    forced = False
    with (directory / "server.log").open("w") as log:
        process = subprocess.Popen(command, cwd=directory, stdout=log, stderr=log,
                                   start_new_session=True)
        try:
            deadline = time.monotonic() + 8
            while True:
                if process.poll() is not None:
                    raise RuntimeError(f"Target exited during startup; see {directory / 'server.log'}")
                try:
                    connection = socket.create_connection(("127.0.0.1", port), timeout=1)
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise RuntimeError("Target startup deadline exceeded")
                    time.sleep(.05)
            with connection:
                connection.settimeout(2)
                buffer = bytearray()
                url = f"rtsp://127.0.0.1:{port}/aacAudioTest"
                methods = ["OPTIONS", "DESCRIBE", "SETUP", "PLAY", "PAUSE",
                           "GET_PARAMETER", "SET_PARAMETER", "TEARDOWN"] if full else ["OPTIONS"]
                session = None
                for sequence, method in enumerate(methods, 1):
                    request_url = url + "/track1" if method == "SETUP" else url
                    request = f"{method} {request_url} RTSP/1.0\r\nCSeq: {sequence}\r\n"
                    if method == "DESCRIBE":
                        request += "Accept: application/sdp\r\n"
                    if method == "SETUP":
                        request += "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n"
                    if session:
                        request += f"Session: {session}\r\n"
                    connection.sendall((request + "\r\n").encode())
                    code, headers = receive_response(connection, buffer)
                    if headers.get("cseq") != str(sequence):
                        raise RuntimeError(f"Unexpected CSeq for {method}: {headers}")
                    if "session" in headers:
                        session = headers["session"].split(";", 1)[0]
                    statuses.append({"method": method, "code": code})
                expected = [200, 200, 201, 202, 203, 204, 205, 206] if full else [200]
                if [item["code"] for item in statuses] != expected:
                    raise RuntimeError(f"Unexpected protocol sequence: {statuses}")
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT if showmap else signal.SIGUSR1)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                forced = True
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
    if forced or process.returncode != 0:
        raise RuntimeError(f"Abnormal target shutdown: exit={process.returncode}, forced={forced}")
    return {"command": command, "port": port, "responses": statuses,
            "exit_code": process.returncode, "forced_cleanup": forced}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--cmss-bin", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        parser.error(f"Output directory already exists: {output}")
    build = args.build_dir.resolve()
    coverage_source = build / "coverage/source"
    if list(coverage_source.rglob("*.gcda")):
        parser.error("Coverage build already has .gcda data; use a fresh build")
    output.mkdir(parents=True)
    result = {"status": "FAIL", "scope": "Target build smoke checks, not CMSS E2E or complete corpus replay"}
    try:
        showmap = args.cmss_bin.resolve() / "afl-showmap"
        fuzz_binary = build / "fuzz/source/testProgs/testOnDemandRTSPServer"
        coverage_binary = coverage_source / "testProgs/testOnDemandRTSPServer"
        result["fuzz"] = exercise(fuzz_binary, output / "fuzz", showmap)
        result["coverage"] = exercise(coverage_binary, output / "coverage")
        if result["fuzz"]["responses"] != result["coverage"]["responses"]:
            raise RuntimeError("Fuzzing and coverage protocol responses differ")
        result["fuzz_baseline"] = exercise(fuzz_binary, output / "fuzz-baseline", showmap, full=False)
        full_map = (output / "fuzz/afl.map").read_bytes()
        baseline_map = (output / "fuzz-baseline/afl.map").read_bytes()
        if not full_map or not baseline_map or full_map == baseline_map:
            raise RuntimeError("AFL feedback is missing or does not distinguish request sequences")
        result["afl_feedback"] = {"full_sequence_tuples": len(full_map.splitlines()),
                                  "options_only_tuples": len(baseline_map.splitlines()),
                                  "different_maps": True}
        data = list(coverage_source.rglob("*.gcda"))
        if not data or any(path.stat().st_size == 0 for path in data):
            raise RuntimeError("Coverage shutdown did not flush nonempty .gcda files")
        result["gcda_files"] = len(data)
        with (output / "gcovr.log").open("w") as log:
            subprocess.run(["gcovr", "--root", str(coverage_source),
                            "--gcov-executable", "gcov-13", "--json", str(output / "coverage.json"),
                            "--html-details", str(output / "index.html"), "--print-summary"],
                           cwd=coverage_source, stdout=log, stderr=subprocess.STDOUT, check=True)
        report = json.loads((output / "coverage.json").read_text())
        lines = [line for file in report["files"] for line in file["lines"]]
        branches = [branch for line in lines for branch in line.get("branches", [])]
        counts = {"lines_covered": sum(line["count"] > 0 for line in lines),
                  "lines_total": len(lines),
                  "branches_covered": sum(branch["count"] > 0 for branch in branches),
                  "branches_total": len(branches)}
        if not counts["lines_covered"] or not counts["branches_covered"]:
            raise RuntimeError("gcov report contains no executed lines or branches")
        result["gcov"] = counts
        result["status"] = "PASS"
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        result["error"] = str(error)
        print(f"Build verification failed: {error}; evidence: {output}", file=sys.stderr)
    finally:
        (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
