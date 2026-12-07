#!/usr/bin/env python3
"""Validate two normal RTSP sessions and gcov shutdown with a GCC build."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = args.build_dir.resolve() / "coverage/source"
    binary = source / "testProgs/testOnDemandRTSPServer"
    if not binary.is_file():
        parser.error("Coverage target is missing")
    if list(source.rglob("*.gcda")):
        parser.error("Use a fresh coverage build without preexisting .gcda files")
    output = args.output.resolve()
    if output.exists():
        parser.error("Output must be a new directory")
    output.mkdir(parents=True)
    runtime = output / "runtime"
    runtime.mkdir()
    for asset in (Path(__file__).resolve().parents[1] / "assets").iterdir():
        if asset.is_file():
            (runtime / asset.name).symlink_to(asset)
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    result = {"status": "FAIL", "scope": "Normal two-session application regression and GCC coverage only",
              "target_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(), "sessions": []}
    server = None
    connection = None
    try:
        with (output / "server.log").open("w") as log:
            server = subprocess.Popen([str(binary), str(port)], cwd=runtime, stdout=log, stderr=log,
                                      start_new_session=True)
            deadline = time.monotonic() + 5
            while connection is None:
                if server.poll() is not None:
                    raise RuntimeError(f"Server exited during initialization: {server.returncode}")
                try:
                    connection = socket.create_connection(("127.0.0.1", port), timeout=.2)
                except OSError:
                    if time.monotonic() >= deadline:
                        raise RuntimeError("Server initialization timed out")
                    time.sleep(.01)
            connection.settimeout(2)
            for sequence in (1, 2):
                request = (f"SETUP rtsp://127.0.0.1:{port}/aacAudioTest/track1 RTSP/1.0\r\n"
                           f"CSeq: {sequence}\r\nTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n")
                connection.sendall(request.encode())
                response = b""
                while b"\r\n\r\n" not in response:
                    data = connection.recv(8192)
                    if not data:
                        raise RuntimeError("Server closed before completing the SETUP response")
                    response += data
                lines = response.decode("latin1").split("\r\n")
                headers = dict(line.split(":", 1) for line in lines[1:] if ":" in line)
                if int(lines[0].split()[1]) != 201 or headers.get("CSeq", "").strip() != str(sequence):
                    raise RuntimeError(f"Unexpected SETUP response: {lines}")
                session = headers.get("Session", "").strip().split(";", 1)[0]
                if not session:
                    raise RuntimeError("Server did not return a session ID")
                result["sessions"].append(session)
            if result["sessions"][0] == result["sessions"][1]:
                raise RuntimeError("Two concurrently allocated sessions have the same ID")
            started = time.monotonic()
            server.send_signal(signal.SIGUSR1)
            server.wait(timeout=2)
            result.update(exit_code=server.returncode, shutdown_seconds=time.monotonic() - started)
            if server.returncode != 0:
                raise RuntimeError("Server did not shut down normally")
        profiles = list(source.rglob("*.gcda"))
        if not profiles or any(path.stat().st_size == 0 for path in profiles):
            raise RuntimeError("Server did not save nonempty gcov execution data")
        result["gcda_files"] = len(profiles)
        with (output / "gcovr.log").open("w") as log:
            subprocess.run(["gcovr", "--root", str(source), "--gcov-executable", "gcov-13",
                            "--json", str(output / "coverage.json"),
                            "--html-details", str(output / "index.html")],
                           cwd=source, stdout=log, stderr=log, check=True, timeout=120)
        report = json.loads((output / "coverage.json").read_text())
        result["executed_lines"] = sum(line["count"] > 0 for file in report["files"] for line in file["lines"])
        if not result["executed_lines"]:
            raise RuntimeError("Coverage report contains no executed lines")
        result["status"] = "PASS"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        result["reason"] = str(error)
    finally:
        if connection is not None:
            connection.close()
        if server and server.poll() is None:
            os.killpg(server.pid, signal.SIGKILL)
            server.wait(timeout=5)
            result["forced_cleanup"] = True
        (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
