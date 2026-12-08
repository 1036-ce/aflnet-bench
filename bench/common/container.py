"""Container-side bench lifecycle. Invoke through aflnet_bench.py on the host."""

import json
import math
import os
from pathlib import Path
import subprocess
import sys
import time

from .config import SUPPORTED_TARGETS, validate
from .fuzz import run as fuzz
from .replay import run as replay
from .state import write_json


API = 1


def main(request_path):
    output = Path("/work")
    request = json.loads(Path(request_path).read_text())
    result = {"status": "FAIL", "fuzzing": {"status": "NOT_RUN"}, "coverage": {"status": "NOT_RUN"}}
    started = time.monotonic()
    try:
        config = validate(request["config"])
        if request["target"] not in SUPPORTED_TARGETS:
            raise ValueError("Unsupported container target")
        if not isinstance(request["duration"], (float, int)) or not math.isfinite(request["duration"]) or request["duration"] <= 0:
            raise ValueError("Duration must be finite and positive")
        if request["instances"] != config["bench"]["instances"]:
            raise ValueError("Request instances and effective config disagree")
        result["config"] = config
        write_json(output / "state.json", {"phase": "startup", "started_instances": 0,
                                          "instances": request["instances"]})
        fuzzing, manifest = fuzz(config, request["instances"], request["duration"], output, request["target"])
        result["fuzzing"] = fuzzing
        if fuzzing["status"] != "PASS":
            raise RuntimeError("AFLNet fuzzing stage failed; see fuzzing.json and runtime logs")
        result["coverage"] = replay(config, manifest, output, request["target"])
        if result["coverage"]["status"] != "PASS":
            raise RuntimeError("gcov replay stage failed; see coverage/result.json")
        result["status"] = "PASS"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        result["reason"] = str(error) or "Interrupted"
    finally:
        result["duration_seconds"] = time.monotonic() - started
        write_json(output / "container-result.json", result)
        write_json(output / "state.json", {"phase": "finished", "status": result["status"]})
        # Restore host ownership only within this run's mounted output, without following symlinks.
        for path in output.rglob("*"):
            os.chown(path, request["uid"], request["gid"], follow_symlinks=False)
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
