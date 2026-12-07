"""Pinned reference facts; tests do not require the external ProFuzzBench clone."""

import json
from pathlib import Path


REFERENCE = json.loads((Path(__file__).with_name("fixtures") / "profuzzbench-reference.json").read_text())
