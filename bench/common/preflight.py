"""Read-only checks of migration inputs; never build images or start targets."""

import getopt
from pathlib import Path

from .config import ROOT, load
from .sources import check


def inspect(target, root=ROOT):
    config = load(target, root)
    directory = root / "bench" / target
    for name in ("Dockerfile", "Dockerfile.dockerignore", "apt-packages.lock", "SOURCE.md"):
        if not (directory / name).is_file():
            raise ValueError(f"Missing target input: {directory / name}")
    corpus = [path for path in (directory / "corpus").iterdir() if path.is_file()]
    if not corpus or not (directory / "assets").is_dir():
        raise ValueError(f"Missing corpus/assets: {directory}")
    options, unused = getopt.getopt(config["bench"]["afl_fuzz_args"], "i:f:m:t:T:nCB:S:M:x:QN:D:W:w:e:P:Fc:l:o:dq:s:EKR")
    for option, value in options:
        if option == "-x":
            path = root / Path(value).relative_to("/opt/aflnet")
            if not path.is_file():
                raise ValueError(f"Dictionary is missing: {path}")
            if not any(line.strip() and not line.lstrip().startswith(b"#") for line in path.read_bytes().splitlines()):
                raise ValueError(f"Dictionary contains no entries: {path}")
    if target == "live555":
        if not (directory / "src/genMakefiles").is_file():
            raise ValueError("Local Live555 source is missing")
        sources = "Local Live555 src tree; see SOURCE.md"
    else:
        sources = check(directory)
    return {"target": target, "status": "READY", "corpus_files": len(corpus), "sources": sources,
            "scope": "Static local inputs only; build, isolation, fuzzing and gcov are NOT_RUN"}
