"""Validate local pinned source archives before touching an existing image."""

import hashlib
import json
from pathlib import Path
import tarfile

from .targets import REQUIRED_ASSETS, REQUIRED_PATCHES


def check(directory):
    try:
        sources = json.loads((directory / "sources.json").read_text())
    except OSError as error:
        raise ValueError(f"Missing source lock: {directory / 'sources.json'}") from error
    if not sources or sources[0]["name"] != "source":
        raise ValueError("sources.json must start with the target source archive")
    for entry in sources:
        name = entry["name"]
        if not name or Path(name).name != name or name in {".", ".."}:
            raise ValueError(f"Invalid source name: {name}")
        archive = directory / "src" / f"{name}.tar.gz"
        if not archive.is_file():
            raise ValueError(f"Required local source is missing: {archive}; see SOURCE.md")
        if hashlib.sha256(archive.read_bytes()).hexdigest() != entry["sha256"]:
            raise ValueError(f"Source archive checksum mismatch: {archive}")
    for folder, names in (("assets", REQUIRED_ASSETS.get(directory.name, ())),
                          ("patches", REQUIRED_PATCHES.get(directory.name, ()))):
        for name in names:
            if not (directory / folder / name).is_file():
                raise ValueError(f"Required target input is missing: {directory / folder / name}")
    return sources


def extract(archive, destination):
    destination.mkdir(parents=True)
    with tarfile.open(archive, "r:gz") as stream:
        # Python's data filter rejects absolute paths, traversal, escaping links
        # and device files. Never extract a target archive with unrestricted tar.
        stream.extractall(destination, filter="data")
