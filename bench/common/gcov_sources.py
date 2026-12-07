"""Recover logical source files referenced by an unchanged amalgamated source."""

from pathlib import Path
import re


def restore_line_sources(amalgamation):
    files = {}
    name = None
    number = 0
    for line in amalgamation.read_text().splitlines(keepends=True):
        directive = re.fullmatch(r'#line\s+(\d+)\s+"([^"]+)"\s*', line)
        if directive:
            number, name = int(directive[1]), directive[2]
            if number < 1 or Path(name).name != name or name in {".", ".."}:
                raise ValueError(f"Unsupported source mapping in {amalgamation}: {line.strip()}")
            continue
        if name is None:
            continue
        mapping = files.setdefault(name, {})
        if number in mapping and mapping[number] != line:
            raise ValueError(f"Conflicting source mapping: {name}:{number}")
        mapping[number] = line
        number += 1
    recovered = {}
    for name, mapping in files.items():
        lines = ["\n"] * max(mapping)
        for number, line in mapping.items():
            lines[number - 1] = line
        path = amalgamation.parent / name
        content = "".join(lines)
        if path.is_symlink() or (path.exists() and path.read_text() != content):
            raise ValueError(f"Refusing to replace existing source: {path}")
        if not path.exists():
            path.write_text(content)
        recovered[name] = {"mapped_lines": len(mapping), "last_line": max(mapping)}
    return recovered
