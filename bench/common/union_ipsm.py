"""Offline union of the numeric directed graphs written by AFLNet."""

import json
from pathlib import Path
import re
import sys
import tempfile


# Accept AFLNet's Graphviz output, including multiline edge attributes.
GRAPH = re.compile(r'\s*digraph\s+\w+\s*\{([^{}]*)\}\s*')
ENTRY = re.compile(r'(-?\d+)(?:\s*->\s*(-?\d+))?\s*\[([^][]+)\]')
DEFAULT = re.compile(r'(?:node|edge)\s*\[\s*color\s*=\s*black\s*\]')


def read_graph(path):
    graph = GRAPH.fullmatch(path.read_text(encoding="utf-8"))
    if not graph:
        raise ValueError("invalid or truncated digraph")
    nodes, edges = {}, {}
    for statement in graph[1].strip().removesuffix(";").split(";"):
        statement = statement.strip()
        if DEFAULT.fullmatch(statement):
            continue
        entry = ENTRY.fullmatch(statement)
        if not entry:
            raise ValueError("invalid AFLNet graph statement")
        src, dst, attrs = entry.groups()
        fields = re.split(r'\s*,\s*', re.sub(r'\s*=\s*', '=', attrs.strip()))
        if dst is not None and "key=new_edge" in fields:
            fields.remove("key=new_edge")
        if len(fields) != 1 or fields[0] not in ("color=blue", "color=red"):
            raise ValueError("invalid AFLNet color or attributes")
        color = fields[0].split("=")[1]
        if dst is None:
            merge_color(nodes, int(src), color)
        else:
            merge_color(edges, (int(src), int(dst)), color)
    if not nodes or any(n not in nodes for pair in edges for n in pair):
        raise ValueError("empty graph or undeclared edge endpoint")
    return nodes, edges


def merge_color(items, key, color):
    if key not in items or color == "blue":
        items[key] = color


def inputs(root):
    out = root / "runtime/out"
    for name in ("request.json", "result.json"):
        path = root / name
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            count = data.get("instances") if isinstance(data, dict) else None
            if type(count) is not int or not 1 <= count <= 128:
                raise ValueError(f"invalid instance count in {path}")
            if count == 1:
                return [out / "ipsm.dot"]
            break
    else:
        slots = [int(m[1]) for p in out.iterdir() if (m := re.fullmatch(r"fuzzer(\d+)", p.name))]
        if not slots:
            return [out / "ipsm.dot"]
        if max(slots) >= 128 or (out / "ipsm.dot").exists():
            raise ValueError("invalid or ambiguous instance layout")
        count = max(slots) + 1
        print("[union-ipsm] WARNING: inferred instance count from directories", file=sys.stderr)
    return [out / f"fuzzer{i}/ipsm.dot" for i in range(count)]


def publish(output, nodes, edges):
    stream = tempfile.NamedTemporaryFile(mode="w", dir=output.parent, delete=False)
    temp = Path(stream.name)
    try:
        with stream:
            stream.write("digraph g {\n\tnode [color=black];\n\tedge [color=black];\n")
            for node, color in sorted(nodes.items()):
                stream.write(f"\t{node} [color={color}];\n")
            for (src, dst), color in sorted(edges.items()):
                stream.write(f"\t{src} -> {dst} [key=new_edge, color={color}];\n")
            stream.write("}\n")
        temp.replace(output)
    finally:
        temp.unlink(missing_ok=True)


def run(root):
    nodes, edges = {}, {}
    valid = 0
    try:
        paths = inputs(root)
        for path in paths:
            try:
                local_nodes, local_edges = read_graph(path)
            except (OSError, ValueError) as error:
                print(f"[union-ipsm] WARNING: {path.relative_to(root)}: {error}", file=sys.stderr)
                continue
            valid += 1
            for key, color in local_nodes.items():
                merge_color(nodes, key, color)
            for key, color in local_edges.items():
                merge_color(edges, key, color)
        print(f"[union-ipsm] instances: {valid}/{len(paths)}")
        if not valid:
            print("[union-ipsm] FAIL: no valid graphs; output unchanged", file=sys.stderr)
            return 1
        output = root / "union_ipsm.dot"
        publish(output, nodes, edges)
    except (OSError, ValueError) as error:
        print(f"[union-ipsm] FAIL: {error}", file=sys.stderr)
        return 2
    print(f"[union-ipsm] states: {len(nodes)}")
    print(f"[union-ipsm] transitions: {len(edges)}")
    print(f"[union-ipsm] output: {output}")
    return 0 if valid == len(paths) else 1
