import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import aflnet_bench


GRAPH = """digraph g {
    node [color=black];
    edge [color=black];
    0 [color=blue];
    -3 [color=red];
    0 -> -3 [key=new_edge,
        color=red];
    -3 -> -3 [color=red];
}
"""


class UnionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.output = self.root / "union_ipsm.dot"

    def graph(self, slot, data=GRAPH):
        out = self.root / "runtime/out"
        if slot is not None:
            out /= f"fuzzer{slot}"
        out.mkdir(parents=True, exist_ok=True)
        (out / "ipsm.dot").write_text(data)

    def invoke(self, count, expected):
        (self.root / "request.json").write_text(json.dumps({"instances": count}))
        log = io.StringIO()
        with contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
            self.assertEqual(aflnet_bench.main(["union-ipsm", str(self.root)]), expected)
        return log.getvalue()

    def test_union_colors_direction_self_loop_and_repeat(self):
        self.graph(0)
        self.graph(1, "digraph g {0 [color=red]; -3 [color=blue]; 0 -> -3 [color=blue]; -3 -> 0 [color=red];}")
        log = self.invoke(2, 0)
        self.assertIn("states: 2", log)
        self.assertIn("transitions: 3", log)
        result = self.output.read_text()
        self.assertIn("0 -> -3 [key=new_edge, color=blue]", result)
        self.assertIn("-3 -> 0", result)
        self.assertIn("-3 -> -3", result)
        self.assertIn("\t-3 [color=blue]", result)
        self.assertIn("\t0 [color=blue]", result)
        self.invoke(2, 0)
        self.assertEqual(result, self.output.read_text())

    def test_partial_union_excludes_entire_broken_file(self):
        self.graph(0)
        self.graph(2, "digraph g {99 [color=red]; broken;}")
        log = self.invoke(4, 1)
        self.assertIn("instances: 1/4", log)
        for slot in (1, 2, 3):
            self.assertIn(f"fuzzer{slot}/ipsm.dot", log)
        self.assertNotIn("99", self.output.read_text())

    def test_single_and_no_valid_graph_preserves_last_output(self):
        self.graph(None)
        self.invoke(1, 0)
        saved = self.output.read_bytes()
        self.graph(None, GRAPH[:-2])
        self.invoke(1, 1)
        self.assertEqual(saved, self.output.read_bytes())
