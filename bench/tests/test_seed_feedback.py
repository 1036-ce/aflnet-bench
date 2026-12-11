"""Differential checks against the repository's actual AFL C implementation."""

import ctypes
from pathlib import Path
import random
import re
import shutil
import subprocess
import tempfile
import unittest

from bench.common import seed_feedback as feedback
from bench.common.config import ROOT
from bench.common.seed_worker import SharedBitmap, execution_kind


class FeedbackTests(unittest.TestCase):
    def test_count_class_boundaries_and_novelty_levels(self):
        raw = bytes((0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 127, 128, 255))
        self.assertEqual(feedback.classify_counts(raw), bytes((0, 1, 2, 4, 8, 8, 16, 16, 32, 32, 64, 64, 128, 128)))
        virgin = bytearray(b"\xff" * 4)
        self.assertEqual(feedback.has_new_bits(bytes((1, 0, 0, 0)), virgin)[0], 2)
        self.assertEqual(feedback.has_new_bits(bytes((1, 0, 0, 0)), virgin)[0], 0)
        self.assertEqual(feedback.has_new_bits(bytes((2, 0, 0, 0)), virgin)[0], 1)
        result, changes = feedback.has_new_bits(bytes((4, 1, 0, 0)), virgin)
        self.assertEqual(result, 2)
        self.assertEqual([c["new_position"] for c in changes], [False, True])

    def test_calibration_counts_variation_only_across_count_classes(self):
        a = feedback.classify_counts(bytes((10, 0, 1, 0, 0, 0, 0, 0)))
        b = feedback.classify_counts(bytes((12, 0, 1, 0, 0, 0, 0, 0)))
        virgin, variable = bytearray(b"\xff" * 8), bytearray(8)
        feedback.has_new_bits(a, virgin)
        engine = feedback.Calibration(False, a, 2)
        self.assertIsNone(engine.observe(b, "normal", virgin, variable)["hnb"])
        self.assertFalse(engine.variable)
        c = feedback.classify_counts(bytes((16, 1, 0, 0, 0, 0, 0, 0)))
        self.assertEqual(engine.observe(c, "normal", virgin, variable)["new_variable_positions"], [0, 1, 2])
        self.assertTrue(engine.variable)

    def test_invalid_classified_feedback_never_updates_virgin(self):
        virgin = bytearray(b"\xff" * 2)
        for value in (b"\x01", b"\x01\x03"):
            with self.assertRaises(ValueError):
                feedback.has_new_bits(value, virgin)
            self.assertEqual(virgin, b"\xff\xff")

    def test_signal_classification_matches_afl_and_nonzero_is_not_crash(self):
        import signal
        for code in (0, 2, 125, 255, -signal.SIGTERM):
            self.assertEqual(execution_kind(code), "normal")
        self.assertEqual(execution_kind(-signal.SIGSEGV), "crash")
        self.assertEqual(execution_kind(-signal.SIGKILL, timed_out=True), "timeout")
        self.assertEqual(execution_kind(86, uses_asan=True), "crash")
        self.assertEqual(execution_kind(86), "normal")

    def test_sysv_bitmap_is_cleared_and_removed(self):
        memory = SharedBitmap(64)
        identifier = memory.identifier
        try:
            ctypes.memset(memory.address, 7, 64)
            self.assertEqual(memory.read(), b"\x07" * 64)
            memory.clear()
            self.assertEqual(memory.read(), b"\0" * 64)
        finally:
            memory.close()
        self.assertEqual(memory.libc.shmat(identifier, None, 0), ctypes.c_void_p(-1).value)


@unittest.skipUnless(shutil.which("gcc-13") or shutil.which("gcc"), "C compiler required")
class OriginalCReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        source = (ROOT / "afl-fuzz.c").read_text()
        table = re.search(r"static const u8 count_class_lookup8\[256\]\s*=\s*\{.*?\};", source, re.S).group()
        definition = re.search(r"static inline u8 has_new_bits\([^)]*\)\s*\{", source)
        start = definition.start()
        end, depth = definition.end(), 1
        while depth:
            depth += (source[end] == "{") - (source[end] == "}")
            end += 1
        path = Path(cls.temporary.name)
        (path / "reference.c").write_text('''#include <stdint.h>
typedef uint8_t u8; typedef uint32_t u32; typedef uint64_t u64;
#define WORD_SIZE_64 1
#define MAP_SIZE 64
#define likely(x) (x)
#define unlikely(x) (x)
static u8 *trace_bits; static u8 virgin_bits[MAP_SIZE]; static int bitmap_changed;
''' + table + '\n' + source[start:end] + '''
u8 reference(u8 *raw, u8 *virgin, u8 *output) {
  for (int i=0; i<MAP_SIZE; ++i) output[i]=count_class_lookup8[raw[i]];
  trace_bits=output;
  return has_new_bits(virgin);
}
''')
        compiler = shutil.which("gcc-13") or shutil.which("gcc")
        subprocess.run([compiler, "-O2", "-shared", "-fPIC", str(path / "reference.c"), "-o", str(path / "reference.so")], check=True, capture_output=True)
        cls.reference = ctypes.CDLL(str(path / "reference.so")).reference
        cls.reference.argtypes = [ctypes.c_void_p] * 3
        cls.reference.restype = ctypes.c_uint8

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_counts_and_accumulated_novelty_match_original_c(self):
        rng = random.Random(420)
        c_virgin = (ctypes.c_uint8 * 64)(*([255] * 64))
        py_virgin = bytearray(b"\xff" * 64)
        vectors = [bytes(range(start, start + 64)) for start in (0, 64, 128, 192)]
        vectors += [bytes(rng.choice((0, 0, 0, rng.randrange(256))) for _ in range(64)) for _ in range(200)]
        for raw in vectors:
            c_raw = (ctypes.c_uint8 * 64).from_buffer_copy(raw)
            output = (ctypes.c_uint8 * 64)()
            expected = self.reference(c_raw, c_virgin, output)
            classified = feedback.classify_counts(raw)
            self.assertEqual(classified, bytes(output))
            self.assertEqual(feedback.has_new_bits(classified, py_virgin)[0], expected)
            self.assertEqual(py_virgin, bytes(c_virgin))
