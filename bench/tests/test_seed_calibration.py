"""Replay scripted feedback through unmodified AFLNet save/calibration C code."""

import ctypes
from pathlib import Path
import random
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from bench.common import seed_feedback as cal
from bench.common.config import ROOT
from bench.common.seed_feedback import has_new_bits


def function(source, name):
    match = re.search(r"static (?:inline )?u8 " + name + r"\([^;]*?\)\s*\{", source, re.S)
    end, depth = match.end(), 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end]


@unittest.skipUnless(shutil.which("gcc-13") or shutil.which("gcc"), "C compiler required")
class OriginalCalibrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        source = (ROOT / "afl-fuzz.c").read_text()
        hnb = function(source, "has_new_bits").replace("has_new_bits(", "original_hnb(", 1)
        calibration = function(source, "calibrate_case").replace("calibrate_case(", "original_calibration(", 1)
        # The ordinary-queue branch is the original code, including admission,
        # checksum initialization, save-before-calibrate, and retained-on-failure.
        save = function(source, "save_if_interesting").split("  switch (fault) {")[0] + "return keeping;\n}\n"
        stubs = r'''
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "config.h"
#include "hash.h"
#undef MAP_SIZE
#define MAP_SIZE 64
#define WORD_SIZE_64 1
#define likely(x) (x)
#define unlikely(x) (x)
#define MAX(a,b) ((a)>(b)?(a):(b))
#define FATAL(...) abort()
enum { FAULT_NONE, FAULT_TMOUT, FAULT_CRASH, FAULT_ERROR, FAULT_NOINST, FAULT_NOBITS };
struct queue_entry {
  u8 *fname; u32 len, cal_failed, exec_cksum, bitmap_size, has_new_cov, var_behavior;
  u64 exec_us, handicap;
};
static struct queue_entry q, *queue_top=&q;
static u8 trace_bits[MAP_SIZE], virgin_bits[MAP_SIZE], var_bytes[MAP_SIZE];
static u8 *stage_name, fast_cal, dumb_mode, no_forkserver=1, resuming_fuzz, stop_soon, crash_mode;
static s32 stage_cur, stage_max;
static u32 exec_tmout, stats_update_freq=1, forksrv_pid, var_byte_count;
static u64 total_cal_us, total_cal_cycles, total_bitmap_size, total_bitmap_entries;
static u32 queued_with_cov, queued_variable, total_crashes, queued_paths, queue_cycle=1;
static u8 *out_dir=(u8*)"unused"; static void *kl_messages; static u32 messages_sent;
static int bitmap_changed, used, last_fault, hnb_count;
static u8 *inputs, *faults, hnb_log[64];
static u8 before_virgin[41][64], before_var[41][64];
static u32 timeouts[40], limits[40];
static void show_stats(void) {}
static void write_to_testcase(void *m, u32 n) {}
static void init_forkserver(char **a) {}
static u64 get_cur_time_us(void) { return 100; }
static u32 count_bytes(u8 *b) { u32 n=0; for(int i=0;i<64;i++) n+=!!b[i]; return n; }
static void update_bitmap_score(struct queue_entry *q) {}
static void mark_as_variable(struct queue_entry *q) { q->var_behavior=1; }
static u8 run_target(char **a, u32 timeout) {
  if(used>=40) abort();
  memcpy(before_virgin[used],virgin_bits,64); memcpy(before_var[used],var_bytes,64);
  timeouts[used]=timeout; limits[used]=stage_max;
  memcpy(trace_bits,inputs+used*64,64); return faults[used++];
}
static u8 *alloc_printf(const char *fmt, ...) { return (u8*)strdup("dummy/seed"); }
static u8 *describe_op(u8 hnb) { return (u8*)"dummy"; }
static u32 save_kl_messages_to_file(void *m,u8 *f,int a,u32 n) { return n; }
static void add_to_queue(u8 *f,u32 n,int a) { q.fname=f; q.len=n; }
static void update_state_aware_variables(struct queue_entry *q,int a) {}
static u8 state_aware_mode;
static void ck_free(void *p) { free(p); }
'''
        bridge = r'''
static u8 has_new_bits(u8 *v) { u8 n=original_hnb(v); hnb_log[hnb_count++]=n; return n; }
'''
        wrapper = r'''
static u8 calibrate_case(char **a,struct queue_entry *q,u8 *m,u32 h,u8 f) {
  return last_fault=original_calibration(a,q,m,h,f);
}
'''
        exports = r'''
void reset(u8 *v,u8 *b) { memcpy(virgin_bits,v,64); memcpy(var_bytes,b,64); }
u32 checksum(u8 *trace) { return hash32(trace,64,HASH_CONST); }
int reference(int initial,u8 *primary,u8 *samples,u8 *errors,int fast,u32 budget,u32 *result) {
  memset(&q,0,sizeof(q)); used=hnb_count=0; last_fault=-1;
  inputs=samples; faults=errors; fast_cal=fast; exec_tmout=budget;
  memcpy(trace_bits,primary,64);
  int kept=initial ? (last_fault=calibrate_case(0,&q,0,0,1),1) : save_if_interesting(0,0,0,FAULT_NONE);
  memcpy(before_virgin[used],virgin_bits,64); memcpy(before_var[used],var_bytes,64);
  result[0]=used; result[1]=last_fault; result[2]=q.exec_cksum;
  result[3]=q.has_new_cov; result[4]=q.var_behavior; result[5]=hnb_count;
  if(!initial && kept) free(q.fname);
  return kept;
}
void snapshot(int index,u8 *v,u8 *b) { memcpy(v,before_virgin[index],64); memcpy(b,before_var[index],64); }
u32 budget_at(int index) { return timeouts[index]; }
u32 limit_at(int index) { return limits[index]; }
u8 novelty_at(int index) { return hnb_log[index]; }
'''
        path = Path(cls.temporary.name)
        (path / "reference.c").write_text(stubs + hnb + bridge + calibration + wrapper + save + exports)
        compiler = shutil.which("gcc-13") or shutil.which("gcc")
        subprocess.run([compiler, "-O2", "-shared", "-fPIC", "-I", str(ROOT),
                        str(path / "reference.c"), "-o", str(path / "reference.so")], check=True, capture_output=True)
        cls.lib = ctypes.CDLL(str(path / "reference.so"))
        cls.lib.reference.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                     ctypes.c_int, ctypes.c_uint32, ctypes.c_void_p]
        cls.lib.checksum.restype = ctypes.c_uint32
        cls.lib.reset.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        cls.lib.snapshot.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def compare(self, initial, primary, samples, faults, virgin, variable, fast=False, budget=5000):
        expected_virgin = bytearray(virgin)
        self.lib.reset(bytes(virgin), bytes(variable))
        result = (ctypes.c_uint32 * 6)()
        kept = self.lib.reference(initial, primary, b"".join(samples), bytes(faults), fast, budget, result)
        novelty = []
        if initial:
            engine = cal.Calibration(True, fast=fast)
            self.assertEqual(kept, 1)
        else:
            self.assertEqual(cal.hash32(primary), self.lib.checksum(primary))
            hnb = has_new_bits(primary, virgin)[0]
            novelty.append(hnb)
            self.assertEqual(bool(kept), bool(hnb))
            engine = cal.Calibration(False, primary, hnb, fast) if hnb else None
        kinds = ["normal", "timeout", "crash", "infrastructure_error", "no_instrumentation", "no_new_bits"]
        for i in range(result[0]):
            cv, cb = (ctypes.c_uint8 * 64)(), (ctypes.c_uint8 * 64)()
            self.lib.snapshot(i, cv, cb)
            self.assertEqual(virgin, bytes(cv))
            self.assertEqual(variable, bytes(cb))
            self.assertEqual(engine.stage_max, self.lib.limit_at(i))
            self.assertEqual(self.lib.budget_at(i), cal.timeout_ms(budget, initial))
            event = engine.observe(samples[i], kinds[faults[i]], virgin, variable)
            if event["hnb"] is not None:
                novelty.append(event["hnb"])
        cv, cb = (ctypes.c_uint8 * 64)(), (ctypes.c_uint8 * 64)()
        self.lib.snapshot(result[0], cv, cb)
        self.assertEqual(virgin, bytes(cv))
        self.assertEqual(variable, bytes(cb))
        self.assertEqual(novelty, [self.lib.novelty_at(i) for i in range(result[5])])
        if engine:
            self.assertTrue(engine.done)
            self.assertEqual(engine.fault, kinds[result[1]])
            self.assertEqual(engine.checksum, result[2])
            self.assertEqual(engine.has_new_cov, bool(result[3]))
            self.assertEqual(engine.variable, bool(result[4]))
        else:
            self.assertEqual(result[0], 0)
            self.assertEqual(virgin, expected_virgin)
        return engine

    def test_scripted_normal_queue_and_every_shared_state_transition_match_original_c(self):
        rng = random.Random(420)
        virgin, variable = bytearray(b"\xff" * 64), bytearray(64)
        for number in range(100):
            trace = bytes(rng.choice((0, 0, 0, 1, 2, 4, 8, 16, 32, 64, 128)) for _ in range(64))
            samples = [trace] * 40
            faults = [0] * 40
            if number % 3 == 0:
                changed = bytearray(trace)
                changed[number % 64] = 2 if changed[number % 64] != 2 else 1
                samples[1:] = [bytes(changed)] * 39
            if number % 7 == 0:
                faults[number % 3] = 1 if number % 2 else 2
            with self.subTest(number=number):
                self.compare(number < 2, trace, samples, faults, virgin, variable,
                             fast=number % 2 == 1, budget=51 if number % 2 else 5000)

    def test_known_variable_bytes_do_not_extend_later_calibration(self):
        a, b = b"\x01" + bytes(63), b"\x02" + bytes(63)
        virgin, variable = bytearray(b"\xff" * 64), bytearray(64)
        first = self.compare(True, a, [a] + [b] * 39, [0] * 40, virgin, variable)
        self.assertEqual(first.attempts, 40)
        second = self.compare(True, a, [a] + [b] * 39, [0] * 40, virgin, variable, fast=True)
        self.assertEqual(second.attempts, 3)
        self.assertEqual(second.fault, "no_new_bits")
        self.assertTrue(second.variable)

    def test_empty_feedback_and_abort_after_partial_calibration_match_original_c(self):
        a, b = b"\x01" + bytes(63), b"\x02" + bytes(63)
        for initial in (True, False):
            for samples, faults in (([bytes(64)] * 40, [0] * 40), ([a, b] + [a] * 38, [0, 0, 1] + [0] * 37)):
                with self.subTest(initial=initial, faults=faults[:3]):
                    self.compare(initial, a, samples, faults, bytearray(b"\xff" * 64), bytearray(64))


class CalibrationEdgeTests(unittest.TestCase):
    def test_zero_checksum_sentinel_is_not_replaced_by_sha_equality(self):
        trace = b"\x01" + bytes(63)
        virgin, variable = bytearray(b"\xff" * 64), bytearray(64)
        with mock.patch.object(cal, "hash32", return_value=0):
            engine = cal.Calibration(False, trace, 2, fast=True)
            for _ in range(3):
                self.assertIsNone(engine.observe(trace, "normal", virgin, variable)["hnb"])
            self.assertEqual(engine.fault, "no_new_bits")
            self.assertEqual(virgin, b"\xff" * 64)

    def test_modified_calibration_constants_are_rejected(self):
        source, config, hashing = [(ROOT / name).read_text() for name in ("afl-fuzz.c", "config.h", "hash.h")]
        self.assertEqual(len(cal.semantics_sha256(source, config, hashing)), 64)
        with self.assertRaisesRegex(ValueError, "CAL_CYCLES"):
            cal.semantics_sha256(source, config.replace("CAL_CYCLES          8", "CAL_CYCLES          9"), hashing)
