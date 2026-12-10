"""Regression checks for extract_response_codes_dtls12() in aflnet.c."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]

HARNESS = r"""
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "types.h"
#include "alloc-inl.h"
#include "aflnet.h"

int main(void) {
  unsigned int count = 0;
  unsigned int *codes = NULL;

  /* 1. Single 13-byte zero-length Handshake record: must terminate and mark malformed. */
  unsigned char zero_one[13] = {
    22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
  };
  codes = extract_response_codes_dtls12(zero_one, sizeof(zero_one), &count);
  assert(count == 2);
  assert(codes[0] == 0);
  assert(codes[1] == ((22u << 8) + 254u));
  ck_free(codes);

  /* 2. Two back-to-back zero-length records (26 bytes): must advance by 13 each time. */
  unsigned char zero_two[26] = {
    22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    23, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
  };
  codes = extract_response_codes_dtls12(zero_two, sizeof(zero_two), &count);
  assert(count == 3);
  assert(codes[0] == 0);
  assert(codes[1] == ((22u << 8) + 254u));
  assert(codes[2] == ((23u << 8) + 255u));
  ck_free(codes);

  /* 3. Truncated record (declared length 100 > remaining 2 bytes): must stop cleanly. */
  unsigned char trunc[15] = {
    22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 100, 0x01, 0x02
  };
  codes = extract_response_codes_dtls12(trunc, sizeof(trunc), &count);
  assert(count == 2);
  assert(codes[0] == 0);
  assert(codes[1] == ((22u << 8) + 254u));
  ck_free(codes);

  /* 4. Two valid records back-to-back: CCS (len=1, type=1) + Alert (len=2, type=40). */
  unsigned char two_valid[14 + 15] = {
    20, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1,
    21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40
  };
  codes = extract_response_codes_dtls12(two_valid, sizeof(two_valid), &count);
  assert(count == 3);
  assert(codes[0] == 0);
  assert(codes[1] == ((20u << 8) + 1u));
  assert(codes[2] == ((21u << 8) + 40u));
  ck_free(codes);

  return 0;
}
"""


class DTLS12ParserTests(unittest.TestCase):
    def test_zero_length_truncated_and_chained_records_do_not_loop_or_overread(self):
        compiler = shutil.which("gcc-13") or shutil.which("gcc")
        if compiler is None:
            self.skipTest("No C compiler available")
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            harness = work / "harness.c"
            binary = work / "harness"
            harness.write_text(HARNESS)
            subprocess.run(
                [compiler, "-O1", "-g", "-fsanitize=address,undefined",
                 "-I", str(ROOT), str(harness), str(ROOT / "aflnet.c"),
                 "-o", str(binary)],
                check=True,
                timeout=30,
            )
            subprocess.run([str(binary)], check=True, timeout=5)


if __name__ == "__main__":
    unittest.main()
