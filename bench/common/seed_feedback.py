"""Pure AFLNet feedback classification, queue calibration and source compatibility."""

import hashlib
import re
import struct


CLASSES = frozenset((0, 1, 2, 4, 8, 16, 32, 64, 128))
COUNT_CLASSES = bytes(0 if n == 0 else 1 if n == 1 else 2 if n == 2 else 4 if n == 3
                      else 8 if n < 8 else 16 if n < 16 else 32 if n < 32
                      else 64 if n < 128 else 128 for n in range(256))


def classify_counts(raw):
    return bytes(raw).translate(COUNT_CLASSES)


def validate_bitmap(trace, size):
    if len(trace) != size or not set(trace).issubset(CLASSES):
        raise ValueError("Invalid classified AFL bitmap")


def has_new_bits(trace, virgin):
    """Return AFL's 0/1/2, mutate virgin, and describe every newly seen bit."""
    validate_bitmap(trace, len(virgin))
    result, changes = 0, []
    for position, count_class in enumerate(trace):
        previous = virgin[position]
        if count_class & previous:
            new_position = previous == 255
            result = max(result, 2 if new_position else 1)
            changes.append({"position": position, "count_class": count_class,
                            "new_position": new_position})
            virgin[position] = previous & ~count_class
    return result, changes


CAL_CYCLES = 8
CAL_CYCLES_LONG = 40
HASH_CONST = 0xa5b35705


def hash32(trace):
    """The original hash.h x86_64 hash, including its 32-bit return truncation."""
    if len(trace) % 8:
        raise ValueError("AFL bitmap length must be divisible by eight")
    mask = (1 << 64) - 1
    h = HASH_CONST ^ len(trace)
    for (k,) in struct.iter_unpack("<Q", trace):
        k = k * 0x87c37b91114253d5 & mask
        k = ((k << 31) | (k >> 33)) & mask
        k = k * 0x4cf5ad432745937f & mask
        h ^= k
        h = ((h << 27) | (h >> 37)) & mask
        h = (h * 5 + 0x52dce729) & mask
    h ^= h >> 33
    h = h * 0xff51afd7ed558ccd & mask
    h ^= h >> 33
    h = h * 0xc4ceb9fe1a85ec53 & mask
    h ^= h >> 33
    return h & 0xffffffff


def semantics_sha256(source, config, hashing):
    """Pin the classifier, novelty, save/calibration, constants and hash code."""
    table = re.search(r"static const u8 count_class_lookup8\[256\]\s*=\s*\{.*?\};", source, re.S)
    if table is None:
        raise ValueError("Image lacks the supported AFL count classifier")
    functions = [table.group()]
    for name in ("has_new_bits", "calibrate_case", "save_if_interesting"):
        match = re.search(r"static (?:inline )?u8 " + name + r"\([^;]*?\)\s*\{", source, re.S)
        if not match:
            raise ValueError(f"Missing AFL function: {name}")
        end, depth = match.end(), 1
        while depth:
            depth += (source[end] == "{") - (source[end] == "}")
            end += 1
        functions.append(source[match.start():end])
    for name, expected in (("CAL_CYCLES", 8), ("CAL_CYCLES_LONG", 40),
                           ("CAL_TMOUT_ADD", 50), ("CAL_TMOUT_PERC", 125), ("HASH_CONST", HASH_CONST)):
        match = re.search(r"^#define\s+" + name + r"\s+(0x[0-9a-fA-F]+|[0-9]+)\b", config, re.M)
        if not match or int(match[1], 0) != expected:
            raise ValueError(f"Unsupported AFL calibration constant: {name}")
    text = "\n".join([*functions, config, hashing])
    return hashlib.sha256(text.encode()).hexdigest()


def timeout_ms(base_ms, initial):
    return base_ms if initial else max(base_ms + 50, base_ms * 125 // 100)


class Calibration:
    """One calibrate_case call; virgin/variable maps are shared across all calls."""

    def __init__(self, initial, primary_trace=None, primary_hnb=None, fast=False):
        self.checksum = 0 if initial else hash32(primary_trace)
        self.first_run = self.checksum == 0
        self.first_trace = bytes(primary_trace) if self.checksum else None
        self.stage_max = 3 if fast else CAL_CYCLES
        self.attempts = self.successes = self.new_bits = 0
        self.variable = self.done = False
        self.fault = None
        self.has_new_cov = primary_hnb == 2

    def observe(self, trace, kind, virgin, var_bytes):
        if self.done:
            raise ValueError("Observation after calibration completed")
        stage = self.attempts
        self.attempts += 1
        result = {"checksum": None, "hnb": None, "new_feedback": [],
                  "new_variable_positions": []}
        if kind != "normal":
            self.fault, self.done = kind, True
        elif stage == 0 and not any(trace):
            self.fault, self.done = "no_instrumentation", True
        else:
            checksum = result["checksum"] = hash32(trace)
            if self.checksum != checksum:
                result["hnb"], result["new_feedback"] = has_new_bits(trace, virgin)
                self.new_bits = max(self.new_bits, result["hnb"])
                if self.checksum:
                    for position, (before, after) in enumerate(zip(self.first_trace, trace)):
                        if not var_bytes[position] and before != after:
                            var_bytes[position] = 1
                            result["new_variable_positions"].append(position)
                            self.stage_max = CAL_CYCLES_LONG
                    self.variable = True
                else:
                    self.checksum, self.first_trace = checksum, bytes(trace)
            self.successes += 1
            if self.attempts == self.stage_max:
                self.fault = "no_new_bits" if self.first_run and not self.new_bits else "normal"
                self.done = True
        # abort_calibration also sets has_new_cov and marks variable behavior.
        if self.done and self.new_bits == 2:
            self.has_new_cov = True
        return result

    def summary(self):
        return {"attempts": self.attempts, "successful_cycles": self.successes,
                "stage_max": self.stage_max, "exec_cksum": self.checksum,
                "first_run": self.first_run, "new_bits": self.new_bits,
                "variable": self.variable, "has_new_cov": self.has_new_cov,
                "cal_failed": int(not self.done or self.fault not in {"normal", "no_new_bits"}),
                "complete": self.done, "fault": self.fault}
