"""Read the target TOML and validate it before any Docker mutation."""

import getopt
import math
from pathlib import Path
import re
import string
import tomllib

from .targets import TARGETS, binary, build_root


ROOT = Path(__file__).resolve().parents[2]
SUPPORTED_TARGETS = {"live555", *TARGETS}
PLACEHOLDERS = {"input_dir", "run_dir"}


class ConfigError(ValueError):
    pass


def text(value, field):
    if not isinstance(value, str) or not value or "\0" in value:
        raise ConfigError(f"{field} must be a nonempty string without NUL")
    try:
        for unused, name, spec, conversion in string.Formatter().parse(value):
            if name is not None and (name not in PLACEHOLDERS or spec or conversion):
                raise ConfigError(f"Unsupported placeholder in {field}: {name}")
    except ValueError as error:
        raise ConfigError(f"Invalid template in {field}: {error}") from error


def arguments(value, field):
    if not isinstance(value, list):
        raise ConfigError(f"{field} must be a TOML array, not a shell command string")
    for item in value:
        text(item, field)


def positive(value, field, integer=False):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ConfigError(f"{field} must be finite and positive")
    if integer and not isinstance(value, int):
        raise ConfigError(f"{field} must be an integer")


def exact_keys(table, required, name, optional=()):
    if not isinstance(table, dict):
        raise ConfigError(f"{name} must be a TOML table")
    missing, extra = required - table.keys(), table.keys() - required - set(optional)
    if missing or extra:
        raise ConfigError(f"{name}: missing keys {sorted(missing)}, unknown keys {sorted(extra)}")


def validate(config):
    exact_keys(config, {"bench", "rebuild"}, "config")
    bench = config["bench"]
    exact_keys(bench, {"desc", "instances", "afl_fuzz_args", "target", "target_args",
                       "workdir", "env", "startup_timeout_seconds", "shutdown_timeout_seconds",
                       "stalled_timeout_seconds", "coverage"}, "bench", {"launch_interval_seconds"})
    interval = bench.get("launch_interval_seconds", 0)
    if (isinstance(interval, bool) or not isinstance(interval, (int, float)) or
            not math.isfinite(interval) or interval < 0):
        raise ConfigError("bench.launch_interval_seconds must be finite and nonnegative")
    positive(bench["instances"], "bench.instances", integer=True)
    if not 1 <= bench["instances"] <= 128:
        raise ConfigError("bench.instances must be between 1 and 128")
    for field in ("desc", "target", "workdir"):
        text(bench[field], f"bench.{field}")
    for field in ("afl_fuzz_args", "target_args"):
        arguments(bench[field], f"bench.{field}")
    try:
        options, trailing = getopt.getopt(bench["afl_fuzz_args"], "i:f:m:t:T:nCB:S:M:x:QN:D:W:w:e:P:Fc:l:o:dq:s:EKR")
    except getopt.GetoptError as error:
        raise ConfigError(f"Invalid afl_fuzz_args: {error}") from error
    if trailing:
        raise ConfigError("afl_fuzz_args must not contain a target command or positional arguments")
    # -o, -M, -S and -d are managed by the runner according to instance count.
    forbidden = {"-o", "-M", "-S", "-d"}
    if any(option in forbidden for option, unused in options):
        raise ConfigError("afl_fuzz_args contains output/sync flags managed by aflnet_bench")
    if not {"-i", "-N", "-P"} <= {option for option, unused in options}:
        raise ConfigError("afl_fuzz_args requires -i, -N and -P")
    selected = dict(options)
    address = re.fullmatch(r"(tcp|udp)://127\.0\.0\.1/([0-9]+)", selected["-N"])
    if not address or not 1 <= int(address[2]) <= 65535:
        raise ConfigError("-N requires tcp/udp://127.0.0.1/<valid port>")
    if len(options) != len(dict(options)):
        raise ConfigError("Duplicate AFL options are not supported")
    for field in ("startup_timeout_seconds", "shutdown_timeout_seconds", "stalled_timeout_seconds"):
        positive(bench[field], f"bench.{field}")
    if not isinstance(bench["env"], dict):
        raise ConfigError("bench.env must be a string-valued table")
    for name, value in bench["env"].items():
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) or not isinstance(value, str) or "\0" in value:
            raise ConfigError(f"Invalid environment entry: {name}")
    coverage = bench["coverage"]
    exact_keys(coverage, {"desc", "target", "target_args", "replayer", "replay_args",
                          "per_sample_timeout_seconds", "sample_every", "source_root"}, "bench.coverage")
    for field in ("desc", "target", "replayer", "source_root"):
        text(coverage[field], f"bench.coverage.{field}")
    for field in ("target_args", "replay_args"):
        arguments(coverage[field], f"bench.coverage.{field}")
    if len(coverage["replay_args"]) != 4 or coverage["replay_args"][:2] != [selected["-P"], address[2]]:
        raise ConfigError("coverage replay protocol/port must match fuzzing; provide both replay timeouts")
    expected_transport = "udp" if selected["-P"] in {"DNS", "DTLS12", "SIP"} else "tcp"
    if address[1] != expected_transport:
        raise ConfigError("Fuzzing transport disagrees with aflnet-replay protocol transport")
    if any(not item.isdecimal() or int(item) <= 0 for item in coverage["replay_args"][2:]):
        raise ConfigError("Replay timeouts must be positive decimal integers")
    timeout = coverage["per_sample_timeout_seconds"]
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout < 0:
        raise ConfigError("bench.coverage.per_sample_timeout_seconds must be finite and nonnegative; 0 disables the limit")
    positive(coverage["sample_every"], "bench.coverage.sample_every", integer=True)
    for field in ("target", "replayer", "source_root"):
        if not Path(coverage[field]).is_absolute():
            raise ConfigError(f"bench.coverage.{field} must be an absolute container path")
    if not Path(bench["target"]).is_absolute():
        raise ConfigError("bench.target must be an absolute container path")
    if not Path(bench["workdir"]).is_absolute() and bench["workdir"] != "{run_dir}":
        raise ConfigError("bench.workdir must be an absolute container path or {run_dir}")
    exact_keys(config["rebuild"], {"desc"}, "rebuild")
    text(config["rebuild"]["desc"], "rebuild.desc")
    return config


def load(target, root=ROOT):
    if target not in SUPPORTED_TARGETS:
        raise ConfigError(f"Unsupported target: {target}; choose from {', '.join(sorted(SUPPORTED_TARGETS))}")
    path = root / "bench" / target / "config.toml"
    try:
        config = validate(tomllib.loads(path.read_text()))
        if target in TARGETS:
            bench, expected = config["bench"], TARGETS[target]
            options, unused = getopt.getopt(bench["afl_fuzz_args"], "i:f:m:t:T:nCB:S:M:x:QN:D:W:w:e:P:Fc:l:o:dq:s:EKR")
            selected = dict(options)
            if (selected["-P"] != expected[1] or selected["-N"] != f"{expected[2]}://127.0.0.1/{expected[3]}" or
                    bench["target"] != str(binary(target, "fuzz")) or
                    bench["coverage"]["target"] != str(binary(target, "coverage")) or
                    bench["coverage"]["source_root"] != str(build_root(target) / "coverage/source") or
                    bench["env"].get("AFLNET_BENCH_TARGET") != target):
                raise ConfigError(f"{target} config disagrees with its target adapter")
        return config
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ConfigError(f"Cannot read {path}: {error}") from error


def image_name(target, tag):
    if target not in SUPPORTED_TARGETS or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", tag):
        raise ConfigError("Invalid target or Docker tag")
    return f"aflnet-{target}:{tag}"
