"""Build two independent variants from checksum-locked local target archives."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

from .sources import check, extract
from .targets import COVERAGE_PATCHES, TARGETS, binary, build_root


ROOT = Path(__file__).resolve().parents[2]


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def patches_for_variant(target, variant):
    for patch in sorted((ROOT / "bench" / target / "patches").glob("*.patch")):
        if variant != "coverage" and patch.name in COVERAGE_PATCHES.get(target, ()):
            continue
        yield patch


def compiler(directory, real, flags, hook, cxx=False, coverage=False):
    """Enforce instrumentation even in old makefiles which overwrite CFLAGS."""
    path = directory / ("cxx" if cxx else "cc")
    path.write_text("#!/usr/bin/python3\nimport os, sys\n"
                    f"command = {str(real)!r}\nflags = {flags!r}\n"
                    "args = sys.argv[1:]\n"
                    "link = not any(x in args for x in ('-c', '-E', '-S', '-shared', '-r', '-v', '-V', '--version', '-dumpversion', '-dumpmachine'))\n"
                    f"extra = [{str(hook)!r}, '-Wl,--wrap=chroot', '-Wl,--wrap=main', '-pthread'] if link else []\n"
                    f"extra += ['-Wl,--wrap=close', '-Wl,--wrap=closefrom'] if link and {coverage!r} else []\n"
                    "os.execv(command, [command, *flags, *args, *extra])\n")
    path.chmod(0o755)
    return str(path)


def build(target, variant, output, tools, jobs):
    directory = output / variant
    directory.mkdir()
    local = ROOT / "bench" / target
    sources = check(local)
    for entry in sources:
        extract(local / "src" / f"{entry['name']}.tar.gz", directory / entry["name"])
    source = directory / "source"
    env = os.environ.copy()
    env.update(AFL_PATH=str(tools), AFL_CC="clang-18", AFL_CXX="clang++-18",
               AFL_DONT_OPTIMIZE="1", CONFIG_SITE="/dev/null")
    env.pop("AFL_USE_ASAN", None)
    env.pop("AFL_USE_MSAN", None)
    hook = directory / "target-runtime.o"
    with (directory / "build.log").open("w") as log:
        def run(argv, cwd=source, overrides=None):
            log.write(json.dumps({"argv": list(map(str, argv)), "cwd": str(cwd)}) + "\n")
            log.flush()
            subprocess.run(list(map(str, argv)), cwd=cwd, env=env if overrides is None else {**env, **overrides},
                           stdout=log, stderr=log, check=True)

        run(["gcc-13", "-c", ROOT / "bench/common/target_runtime.c", "-o", hook,
             *(["-DAFLNET_COVERAGE_STOP"] if variant == "coverage" else [])], directory)
        flags = ["-g", "-O1", "-fcommon"]
        if variant == "coverage":
            flags += ["--coverage", "-fprofile-update=atomic"]
            cc, cxx = "/usr/bin/gcc-13", "/usr/bin/g++-13"
        else:
            flags += ["-Wno-error=implicit-function-declaration", "-Wno-error=incompatible-pointer-types",
                      "-Wno-error=int-conversion"]
            if target == "bftpd":
                # Its Autoconf 2.13 probe uses main(){...}; Clang 18 treats
                # implicit int as an error even when the compiler works.
                flags += ["-Wno-error=implicit-int"]
            cc, cxx = tools / "afl-clang-fast", tools / "afl-clang-fast++"
        env["CC"] = compiler(directory, cc, flags, hook, coverage=variant == "coverage")
        env["CXX"] = compiler(directory, cxx, flags, hook, cxx=True, coverage=variant == "coverage")
        env["CFLAGS"] = env["CXXFLAGS"] = "-g -O1 -fcommon"
        make = ["make", f"-j{jobs}", f"CC={env['CC']}", f"CXX={env['CXX']}"]
        for patch in patches_for_variant(target, variant):
            # Dependency patches are explicitly named and never applied to target sources.
            dependency = {"pjproject.patch": "pjproject", "ffmpeg.patch": "ffmpeg"}.get(patch.name)
            cwd = directory / dependency if dependency else source
            run(["patch", "--batch", "--fuzz=0", "-p1", "-i", patch], cwd)
        if target == "bftpd":
            run(["sh", "configure"])
            run(make)
        elif target == "lightftp":
            run(make, source / "Source/Release")
        elif target == "proftpd":
            run(["sh", "configure", "--enable-devel=nodaemon:nofork"])
            run(make)
        elif target == "pureftpd":
            run(["sh", "autogen.sh"])
            run(["sh", "configure", "--without-privsep", "--without-capabilities", "--without-tls"])
            run(make)
        elif target == "exim":
            # The pinned commit is tag exim-4_89. Git archives omit .git and
            # generated release files; reversion supports this release input.
            (source / "src/src/version.sh").write_text(
                f'EXIM_RELEASE_VERSION="{sources[0]["release_version"]}"\n'
                'EXIM_VARIANT_VERSION=""\nEXIM_COMPILE_NUMBER="0"\n')
            local_make = source / "src/Local/Makefile"
            local_make.parent.mkdir(exist_ok=True)
            content = (source / "src/src/EDITME").read_text()
            # Last assignment wins in make; the original EDITME remains in the pristine archive.
            content += "\nBIN_DIRECTORY=/opt/aflnet-state/bin\nCONFIGURE_FILE=/opt/aflnet-state/exim.conf\n"
            content += "EXIM_USER=ubuntu\nEXIM_MONITOR=\nSPOOL_DIRECTORY=/opt/aflnet-state/spool\n"
            local_make.write_text(content)
            run(make, source / "src")
        elif target == "openssh":
            dependency = directory / "openssl-1.0.2"
            prefix = directory / "openssl-install"
            # This dependency is intentionally uninstrumented in both variants.
            plain = {"CC": "/usr/bin/gcc-13", "CFLAGS": "-O1 -fcommon", "CXX": "/usr/bin/g++-13"}
            run(["./config", "no-shared", f"--prefix={prefix}"], dependency, plain)
            run(["make", f"-j{jobs}"], dependency, plain)
            run(["make", "install_sw"], dependency, plain)
            shutil.copy2(local / "assets/rand.inc", source / "rand.inc")
            run(["autoreconf", "-fi"])
            run(["./configure", f"--with-ssl-dir={prefix}", f"--prefix={directory / 'install'}",
                 "--with-privsep-path=/opt/aflnet-state/empty", "--with-sandbox=no", "--with-privsep-user=ubuntu"],
                overrides={"ac_cv_func_arc4random": "no", "ac_cv_func_arc4random_buf": "no",
                           "ac_cv_func_arc4random_uniform": "no",
                           # This pinned OpenSSH preserves AFL fd 198/199 in
                           # its own closefrom(); modern glibc's version does not.
                           "ac_cv_func_closefrom": "no"})
            run(make)
            run([*make, "ssh-keygen"])
        elif target == "openssl":
            run(["./config", "no-shared", "--with-rand-seed=none"])
            run([*make, "include/openssl/configuration.h", "include/openssl/opensslv.h",
                 "include/crypto/bn_conf.h", "include/crypto/dso_conf.h"])
            run([*make, "apps/openssl"])
        elif target == "dcmtk":
            run(["cmake", "-S", ".", "-B", "build", f"-DCMAKE_C_COMPILER={env['CC']}",
                 f"-DCMAKE_CXX_COMPILER={env['CXX']}", "-DDCMTK_WITH_OPENSSL=OFF", "-DDCMTK_WITH_TIFF=OFF",
                 "-DDCMTK_WITH_PNG=OFF", "-DDCMTK_WITH_XML=OFF", "-DDCMTK_WITH_SNDFILE=OFF"])
            run(["cmake", "--build", "build", "--target", "dcmqrscp", "-j", str(jobs)])
        elif target == "dnsmasq":
            run([*make, "COPTS=-DNO_DHCP -DNO_TFTP -DNO_DBUS -DNO_LUA -DNO_IDN"])
        elif target == "tinydtls":
            common = "-g -O1 -DLOG_LEVEL_DTLS=LOG_LEVEL_INFO"
            run([*make, f"CFLAGS={common} -I. -Iposix", "libtinydtls.a"])
            run([*make, f"CFLAGS={common} -I. -I.. -I../posix", "dtls-server"], source / "tests")
        elif target == "kamailio":
            run([*make, "MEMPKG=sys", "cfg"])
            run([*make, "all"])
            dependency = directory / "pjproject"
            plain = {"CC": "/usr/bin/gcc-13", "CXX": "/usr/bin/g++-13", "CFLAGS": "-O1 -fcommon"}
            run(["./configure", "--disable-video", "--disable-sound", "--disable-ssl"], dependency, plain)
            run(["make", "dep"], dependency, plain)
            run(["make", f"-j{jobs}"], dependency, plain)
        elif target == "forked-daapd":
            dependency = directory / "ffmpeg"
            prefix = directory / "ffmpeg-install"
            plain = {"CC": "/usr/bin/gcc-13", "CXX": "/usr/bin/g++-13", "CFLAGS": "-O1 -fcommon"}
            run(["./configure", f"--prefix={prefix}", "--disable-programs", "--disable-doc",
                 # FFmpeg uses its own lowercase compiler settings, not CC/CXX.
                 f"--cc={plain['CC']}", f"--cxx={plain['CXX']}", f"--host-cc={plain['CC']}",
                 "--disable-x86asm", "--disable-autodetect", "--enable-shared", "--disable-static"], dependency, plain)
            run(["make", f"-j{jobs}"], dependency, plain)
            run(["make", "install"], dependency, plain)
            env["PKG_CONFIG_PATH"] = str(prefix / "lib/pkgconfig")
            env["LD_LIBRARY_PATH"] = str(prefix / "lib")
            env["CFLAGS"] += " -DSQLITE_CORE"
            run(["autoreconf", "-fi"])
            run(["./configure", "--prefix=/usr", "--sysconfdir=/etc", "--localstatedir=/opt/aflnet-state",
                 "--disable-mpd", "--disable-itunes", "--disable-lastfm", "--disable-spotify",
                 "--disable-verification", "--disable-webinterface", "--without-libwebsockets",
                 "--disable-shared", "--enable-static"])
            run([*make, "-C", "src", "SMARTPL2SQL.c", "SMARTPL.c", "DAAP2SQL.c", "DAAPLexer.c", "RSPLexer.c", "RSP2SQL.c"])
            # The imported patch links sqlext.c into the daemon. The separate
            # shared SQLite module is unused and conflicts with --disable-shared.
            # Use all so Automake generates BUILT_SOURCES before compiling.
            run([*make, "-C", "src"])
        else:
            raise ValueError(f"No build recipe for {target}")
    product = source / TARGETS[target][4]
    if not product.is_file() or not os.access(product, os.X_OK):
        raise RuntimeError(f"Build produced no executable: {product}")
    if variant == "fuzz" and b"__AFL_SHM_ID" not in product.read_bytes():
        raise RuntimeError(f"Target lacks AFL instrumentation: {product}")
    # Configure/CMake compiler probes are executable programs too. Their
    # temporary sources are removed by the build system and must not pollute
    # target coverage totals or cause gcovr missing-source errors.
    discarded = []
    if variant == "coverage":
        for path in source.rglob("*.gcda"):
            path.unlink()
        for path in source.rglob("*.gcno"):
            if ("conftest" in path.name or path.name.startswith("cmTC_") or
                    any(part in {"CMakeScratch", "CMakeTmp", "CompilerIdC", "CompilerIdCXX"} for part in path.parts)):
                discarded.append(str(path.relative_to(source)))
                path.unlink()
    notes = list(source.rglob("*.gcno"))
    if variant == "coverage" and not notes:
        raise RuntimeError("Coverage build generated no .gcno files")
    # Targets drop privileges after authentication. Permit their gcov writers to
    # create .gcda alongside .gcno, without changing pristine source inputs.
    if variant == "coverage":
        for path in [source, *(p for p in source.rglob("*") if p.is_dir())]:
            path.chmod(path.stat().st_mode | 0o777)
    return {"status": "PASS", "binary": str(product), "sha256": sha256(product),
            "source": str(source), "gcno_files": len(notes), "log": str(directory / "build.log"),
            "sources": sources, "compiler_flags": flags, "runtime_hook_sha256": sha256(hook),
            "discarded_configure_probe_notes": discarded}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=sorted(TARGETS))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--aflnet-bin", type=Path, default=ROOT)
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    output = args.output.resolve() if args.output else build_root(args.target)
    if output.exists():
        parser.error(f"Output directory exists: {output}")
    check(ROOT / "bench" / args.target)
    output.mkdir(parents=True)
    started = time.monotonic()
    result = {"status": "FAIL", "target": args.target, "variants": {}}
    try:
        for variant in ("fuzz", "coverage"):
            result["variants"][variant] = build(args.target, variant, output, args.aflnet_bin.resolve(), args.jobs)
        result["status"] = "PASS"
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        result["reason"] = str(error)
        print(f"Target build failed: {error}; logs: {output}", file=sys.stderr)
        result["failure_logs"] = []
        for relative in ("build.log", "source/config.log", "ffmpeg/ffbuild/config.log"):
            path = output / variant / relative
            if path.is_file():
                result["failure_logs"].append(str(path))
                # Docker discards the failed build layer. Surface the compiler
                # diagnostics in the host build.log instead of only its path.
                print(f"--- {path} (last 60 lines) ---", file=sys.stderr)
                print("\n".join(path.read_text(errors="replace").splitlines()[-60:]), file=sys.stderr)
    finally:
        result["duration_seconds"] = time.monotonic() - started
        (output / "build.json").write_text(json.dumps(result, indent=2) + "\n")
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
