"""Private target state and sidecars; no host paths or process-name cleanup."""

import ctypes
import fcntl
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
import traceback

from bench.common.targets import binary


STATE = Path("/opt/aflnet-state")
ROOT = Path("/opt/aflnet/bench")


def exim_group_members(group, session, proc=Path("/proc")):
    """Find live members of the process group/session registered by this adapter."""
    members = []
    for entry in proc.iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            fields = (entry / "stat").read_text().rsplit(")", 1)[1].split()
            if int(fields[2]) != group or fields[0] in "ZX":
                continue
            # Exim drops uid, making ns/mnt links ptrace-protected even for
            # container root without SYS_PTRACE. pgrp/session in stat remain
            # readable; check the session captured before Exim's main instead.
            if int(fields[3]) != session:
                raise RuntimeError("Exim iteration group belongs to a different session")
            members.append(int(entry.name))
        except (FileNotFoundError, ProcessLookupError):
            pass
    return members


def retire_exim_iteration():
    # The runtime wrapper makes each daemon invocation its own process group.
    # AFL waits for the daemon, but its SMTP/delivery children can outlive it.
    # Stop those children before deleting any files they may still be using.
    parent = os.getppid()
    group = os.getpgid(parent)
    session = os.getsid(parent)
    if group != parent:
        raise RuntimeError("Exim daemon does not own its iteration process group")
    record = STATE / "exim-iteration.json"
    namespace = os.readlink("/proc/self/ns/mnt")
    if record.exists():
        previous = json.loads(record.read_text())
        old_group = previous["pgid"]
        old_session = previous["sid"]
        if old_group <= 1 or old_session <= 1 or old_group == group or previous["mount_namespace"] != namespace:
            raise RuntimeError("Refusing to clean an unowned Exim iteration group")
        deadline = time.monotonic() + 5
        while exim_group_members(old_group, old_session):
            if time.monotonic() >= deadline:
                raise RuntimeError("Previous Exim iteration left live children")
            try:
                os.killpg(old_group, signal.SIGKILL)
            except ProcessLookupError:
                pass
            time.sleep(.01)
    record.write_text(json.dumps({"pgid": group, "sid": session, "mount_namespace": namespace}))


def reset(target, *, iteration=False):
    marker = json.loads((STATE / "adapter.json").read_text())
    if marker["target"] != target:
        raise RuntimeError("Target state belongs to a different adapter")
    if target == "exim" and iteration:
        retire_exim_iteration()
    # Called in the target child before main, after the AFL forkserver forks.
    # Never reset state under a running server or remove archived queue files.
    with (STATE / ".reset.lock").open("a+b") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        for name in ("ftpshare", "spool", "db", "ACME_STORE"):
            path = STATE / name
            if path.is_symlink():
                raise RuntimeError(f"Refusing to reset a symlink: {path}")
            if path.exists():
                shutil.rmtree(path)
            path.mkdir(mode=0o777)
            path.chmod(0o777)
        for name in ("input", "msglog", "db", "log"):
            path = STATE / "spool" / name
            path.mkdir(mode=0o777)
            path.chmod(0o777)
        for name in ("proftpd.scoreboard", "proftpd.scoreboard.lck", "proftpd.pid", "bftpdutmp", "exim.pid"):
            (STATE / name).unlink(missing_ok=True)


def write(name, content):
    (STATE / name).write_text(content)


def prepare(target, variant, target_root=ROOT):
    assets = target_root / target / "assets"
    STATE.mkdir(exist_ok=True)
    for path in assets.iterdir():
        if path.is_dir():
            shutil.copytree(path, STATE / path.name, dirs_exist_ok=True)
        else:
            shutil.copy2(path, STATE / path.name)
    for name in ("tmp", "run", "empty", "MP3"):
        (STATE / name).mkdir(exist_ok=True)
    STATE.chmod(0o755)
    (STATE / "tmp").chmod(0o1777)
    write("adapter.json", json.dumps({"target": target, "variant": variant}))
    # Store the exact effective config beside original imported assets.
    replacements = {
        "/home/ubuntu/experiments/dcmtk/build/bin/ACME_STORE": "/opt/aflnet-state/ACME_STORE",
        "/home/ubuntu/experiments/MP3": "/opt/aflnet-state/MP3",
        "/home/ubuntu/experiments/db": "/opt/aflnet-state/db",
        "/home/ubuntu/experiments/forked-daapd.log": "/opt/aflnet-state/forked-daapd.log",
        "/home/ubuntu/certificate": "/opt/aflnet-state/certificate",
        "/home/ubuntu/ftpshare": "/opt/aflnet-state/ftpshare",
        "/home/ubuntu/": "/opt/aflnet-state/",
        "<Anonymous ~ftp>": "<Anonymous /opt/aflnet-state/ftpshare>",
        'DO_CHROOT="yes"': 'DO_CHROOT="no"',
        'LOG_WTMP="yes"': 'LOG_WTMP="no"',
    }
    if target == "bftpd":
        # With chroot disabled, '/' is the container root. BFTPD applies
        # AUTO_CHDIR after ROOTDIR, so preserve its private writable directory.
        replacements['AUTO_CHDIR="/"'] = 'AUTO_CHDIR="/opt/aflnet-state/ftpshare"'
    if target == "proftpd":
        # Only loopback exists in each instance's network namespace. Resolving
        # the container hostname leaves ProFTPD with no valid default server.
        replacements["DefaultServer\t\t\ton"] = (
            "DefaultServer\t\t\ton\nDefaultAddress\t\t\t127.0.0.1")
    changes = []
    for path in STATE.iterdir():
        if path.suffix not in {".conf", ".cfg"}:
            continue
        content = path.read_text()
        for old, new in replacements.items():
            if old in content:
                changes.append({"file": path.name, "from": old, "to": new})
                content = content.replace(old, new)
        path.write_text(content)
    write("asset-transforms.json", json.dumps(changes, indent=2) + "\n")
    if target == "forked-daapd":
        shutil.copy2(STATE / "test.mp3", STATE / "MP3/test.mp3")
        # The configured service uid must be able to open its log and database.
        (STATE / "forked-daapd.log").touch()
        (STATE / "forked-daapd.log").chmod(0o666)
    if target == "dnsmasq":
        write("dnsmasq-bench.conf", "port=5353\nlisten-address=127.0.0.1\nbind-interfaces\n"
              "no-resolv\nno-hosts\naddress=/test.com/5.5.5.5\nuser=root\n")
    if target == "exim":
        write("exim.conf", "primary_hostname = localhost\nspool_directory = /opt/aflnet-state/spool\n"
              f"exim_path = {binary(target, variant)}\n"
              "log_file_path = /opt/aflnet-state/spool/log/%slog\ndaemon_smtp_ports = 25\n"
              "local_interfaces = 127.0.0.1\nacl_smtp_rcpt = accept_all\n"
              "begin acl\naccept_all:\n  accept\nbegin routers\nbegin transports\n"
              "begin retry\n* * F,2h,15m\nbegin rewrite\nbegin authenticators\n")
    if target == "openssh":
        key = STATE / "ssh_host_rsa_key"
        key.chmod(0o600)
        write("sshd_config", "Port 22\nListenAddress 127.0.0.1\nHostKey /opt/aflnet-state/ssh_host_rsa_key\n"
              "PidFile /opt/aflnet-state/sshd.pid\nPasswordAuthentication yes\nUsePAM no\n"
              "UsePrivilegeSeparation no\nStrictModes no\n")
    reset(target)


def sidecar(argv, log_name, parent_pid):
    def on_parent_death():
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != parent_pid:
            os._exit(124)
    with (STATE / log_name).open("ab") as log:
        process = subprocess.Popen(argv, stdout=log, stderr=log, preexec_fn=on_parent_death)
    return process


def start_sidecars(target, variant):
    parent = os.getpid()
    processes = []
    if target == "forked-daapd":
        (Path("/run") / "dbus").mkdir(exist_ok=True)
        processes.append(sidecar(["dbus-daemon", "--system", "--nofork", "--nopidfile", "--nosyslog"],
                                 "dbus.log", parent))
        deadline = time.monotonic() + 5
        while not Path("/run/dbus/system_bus_socket").exists():
            if processes[0].poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("Private D-Bus failed to start")
            time.sleep(.02)
        processes.append(sidecar(["avahi-daemon", "--no-chroot", "--no-drop-root", "--debug"], "avahi.log", parent))
    time.sleep(.1 if processes else 0)
    if any(process.poll() is not None for process in processes):
        raise RuntimeError("A private target sidecar exited during startup")
    return processes


def callee(variant):
    if variant not in {"fuzz", "coverage"}:
        raise ValueError("Invalid callee build variant")
    products = list(Path(f"/opt/kamailio-builds/{variant}/pjproject/pjsip-apps/bin").glob("pjsua-*-linux-gnu"))
    if len(products) != 1:
        raise RuntimeError("Cannot identify the pinned pjsua executable")
    argv = [str(products[0]), "--local-port=5068", "--id", "sip:33@127.0.0.1",
            "--registrar", "sip:127.0.0.1", "--proxy", "sip:127.0.0.1", "--realm", "*",
            "--username", "33", "--password", "33", "--auto-answer", "200", "--null-audio",
            "--auto-play", "--play-file", "/opt/aflnet-state/StarWars3.wav", "--auto-play-hangup",
            "--duration=10", "--use-cli", "--no-cli-console", "--cli-telnet-port=34254"]
    with (STATE / "pjsua.log").open("ab", buffering=0) as log:
        os.dup2(log.fileno(), 1)
        os.dup2(log.fileno(), 2)
    os.execv(argv[0], argv)


def stop_sidecars(processes):
    for process in processes:
        if process.poll() is None:
            process.terminate()
    for process in processes:
        process.wait(timeout=5)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in {"reset", "callee"}:
        raise SystemExit("Usage: adapter.py reset <target> | callee <variant>")
    if sys.argv[1] == "reset":
        try:
            reset(sys.argv[2], iteration=True)
        except Exception:
            with (STATE / "reset-error.log").open("a") as log:
                traceback.print_exc(file=log)
            raise
    else:
        callee(sys.argv[2])
