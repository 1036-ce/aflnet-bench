"""Names and fixed build products for the ProFuzzBench adapters."""

from pathlib import Path


# Source identities and archive checksums live beside each target in sources.json.
# Keep these names stable: they are also image names and result directory names.
TARGETS = {
    "bftpd": ("FTP/BFTPD", "FTP", "tcp", 21, "bftpd"),
    "lightftp": ("FTP/LightFTP", "FTP", "tcp", 2200, "Source/Release/fftp"),
    "proftpd": ("FTP/ProFTPD", "FTP", "tcp", 21, "proftpd"),
    "pureftpd": ("FTP/PureFTPD", "FTP", "tcp", 21, "src/pure-ftpd"),
    "exim": ("SMTP/Exim", "SMTP", "tcp", 25, "src/build-Linux-x86_64/exim"),
    "openssh": ("SSH/OpenSSH", "SSH", "tcp", 22, "sshd"),
    "openssl": ("TLS/OpenSSL", "TLS", "tcp", 4433, "apps/openssl"),
    "forked-daapd": ("DAAP/forked-daapd", "HTTP", "tcp", 3689, "src/forked-daapd"),
    "dcmtk": ("DICOM/Dcmtk", "DICOM", "tcp", 5158, "build/bin/dcmqrscp"),
    "dnsmasq": ("DNS/Dnsmasq", "DNS", "udp", 5353, "src/dnsmasq"),
    "tinydtls": ("DTLS/TinyDTLS", "DTLS12", "udp", 20220, "tests/dtls-server"),
    "kamailio": ("SIP/Kamailio", "SIP", "udp", 5060, "src/kamailio"),
}

REQUIRED_ASSETS = {
    "bftpd": ("basic.conf",), "lightftp": ("fftp.conf", "certificate/my.crt", "certificate/my.pem"),
    "proftpd": ("basic.conf",), "pureftpd": (), "exim": (),
    "openssh": ("rand.inc", "ssh_host_rsa_key"), "openssl": ("key.pem", "cert.pem"),
    "forked-daapd": ("forked-daapd.conf", "test.mp3"), "dcmtk": ("dcmqrscp.cfg", "dicom.dic"),
    "dnsmasq": ("dnsmasq.conf",), "tinydtls": (), "kamailio": ("kamailio-basic.cfg", "StarWars3.wav"),
}

REQUIRED_PATCHES = {
    "bftpd": ("00-common.patch",), "lightftp": ("00-common.patch",),
    "proftpd": ("00-common.patch", "01-common.patch"),
    "pureftpd": ("00-common.patch", "coverage-exit.patch"), "exim": ("00-common.patch", "01-common.patch"),
    "openssh": ("00-common.patch", "01-common.patch"), "openssl": ("00-common.patch",),
    "forked-daapd": ("00-common.patch", "ffmpeg.patch"), "dcmtk": ("00-common.patch",),
    "dnsmasq": ("00-common.patch",), "tinydtls": ("coverage-checkpoint.patch",),
    "kamailio": ("00-common.patch", "01-common.patch", "pjproject.patch"),
}

# PureFTPD's original gcov.patch uses exit() so gcov's atexit hook can flush.
# Its fuzz build keeps the original _exit() session termination.
# TinyDTLS saves completed work around each datagram, before a later crash.
COVERAGE_PATCHES = {"pureftpd": ("coverage-exit.patch",), "tinydtls": ("coverage-checkpoint.patch",)}

# Generated lexers use basename-only #line directives. gcov must resolve
# those names from their original source directory, not CMake's object tree.
GCOV_WORKDIRS = {"dcmtk": "dcmdata/libsrc"}

# Exim compiles exim_dbutil.c into several tools with main at different lines.
# OpenSSH compiles umac.c with different output lengths and nh_aux definitions.
GCOV_FUNCTION_MERGE_MODES = {"exim": "separate", "openssh": "separate"}

# The bundled Duktape amalgamation refers to logical duk_*.c/.h files that
# are absent from the archive. Recover their exact mapped text for gcov.
GCOV_AMALGAMATIONS = {"kamailio": ("src/modules/app_jsdt/duktape.c",)}


def build_root(target):
    return Path(f"/opt/{target}-builds")


def binary(target, variant):
    return build_root(target) / variant / "source" / TARGETS[target][4]
