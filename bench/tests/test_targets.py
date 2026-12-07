"""Migration failure paths; these checks never build images or run servers."""

import copy
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock

from bench.common import config, images, replay


class TargetFailureTests(unittest.TestCase):
    def test_source_corruption_is_blocked_before_image_removal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "bench/tinydtls"
            (directory / "src").mkdir(parents=True)
            (directory / "src/source.tar.gz").write_bytes(b"corrupted source")
            (directory / "sources.json").write_text(json.dumps([
                {"name": "source", "sha256": "0" * 64, "revision": "fixed"}]))
            with mock.patch.object(images, "load", return_value=config.load("tinydtls")), \
                    mock.patch.object(images.shutil, "which", return_value="docker"), \
                    mock.patch.object(images, "command") as command:
                with self.assertRaisesRegex(images.Blocked, "checksum mismatch"):
                    images.rebuild("tinydtls", root=root)
                command.assert_not_called()

    def test_udp_protocol_cannot_accidentally_use_tcp_fuzzing(self):
        value = copy.deepcopy(config.load("dnsmasq"))
        args = value["bench"]["afl_fuzz_args"]
        args[args.index("-N") + 1] = "tcp://127.0.0.1/5353"
        with self.assertRaisesRegex(config.ConfigError, "transport"):
            config.validate(value)

    def test_replay_port_must_follow_fuzzer_port(self):
        value = copy.deepcopy(config.load("lightftp"))
        value["bench"]["coverage"]["replay_args"][1] = "21"
        with self.assertRaisesRegex(config.ConfigError, "protocol/port"):
            config.validate(value)

    def test_udp_readiness_observes_socket_without_opening_tcp_connection(self):
        table = "header\n  0: 0100007F:14E9 00000000:0000 07 0:0 0:0 0 0 0 1\n"
        with mock.patch.object(Path, "read_text", return_value=table), \
                mock.patch.object(replay.socket, "create_connection") as connect:
            self.assertTrue(replay.listening(100, 5353, "udp"))
            self.assertFalse(replay.listening(100, 5354, "udp"))
            connect.assert_not_called()

    def test_multi_object_gcov_does_not_require_binary_named_gcda(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sample = root / "seed.raw"
            sample.write_bytes(struct.pack("<I", 1) + b"x")
            process = mock.Mock(returncode=None)
            process.poll.side_effect = lambda: process.returncode
            process.wait.side_effect = lambda **unused: setattr(process, "returncode", 0)

            def client(*args, **kwargs):
                (root / "server-main.gcda").write_bytes(b"new profile")
                return mock.Mock(returncode=0)

            settings = {"target": str(root / "server"), "target_args": [], "replayer": "/unused",
                        "replay_args": ["FTP", "21", "100", "1000"], "per_sample_timeout_seconds": 5}
            with mock.patch.object(replay.subprocess, "Popen", return_value=process), \
                    mock.patch.object(replay.subprocess, "run", side_effect=client), \
                    mock.patch.object(replay.socket, "create_connection"), \
                    mock.patch.object(replay.time, "sleep"):
                result = replay.replay_one(settings, sample, root, root, 1, root)
            self.assertEqual(result["status"], "PASS", result)


if __name__ == "__main__":
    unittest.main()
