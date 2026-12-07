"""DNSmasq dictionary regression checks using only configuration and files."""

import copy
import getopt
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from bench.common import config, preflight
from bench.tests.profuzzbench_reference import REFERENCE


class DnsmasqConfigTests(unittest.TestCase):
    def test_blank_reference_dictionary_is_not_passed_to_afl(self):
        value = config.load("dnsmasq")
        options, unused = getopt.getopt(value["bench"]["afl_fuzz_args"], "i:N:P:D:t:m:x:q:s:EKR")
        self.assertNotIn("-x", dict(options))
        for settings in (value["bench"], value["bench"]["coverage"]):
            args = settings["target_args"]
            self.assertEqual(args[args.index("-x") + 1], "/opt/aflnet-state/dnsmasq.pid")
        original = bytes.fromhex(REFERENCE["dns_dictionary_hex"])
        self.assertEqual(original, b"\n")
        self.assertEqual((config.ROOT / "bench/dnsmasq/dictionary/dns.dict").read_bytes(), original)

    def test_current_dnsmasq_inputs_pass_static_preflight_without_dictionary(self):
        self.assertEqual(preflight.inspect("dnsmasq")["status"], "READY")

    def test_preflight_rejects_explicit_blank_and_comment_only_dictionaries(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "bench/dnsmasq"
            (directory / "corpus").mkdir(parents=True)
            (directory / "assets").mkdir()
            (directory / "dictionary").mkdir()
            for name in ("Dockerfile", "Dockerfile.dockerignore", "apt-packages.lock", "SOURCE.md", "corpus/seed"):
                (directory / name).write_text("fixture")
            value = copy.deepcopy(config.load("dnsmasq"))
            value["bench"]["afl_fuzz_args"] += ["-x", "/opt/aflnet/bench/dnsmasq/dictionary/dns.dict"]
            for data in (b"", b"\n", b" \t\n", b"  # comment only\n"):
                with self.subTest(data=data):
                    (directory / "dictionary/dns.dict").write_bytes(data)
                    with mock.patch.object(preflight, "load", return_value=value), \
                            mock.patch.object(preflight, "check") as check:
                        with self.assertRaisesRegex(ValueError, "Dictionary contains no entries"):
                            preflight.inspect("dnsmasq", root)
                        check.assert_not_called()


if __name__ == "__main__":
    unittest.main()
