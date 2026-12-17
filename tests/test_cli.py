"""Test della riga di comando (main) di punta a punta."""

import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

import reconmap as rm
from tests.fake_dns import FakeDnsServer
from tests.test_dns import ZONE
from tests.test_nmap import FakeNmap


def run_main(argv, **kwargs):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = rm.main(argv, **kwargs)
    return code, out.getvalue(), err.getvalue()


class ScanCliTests(unittest.TestCase):
    def test_banner_is_always_printed(self):
        _code, _out, err = run_main(["scan", "10.0.0.5", "--dry-run"])
        self.assertIn("authorized use only", err)

    def test_dry_run_prints_commands_and_runs_nothing(self):
        fake = FakeNmap()
        code, out, _err = run_main(["scan", "10.0.0.0/30", "--dry-run", "-o", "out"], runner=fake)
        self.assertEqual(code, 0)
        self.assertIn("nmap -sn -n -oX out/discovery.xml 10.0.0.0/30", out)
        self.assertEqual(fake.commands, [])

    def test_public_target_is_refused(self):
        code, _out, err = run_main(["scan", "8.8.8.8", "--dry-run"])
        self.assertEqual(code, 2)
        self.assertIn("--allow-public", err)

    def test_allow_public_flag(self):
        code, _out, _err = run_main(["scan", "8.8.8.8", "--dry-run", "--allow-public"])
        self.assertEqual(code, 0)

    def test_dangerous_target_is_refused(self):
        code, _out, err = run_main(["scan", "10.0.0.5;id", "--dry-run"])
        self.assertEqual(code, 2)
        self.assertIn("invalid target", err)

    def test_no_targets(self):
        code, _out, err = run_main(["scan"])
        self.assertEqual(code, 2)
        self.assertIn("no targets", err)

    def test_targets_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "targets.txt")
            with open(path, "w") as handle:
                handle.write("# lab\n10.0.0.5\n\n10.0.0.6\n")
            code, out, _err = run_main(["scan", "-L", path, "--dry-run"])
        self.assertEqual(code, 0)
        self.assertIn("10.0.0.5 10.0.0.6", out)

    def test_missing_nmap(self):
        with mock.patch("reconmap.shutil.which", return_value=None):
            code, _out, err = run_main(["scan", "10.0.0.5"])
        self.assertEqual(code, 2)
        self.assertIn("nmap not found", err)

    def test_scan_end_to_end(self):
        fake = FakeNmap()
        with tempfile.TemporaryDirectory() as folder, mock.patch("reconmap.shutil.which", return_value="/usr/bin/nmap"):
            out_dir = os.path.join(folder, "recon")
            code, out, _err = run_main(["scan", "10.0.0.0/29", "-o", out_dir], runner=fake)
            files = sorted(os.listdir(out_dir))
            with open(os.path.join(out_dir, "next-steps.md"), encoding="utf-8") as handle:
                next_steps = handle.read()
        self.assertEqual(code, 0)
        self.assertIn("[+] 10.0.0.5", out)
        self.assertIn("summary.md", files)
        self.assertIn("ssh USER@10.0.0.5", next_steps)

    def test_invalid_numeric_option(self):
        with self.assertRaises(SystemExit):
            run_main(["scan", "10.0.0.5", "--parallel", "0"])


class DnsCliTests(unittest.TestCase):
    def test_dns_end_to_end(self):
        with FakeDnsServer(ZONE) as server, tempfile.TemporaryDirectory() as folder:
            code, out, _err = run_main(["dns", "lab.test", "--dns-server", "127.0.0.1",
                                        "--dns-port", str(server.port), "--timeout", "1", "-o", folder])
            with open(os.path.join(folder, "dns_lab.test.json"), encoding="utf-8") as handle:
                data = json.load(handle)
            with open(os.path.join(folder, "dns_hosts_suggested.txt"), encoding="utf-8") as handle:
                hosts_text = handle.read()
        self.assertEqual(code, 0)
        self.assertIn("ZONE TRANSFER ALLOWED", out)
        self.assertIn("www.lab.test", out)
        self.assertIn("www.lab.test", data["subdomains"])
        self.assertIn("10.0.0.5 www.lab.test", hosts_text)

    def test_dns_public_server_is_refused(self):
        code, _out, err = run_main(["dns", "lab.test", "--dns-server", "8.8.8.8"])
        self.assertEqual(code, 2)
        self.assertIn("--allow-public", err)

    def test_dns_server_must_be_an_ip(self):
        code, _out, err = run_main(["dns", "lab.test", "--dns-server", "dns.lab.test"])
        self.assertEqual(code, 2)
        self.assertIn("IP address", err)

    def test_dns_invalid_domain(self):
        code, _out, err = run_main(["dns", "bad domain;x", "--dns-server", "127.0.0.1"])
        self.assertEqual(code, 2)
        self.assertIn("invalid domain", err)

    def test_dns_without_any_server(self):
        with mock.patch("reconmap.default_dns_server", return_value=None):
            code, _out, err = run_main(["dns", "lab.test"])
        self.assertEqual(code, 2)
        self.assertIn("--dns-server", err)

    def test_ptr_end_to_end(self):
        with FakeDnsServer(ZONE) as server, tempfile.TemporaryDirectory() as folder:
            code, out, _err = run_main(["ptr", "10.0.0.0/29", "--dns-server", "127.0.0.1",
                                        "--dns-port", str(server.port), "--timeout", "1", "-o", folder])
            with open(os.path.join(folder, "ptr.json"), encoding="utf-8") as handle:
                data = json.load(handle)
        self.assertEqual(code, 0)
        self.assertIn("10.0.0.5", out)
        self.assertEqual(data, {"10.0.0.5": ["www.lab.test"]})

    def test_ptr_public_network_is_refused(self):
        code, _out, _err = run_main(["ptr", "1.1.1.0/24", "--dns-server", "127.0.0.1"])
        self.assertEqual(code, 2)

    def test_ptr_network_too_large(self):
        with mock.patch("reconmap.lookup", side_effect=AssertionError("must not query")):
            code, _out, err = run_main(["ptr", "10.0.0.0/16", "--dns-server", "127.0.0.1"])
        self.assertEqual(code, 2)
        self.assertIn("too many addresses", err)


if __name__ == "__main__":
    unittest.main()
