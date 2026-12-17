"""Test della ricerca passiva su crt.sh: nessuna richiesta di rete, risposte finte."""

import contextlib
import io
import json
import os
import tempfile
import unittest
import urllib.error
from unittest import mock

import reconmap as rm
from tests.fake_dns import FakeDnsServer
from tests.test_dns import ZONE

SAMPLE = json.dumps([
    {"name_value": "example.com\nwww.example.com", "common_name": "example.com"},
    {"name_value": "*.dev.example.com", "common_name": "*.dev.example.com"},
    {"name_value": "evil.com\nexample.com.evil.com", "common_name": "evil.com"},
    {"name_value": "bad name.example.com\nMAIL.Example.com.", "common_name": None},
    "not a dict",
    {"name_value": 123},
])


class FakeResponse:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, size=-1):
        return self.body if size < 0 else self.body[:size]


class ParseTests(unittest.TestCase):
    def test_keeps_only_valid_names_of_the_domain(self):
        self.assertEqual(rm.parse_crtsh(SAMPLE, "example.com"),
                         ["dev.example.com", "example.com", "mail.example.com", "www.example.com"])

    def test_invalid_json(self):
        with self.assertRaises(rm.ReconError):
            rm.parse_crtsh("<html>busy</html>", "example.com")

    def test_unexpected_format(self):
        with self.assertRaises(rm.ReconError):
            rm.parse_crtsh('{"error": "x"}', "example.com")


class LookupTests(unittest.TestCase):
    def test_builds_the_query_and_parses_the_answer(self):
        seen = {}

        def opener(request, timeout):
            seen["url"], seen["agent"] = request.full_url, request.get_header("User-agent")
            return FakeResponse(SAMPLE.encode())

        names = rm.passive_lookup("example.com", opener=opener)
        self.assertIn("q=%25.example.com", seen["url"])
        self.assertIn("output=json", seen["url"])
        self.assertIn("reconmap", seen["agent"])
        self.assertIn("www.example.com", names)

    def test_network_error_becomes_recon_error(self):
        def opener(request, timeout):
            raise urllib.error.URLError("no route to host")

        with self.assertRaises(rm.ReconError) as context:
            rm.passive_lookup("example.com", opener=opener)
        self.assertIn("not reachable", str(context.exception))

    def test_response_too_large(self):
        with mock.patch.object(rm, "MAX_CRTSH_BYTES", 10):
            with self.assertRaises(rm.ReconError):
                rm.passive_lookup("example.com", opener=lambda r, timeout: FakeResponse(b"x" * 50))


class IntegrationTests(unittest.TestCase):
    def test_extra_names_are_resolved_too(self):
        with FakeDnsServer(ZONE) as server:
            found, _ = rm.find_subdomains("lab.test", [], "127.0.0.1", server.port, 2, 1.0,
                                          extra_names=["dev.lab.test", "api.lab.test"])
        self.assertEqual(found, {"dev.lab.test": ["10.0.0.6"]})

    def run_dns(self, folder, port, **patch):
        out = io.StringIO()
        with mock.patch.object(rm, "passive_lookup", **patch), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = rm.main(["dns", "lab.test", "--dns-server", "127.0.0.1", "--dns-port", str(port),
                            "--timeout", "1", "--passive", "-o", folder])
        with open(os.path.join(folder, "dns_lab.test.json"), encoding="utf-8") as handle:
            return code, out.getvalue(), json.load(handle)

    def test_cli_with_passive(self):
        with FakeDnsServer(ZONE) as server, tempfile.TemporaryDirectory() as folder:
            code, out, data = self.run_dns(folder, server.port, return_value=["dev.lab.test"])
        self.assertEqual(code, 0)
        self.assertIn("crt.sh: 1 name(s)", out)
        self.assertEqual(data["passive"], {"source": "crt.sh", "names": ["dev.lab.test"], "error": ""})

    def test_cli_passive_failure_does_not_stop_the_scan(self):
        with FakeDnsServer(ZONE) as server, tempfile.TemporaryDirectory() as folder:
            code, out, data = self.run_dns(folder, server.port,
                                           side_effect=rm.ReconError("crt.sh is not reachable: timeout"))
        self.assertEqual(code, 0)
        self.assertIn("[-] crt.sh: crt.sh is not reachable", out)
        self.assertIn("www.lab.test", data["subdomains"])


if __name__ == "__main__":
    unittest.main()
