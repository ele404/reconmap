"""Test del client DNS: formato dei pacchetti, e dialogo con un server finto su localhost."""

import socket
import struct
import unittest
from ipaddress import ip_network
from unittest import mock

import reconmap as rm
from tests.fake_dns import FakeDnsServer, make_message, make_record

ZONE = {
    ("lab.test", "SOA"): ["ns1.lab.test admin.lab.test 1 3600 600 86400 300"],
    ("lab.test", "NS"): ["ns1.lab.test"],
    ("lab.test", "A"): ["10.0.0.1"],
    ("lab.test", "AAAA"): ["fd00::1"],
    ("lab.test", "MX"): ["10 mail.lab.test"],
    ("lab.test", "TXT"): ["v=spf1 -all"],
    ("ns1.lab.test", "A"): ["127.0.0.1"],
    ("www.lab.test", "A"): ["10.0.0.5"],
    ("dev.lab.test", "A"): ["10.0.0.6"],
    ("5.0.0.10.in-addr.arpa", "PTR"): ["www.lab.test"],
}
LOCAL = "127.0.0.1"


class WireFormatTests(unittest.TestCase):
    def test_build_query_matches_known_bytes(self):
        # Pacchetto "example.com A" con ID 0x1234, scritto a mano seguendo la RFC 1035
        expected = bytes.fromhex("123401000001000000000000" "076578616d706c6503636f6d00" "00010001")
        self.assertEqual(rm.build_query("example.com", "A", query_id=0x1234), expected)

    def test_encode_name(self):
        self.assertEqual(rm.encode_name("a.bc."), b"\x01a\x02bc\x00")
        self.assertEqual(rm.encode_name(""), b"\x00")
        with self.assertRaises(rm.DnsError):
            rm.encode_name("x" * 64 + ".com")

    def test_decode_name_follows_pointer(self):
        data = b"\x00" * 12 + rm.encode_name("example.com")
        start = len(data)
        data += b"\x03www\xc0\x0c"
        self.assertEqual(rm.decode_name(data, start), ("www.example.com", start + 6))

    def test_decode_name_pointer_loop(self):
        with self.assertRaises(rm.DnsError):
            rm.decode_name(b"\xc0\x00", 0)

    def test_decode_name_truncated(self):
        with self.assertRaises(rm.DnsError):
            rm.decode_name(b"\x05ab", 0)

    def test_parse_message_with_compressed_answer(self):
        question = rm.encode_name("www.lab.test") + struct.pack("!HH", 1, 1)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + bytes([10, 0, 0, 5])
        data = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + question + answer
        message = rm.parse_message(data)
        self.assertEqual(message.query_id, 0x1234)
        self.assertEqual(message.rcode, 0)
        self.assertFalse(message.truncated)
        self.assertEqual(message.answers, [rm.Record("www.lab.test", "A", 300, "10.0.0.5")])

    def test_parse_message_flags(self):
        data = struct.pack("!HHHHHH", 1, 0x8183, 0, 0, 0, 0)
        self.assertEqual(rm.parse_message(data).rcode, 3)
        data = struct.pack("!HHHHHH", 1, 0x8200, 0, 0, 0, 0)
        self.assertTrue(rm.parse_message(data).truncated)

    def test_parse_malformed(self):
        for data in (b"", b"\x00" * 5, struct.pack("!HHHHHH", 1, 0x8180, 0, 5, 0, 0)):
            with self.assertRaises(rm.DnsError):
                rm.parse_message(data)

    def test_rdata_types(self):
        query = rm.build_query("x.test", "A", query_id=1)
        records = [make_record("x.test", t, v) for t, v in [
            ("MX", "20 mx.test"), ("TXT", "hello world"), ("AAAA", "fd00::2"),
            ("SOA", "ns.test root.test 7 1 2 3 4"), ("CNAME", "other.test")]]
        message = rm.parse_message(make_message(query, records))
        self.assertEqual([r.data for r in message.answers],
                         ["20 mx.test", '"hello world"', "fd00::2", "ns.test root.test 7 1 2 3 4", "other.test"])

    def test_reverse_name(self):
        self.assertEqual(rm.reverse_name("10.0.0.5"), "5.0.0.10.in-addr.arpa")

    def test_default_dns_server(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "resolv.conf")
            with open(path, "w") as handle:
                handle.write("# comment\nsearch lab\nnameserver 10.1.1.1\nnameserver 8.8.8.8\n")
            self.assertEqual(rm.default_dns_server(path), "10.1.1.1")
            self.assertIsNone(rm.default_dns_server(os.path.join(folder, "missing")))


class ClientTests(unittest.TestCase):
    def test_query_record_types(self):
        with FakeDnsServer(ZONE) as server:
            def ask(name, qtype):
                return rm.lookup(name, qtype, LOCAL, server.port, 1.0)
            self.assertEqual(ask("www.lab.test", "A"), ["10.0.0.5"])
            self.assertEqual(ask("lab.test", "MX"), ["10 mail.lab.test"])
            self.assertEqual(ask("lab.test", "TXT"), ['"v=spf1 -all"'])
            self.assertEqual(ask("lab.test", "NS"), ["ns1.lab.test"])
            self.assertEqual(ask("lab.test", "AAAA"), ["fd00::1"])
            self.assertEqual(ask("lab.test", "SOA"), ["ns1.lab.test admin.lab.test 1 3600 600 86400 300"])

    def test_nxdomain_is_empty_list(self):
        with FakeDnsServer(ZONE) as server:
            self.assertEqual(rm.query("nothing.lab.test", "A", LOCAL, server.port, 1.0), [])

    def test_timeout(self):
        with FakeDnsServer(ZONE, silent=True) as server:
            with self.assertRaises(rm.DnsError) as context:
                rm.query("www.lab.test", "A", LOCAL, server.port, 0.3)
        self.assertIn("timeout", str(context.exception))

    def test_unreachable_port(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind((LOCAL, 0))
        port = probe.getsockname()[1]
        probe.close()                                       # ora la porta e' chiusa
        with self.assertRaises(rm.DnsError):
            rm.query("www.lab.test", "A", LOCAL, port, 0.5)

    def test_truncated_udp_falls_back_to_tcp(self):
        with FakeDnsServer(ZONE, truncate_udp=True) as server:
            self.assertEqual(rm.lookup("www.lab.test", "A", LOCAL, server.port, 1.0), ["10.0.0.5"])

    def test_zone_transfer_allowed(self):
        with FakeDnsServer(ZONE) as server:
            records = rm.zone_transfer("lab.test", LOCAL, server.port, 2.0)
        types = [r.rtype for r in records]
        self.assertEqual(types[0], "SOA")
        self.assertEqual(types[-1], "SOA")
        self.assertIn(rm.Record("www.lab.test", "A", 300, "10.0.0.5"), records)
        self.assertNotIn("PTR", types)                      # fuori dalla zona richiesta

    def test_zone_transfer_refused(self):
        with FakeDnsServer(ZONE, axfr="refuse") as server:
            with self.assertRaises(rm.DnsError) as context:
                rm.zone_transfer("lab.test", LOCAL, server.port, 2.0)
        self.assertIn("REFUSED", str(context.exception))


class MappingTests(unittest.TestCase):
    def test_find_subdomains(self):
        with FakeDnsServer(ZONE) as server:
            found, wildcard = rm.find_subdomains("lab.test", ["www", "dev", "nothing"], LOCAL, server.port, 4, 1.0)
        self.assertEqual(found, {"www.lab.test": ["10.0.0.5"], "dev.lab.test": ["10.0.0.6"]})
        self.assertEqual(wildcard, [])

    def test_wildcard_is_detected_and_filtered(self):
        zone = {("real.wild.test", "A"): ["10.0.0.7"]}
        with FakeDnsServer(zone, wildcard=("wild.test", "10.9.9.9")) as server:
            found, wildcard = rm.find_subdomains("wild.test", ["www", "real", "mail"], LOCAL, server.port, 4, 1.0)
        self.assertEqual(found, {"real.wild.test": ["10.0.0.7"]})
        self.assertEqual(wildcard, ["10.9.9.9"])

    def test_enumerate_domain(self):
        with FakeDnsServer(ZONE) as server:
            result = rm.enumerate_domain("lab.test", LOCAL, ["www", "dev"], server.port, 4, 1.0)
        self.assertEqual(result["records"]["A"], ["10.0.0.1"])
        self.assertEqual(result["records"]["NS"], ["ns1.lab.test"])
        self.assertEqual(len(result["zone_transfers"]), 1)
        self.assertTrue(result["zone_transfers"][0]["ok"])
        self.assertEqual(sorted(result["subdomains"]), ["dev.lab.test", "www.lab.test"])
        pairs = rm.collect_dns_hosts(result)
        self.assertIn(("10.0.0.5", "www.lab.test"), pairs)

    def test_enumerate_domain_with_refused_transfer(self):
        with FakeDnsServer(ZONE, axfr="refuse") as server:
            result = rm.enumerate_domain("lab.test", LOCAL, ["www"], server.port, 2, 1.0)
        transfer = result["zone_transfers"][0]
        self.assertFalse(transfer["ok"])
        self.assertIn("REFUSED", transfer["error"])
        self.assertEqual(list(result["subdomains"]), ["www.lab.test"])   # il brute force funziona lo stesso

    def test_ptr_sweep(self):
        with FakeDnsServer(ZONE) as server:
            found = rm.ptr_sweep(ip_network("10.0.0.0/29"), LOCAL, server.port, 4, 1.0)
        self.assertEqual(found, {"10.0.0.5": ["www.lab.test"]})

    def test_ptr_sweep_refuses_huge_networks(self):
        # Se il limite non funzionasse, lookup() verrebbe chiamata 65mila volte: la vietiamo
        # cosi' il test fallisce subito invece di restare ore a interrogare la rete.
        with mock.patch("reconmap.lookup", side_effect=AssertionError("must not query")):
            with self.assertRaises(rm.ReconError):
                rm.ptr_sweep(ip_network("10.0.0.0/16"), LOCAL, 53, 4, 1.0)

    def test_load_wordlist(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "words.txt")
            with open(path, "w") as handle:
                handle.write("www\n# comment\n\nDEV\nwww\nbad name\nx;y\napi_v2\n")
            self.assertEqual(rm.load_wordlist(path), ["www", "dev", "api_v2"])
        with self.assertRaises(rm.ReconError):
            rm.load_wordlist("/nonexistent/words.txt")


if __name__ == "__main__":
    unittest.main()
