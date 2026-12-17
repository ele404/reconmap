"""
Test del client DNS con pacchetti "golden".

I pacchetti in esadecimale sono stati costruiti a mano, byte per byte, con uno
script separato dal codice del progetto (vengono dal vecchio dns_client.py).
Se il parser ha un bug, questi byte non cambiano: il test lo scopre davvero.
"""

import struct
import unittest
from unittest import mock

import reconmap as rm
from tests.fake_dns import make_message, make_record


def pkt(hexstring):
    return bytes.fromhex(hexstring)


# example.com A -> 93.184.216.34 (il nome della risposta e' un puntatore all'offset 12)
PKT_A = pkt("123481800001000100000000076578616d706c6503636f6d0000010001"
            "c00c000100010000012c00045db8d822")
PKT_NXDOMAIN = pkt("abcd818300010000000000000c646f65736e6f746578697374"
                   "076578616d706c6503636f6d0000010001")
PKT_MX = pkt("000181800001000100000000076578616d706c6503636f6d00000f0001"
             "c00c000f000100000e100009000a046d61696cc00c")
PKT_TXT = pkt("000281800001000100000000076578616d706c6503636f6d0000100001"
              "c00c001000010000012c000d05763d7370660631202d616c6c")
PKT_SOA = pkt("000381800001000100000000076578616d706c6503636f6d0000060001"
              "c00c0006000100000e100038036e7331076578616d706c6503636f6d00"
              "0561646d696e076578616d706c6503636f6d0078c4298100001c200000"
              "0e10001275000000012c")
PKT_AAAA = pkt("000481800001000100000000076578616d706c6503636f6d00001c0001"
               "c00c001c00010000012c001026062800022000010248189325c81946")
PKT_NS = pkt("000581800001000200000000076578616d706c6503636f6d0000020001"
             "c00c0002000100000e100011036e7331076578616d706c6503636f6d00"
             "c00c0002000100000e100006036e7332c00c")


class NameTests(unittest.TestCase):
    def test_encode(self):
        self.assertEqual(rm.encode_name("www.example.com"), b"\x03www\x07example\x03com\x00")

    def test_encode_root_and_trailing_dot(self):
        self.assertEqual(rm.encode_name("."), b"\x00")
        self.assertEqual(rm.encode_name("example.com."), rm.encode_name("example.com"))

    def test_decode_stops_right_after_the_pointer(self):
        base = rm.encode_name("example.com")
        pointer_name = b"\x03www" + bytes([0xC0, 0x00])          # punta all'offset 0
        data = base + pointer_name
        self.assertEqual(rm.decode_name(data, len(base)), ("www.example.com", len(data)))

    def test_roundtrip_many_labels(self):
        name = "a.bb.ccc.dddd.example.com"
        self.assertEqual(rm.decode_name(rm.encode_name(name), 0)[0], name)

    def test_reverse_name_ipv6(self):
        self.assertEqual(rm.reverse_name("2001:db8::1"),
                         "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa")


class BuildQueryTests(unittest.TestCase):
    def test_header_flags_and_counts(self):
        packet = rm.build_query("example.com", "A", query_id=0x1234)
        self.assertEqual(struct.unpack("!HHHHHH", packet[:12]), (0x1234, 0x0100, 1, 0, 0, 0))

    def test_no_recursion_for_zone_transfer(self):
        packet = rm.build_query("example.com", "AXFR", query_id=1, recursion=False)
        self.assertEqual(struct.unpack("!H", packet[2:4])[0], 0)
        self.assertEqual(packet[-4:], struct.pack("!HH", 252, 1))


class GoldenParseTests(unittest.TestCase):
    def test_a(self):
        message = rm.parse_message(PKT_A)
        self.assertEqual((message.query_id, message.rcode, message.truncated), (0x1234, 0, False))
        self.assertEqual(message.answers, [rm.Record("example.com", "A", 300, "93.184.216.34")])

    def test_mx_with_compressed_exchange(self):
        self.assertEqual(rm.parse_message(PKT_MX).answers[0].data, "10 mail.example.com")

    def test_txt_with_two_strings(self):
        # Il pacchetto contiene DUE stringhe ("v=spf" e "1 -all"). Le mostriamo separate,
        # come fa dig: unirle e' corretto per SPF, ma si perderebbe il confine tra le due.
        self.assertEqual(rm.parse_message(PKT_TXT).answers[0].data, '"v=spf" "1 -all"')

    def test_soa(self):
        self.assertEqual(rm.parse_message(PKT_SOA).answers[0].data,
                         "ns1.example.com admin.example.com 2026121601 7200 3600 1209600 300")

    def test_aaaa(self):
        self.assertEqual(rm.parse_message(PKT_AAAA).answers[0].data, "2606:2800:220:1:248:1893:25c8:1946")

    def test_two_ns_answers(self):
        self.assertEqual([r.data for r in rm.parse_message(PKT_NS).answers],
                         ["ns1.example.com", "ns2.example.com"])

    def test_nxdomain(self):
        message = rm.parse_message(PKT_NXDOMAIN)
        self.assertEqual((message.rcode, message.answers), (3, []))


class FakeUdpSocket:
    """Socket UDP finta: alla prima lettura risponde con un ID sbagliato, poi con quello giusto."""

    def __init__(self, *args, **kwargs):
        self.sent = None
        self.reads = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def settimeout(self, value):
        pass

    def sendto(self, packet, address):
        self.sent = packet

    def recvfrom(self, size):
        self.reads += 1
        answer = make_message(self.sent, [make_record("www.example.com", "A", "10.0.0.5")])
        if self.reads == 1:
            wrong_id = (struct.unpack("!H", answer[:2])[0] + 1) % 0x10000
            return struct.pack("!H", wrong_id) + answer[2:], ("127.0.0.1", 53)
        return answer, ("127.0.0.1", 53)


class FakeTcpSocket:
    """Socket TCP finta che consegna i dati a pezzi di 3 byte."""

    def __init__(self, data):
        self.data = data

    def recv(self, size):
        chunk, self.data = self.data[:min(size, 3)], self.data[min(size, 3):]
        return chunk


class TransportTests(unittest.TestCase):
    def test_answer_with_wrong_id_is_ignored(self):
        fake = FakeUdpSocket()
        with mock.patch.object(rm.socket, "socket", return_value=fake):
            self.assertEqual(rm.lookup("www.example.com", "A", "127.0.0.1"), ["10.0.0.5"])
        self.assertEqual(fake.reads, 2)

    def test_recv_exact_joins_small_chunks(self):
        self.assertEqual(rm._recv_exact(FakeTcpSocket(b"abcdefgh"), 8), b"abcdefgh")

    def test_recv_exact_detects_closed_connection(self):
        with self.assertRaises(rm.DnsError):
            rm._recv_exact(FakeTcpSocket(b"abc"), 8)


if __name__ == "__main__":
    unittest.main()
