"""
Server DNS finto (UDP + TCP) in ascolto su localhost, solo per i test.

Risponde da una piccola "zona" scritta nel test, cosi' si puo' provare il client DNS
senza rete e senza un vero server.
"""

import socket
import struct
import threading

import reconmap as rm


def encode_rdata(rtype, value):
    if rtype == "A":
        return socket.inet_aton(value)
    if rtype == "AAAA":
        return socket.inet_pton(socket.AF_INET6, value)
    if rtype in ("NS", "CNAME", "PTR"):
        return rm.encode_name(value)
    if rtype == "MX":
        preference, host = value.split(" ", 1)
        return struct.pack("!H", int(preference)) + rm.encode_name(host)
    if rtype == "TXT":
        raw = value.encode()
        return bytes([len(raw)]) + raw
    if rtype == "SOA":
        mname, rname, *numbers = value.split()
        return rm.encode_name(mname) + rm.encode_name(rname) + struct.pack("!IIIII", *map(int, numbers))
    raise ValueError(rtype)


def make_record(name, rtype, value, ttl=300, compress=False):
    """Un record in formato di rete. compress=True usa un puntatore al nome della domanda."""
    owner = b"\xc0\x0c" if compress else rm.encode_name(name)
    rdata = encode_rdata(rtype, value)
    return owner + struct.pack("!HHIH", rm.QTYPES[rtype], 1, ttl, len(rdata)) + rdata


def make_message(query_packet, records, rcode=0, truncated=False):
    """Risposta completa: intestazione + domanda (copiata dalla richiesta) + record."""
    flags = 0x8180 | rcode | (0x0200 if truncated else 0)
    header = query_packet[:2] + struct.pack("!HHHHH", flags, 1, len(records), 0, 0)
    return header + query_packet[12:] + b"".join(records)


class FakeDnsServer:
    """
    zone      {(nome, tipo): [valori]}
    axfr      "allow" oppure "refuse"
    truncate_udp  risponde su UDP con il flag TC, cosi' il client deve passare a TCP
    silent    non risponde mai (per provare i timeout)
    wildcard  (dominio, ip): ogni A su *.dominio non presente nella zona risponde con ip
    """

    def __init__(self, zone, axfr="allow", truncate_udp=False, silent=False, wildcard=None):
        self.zone = {(n.lower(), t): list(v) for (n, t), v in zone.items()}
        self.axfr, self.truncate_udp, self.silent, self.wildcard = axfr, truncate_udp, silent, wildcard
        self._stop = threading.Event()
        self._threads = []
        self.port = None

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()

    def start(self):
        for _ in range(50):
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp.bind(("127.0.0.1", 0))
            port = udp.getsockname()[1]
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                tcp.bind(("127.0.0.1", port))
            except OSError:
                udp.close()
                tcp.close()
                continue
            tcp.listen(8)
            break
        else:
            raise RuntimeError("no free port for the fake DNS server")
        self.udp, self.tcp, self.port = udp, tcp, port
        udp.settimeout(0.1)
        tcp.settimeout(0.1)
        for target in (self._udp_loop, self._tcp_loop):
            thread = threading.Thread(target=target, daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self):
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=2)
        self.udp.close()
        self.tcp.close()

    # -- logica delle risposte ------------------------------------------------

    def _answer(self, name, qtype):
        name = name.lower().rstrip(".")
        values = self.zone.get((name, qtype))
        if values is not None:
            return 0, [(name, qtype, v) for v in values]
        if self.wildcard and qtype == "A" and name.endswith("." + self.wildcard[0]):
            return 0, [(name, "A", self.wildcard[1])]
        if any(n == name for n, _ in self.zone):
            return 0, []                                   # il nome esiste ma non ha quel tipo
        return 3, []                                       # NXDOMAIN

    def _parse(self, packet):
        qname, offset = rm.decode_name(packet, 12)
        qtype = rm.TYPE_NAMES.get(struct.unpack("!H", packet[offset:offset + 2])[0], "?")
        return qname, qtype

    def _normal_response(self, packet):
        qname, qtype = self._parse(packet)
        rcode, answers = self._answer(qname, qtype)
        records = [make_record(n, t, v, compress=(n == qname.lower().rstrip("."))) for n, t, v in answers]
        return make_message(packet, records, rcode)

    def _udp_loop(self):
        while not self._stop.is_set():
            try:
                packet, sender = self.udp.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            if self.silent:
                continue
            if self.truncate_udp:
                response = make_message(packet, [], truncated=True)
            else:
                response = self._normal_response(packet)
            self.udp.sendto(response, sender)

    def _tcp_loop(self):
        while not self._stop.is_set():
            try:
                conn, _addr = self.tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            with conn:
                conn.settimeout(2)
                try:
                    self._handle_tcp(conn)
                except (OSError, struct.error, rm.DnsError):
                    pass

    @staticmethod
    def _send(conn, message):
        conn.sendall(struct.pack("!H", len(message)) + message)

    def _handle_tcp(self, conn):
        length = struct.unpack("!H", rm._recv_exact(conn, 2))[0]
        packet = rm._recv_exact(conn, length)
        qname, qtype = self._parse(packet)
        if qtype != "AXFR":
            self._send(conn, self._normal_response(packet))
            return
        if self.axfr == "refuse":
            self._send(conn, make_message(packet, [], rcode=5))
            return
        domain = qname.lower()
        soa = self.zone[(domain, "SOA")][0]
        body = sorted((n, t, v) for (n, t), values in self.zone.items()
                      if (n == domain or n.endswith("." + domain)) and t != "SOA" for v in values)
        records = [(domain, "SOA", soa)] + body + [(domain, "SOA", soa)]
        half = len(records) // 2
        for chunk in (records[:half], records[half:]):     # due messaggi, come un trasferimento reale
            self._send(conn, make_message(packet, [make_record(n, t, v) for n, t, v in chunk]))
