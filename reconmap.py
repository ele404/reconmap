#!/usr/bin/env python3
"""
reconmap.py - Ricognizione automatica per lab di pentest: scansione nmap e DNS mapping.

*** USO AUTORIZZATO / AVVISO ***
Questo strumento serve SOLO per:
  * ambienti privati e laboratori (VM tue, lab di studio, esami di certificazione, CTF)
  * sistemi per cui hai un'autorizzazione esplicita e scritta del proprietario.
Scansionare o interrogare sistemi altrui senza permesso puo' essere illegale.
Chi lo usa e' l'unico responsabile di come lo usa. Come barriera di sicurezza,
senza --allow-public il programma rifiuta bersagli che non sono in intervalli
di indirizzi privati; e' un aiuto, non una garanzia di liberta' dalle responsabilita'.

Cosa fa (solo libreria standard, un unico file facile da copiare su una macchina di lab):
  scan   scoperta host + scansione di tutte le porte + enumerazione dei servizi (nmap),
         poi un riepilogo ordinato e i comandi consigliati per ogni servizio
  dns    DNS mapping: record, tentativo di trasferimento di zona (AXFR), subdomain brute force
  ptr    reverse DNS su un intervallo di indirizzi

Esempi:
  python3 reconmap.py scan 10.10.10.0/24
  python3 reconmap.py scan 10.10.10.5 --top-ports 1000
  python3 reconmap.py dns example.lab --dns-server 10.10.10.2
  python3 reconmap.py ptr 10.10.10.0/24 --dns-server 10.10.10.2

Richiede nmap (gia' presente su Kali) solo per il comando "scan".
"""

import argparse
import contextlib
import ipaddress
import json
import os
import random
import re
import shlex
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

BANNER = (
    "[!] reconmap is for authorized use only: lab environments, exams, CTFs, or systems you\n"
    "    own or have explicit written permission to test. Scanning anything else may be\n"
    "    illegal. You are responsible for how you use it.\n"
)


class ReconError(Exception):
    """Errore 'previsto': ha un messaggio chiaro per l'utente, niente traceback."""


class DnsError(ReconError):
    """Errore nelle richieste DNS (timeout, risposta rifiutata, pacchetto malformato)."""


# ===========================================================================
# 1. Sicurezza: validazione dei bersagli e controllo dell'ambito
# ===========================================================================

# Un bersaglio deve iniziare con un carattere "normale": cosi' non puo' mai essere
# scambiato da nmap per un'opzione (es. "-oN /percorso") e non contiene spazi o ;.
TARGET_RE = re.compile(r"^[A-Za-z0-9:][A-Za-z0-9._:/-]*$")

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)


def validate_target(text):
    """Accetta IP, hostname o CIDR; rifiuta tutto il resto."""
    text = text.strip()
    if len(text) > 253 or not TARGET_RE.match(text):
        raise ReconError(f"invalid target: {text!r}")
    return text


def is_valid_hostname(name):
    """Controlla che un nome sia un hostname 'sano' (lo usiamo prima di scriverlo in file)."""
    return bool(HOSTNAME_RE.match(name or ""))


def is_private_address(text):
    """True per indirizzi privati, di loopback o link-local."""
    try:
        return ipaddress.ip_address(text).is_private
    except ValueError:
        return False


def check_scope(targets, allow_public, resolver=socket.getaddrinfo):
    """
    Barriera di sicurezza: senza --allow-public accetta solo bersagli privati.

    Gli hostname vengono risolti: se puntano a un indirizzo pubblico, o non si
    riescono a risolvere, il programma si ferma con un messaggio chiaro.
    `resolver` e' un parametro solo per poterlo sostituire nei test.
    """
    if allow_public:
        return
    for target in targets:
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError:
            network = None

        if network is not None:
            if not network.is_private:
                raise ReconError(
                    f"'{target}' is not in a private address range. Scan it only if you are "
                    "explicitly authorized to, and then add --allow-public.")
            continue

        try:
            infos = resolver(target, None)
        except OSError:
            raise ReconError(
                f"cannot resolve '{target}'. Use its IP address or add it to /etc/hosts.")
        for info in infos:
            address = info[4][0]
            if not is_private_address(address):
                raise ReconError(
                    f"'{target}' resolves to {address}, which is not a private address. "
                    "Scan it only if you are explicitly authorized to, and then add --allow-public.")


# ===========================================================================
# 2. Client DNS minimale (RFC 1035), solo libreria standard
# ===========================================================================
# Perche' scriverlo a mano? Il modulo "socket" sa fare solo risoluzioni A/AAAA con il
# resolver di sistema: non permette di scegliere il server DNS del lab, ne' di leggere
# record NS/MX/TXT/SOA, ne' di fare un trasferimento di zona (AXFR).

QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15,
          "TXT": 16, "AAAA": 28, "AXFR": 252}
TYPE_NAMES = {number: name for name, number in QTYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
MAX_TRANSFER_RECORDS = 100000  # tetto di sicurezza contro server che non finiscono mai


@dataclass
class Record:
    """Un record DNS gia' letto: nome, tipo, TTL e contenuto in forma di testo."""

    name: str
    rtype: str
    ttl: int
    data: str


@dataclass
class Message:
    """Una risposta DNS decodificata."""

    query_id: int
    rcode: int
    truncated: bool
    answers: list


def encode_name(name):
    """'www.example.com' -> sequenza di etichette precedute dalla lunghezza, chiusa da 0."""
    out = b""
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        try:
            raw = label.encode("ascii")
        except UnicodeEncodeError:
            raise DnsError(f"non-ASCII label in name: {name!r}")
        if len(raw) > 63:
            raise DnsError(f"label too long in name: {name!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_query(name, qtype, query_id=None, recursion=True):
    """Costruisce un pacchetto di richiesta DNS (intestazione + una domanda)."""
    if query_id is None:
        query_id = random.randint(0, 0xFFFF)
    flags = 0x0100 if recursion else 0x0000          # bit RD: "recursion desired"
    header = struct.pack("!HHHHHH", query_id, flags, 1, 0, 0, 0)
    return header + encode_name(name) + struct.pack("!HH", QTYPES[qtype], 1)  # classe 1 = IN


def decode_name(data, offset):
    """
    Legge un nome a partire da `offset`. Restituisce (nome, offset_successivo).

    Gestisce la compressione: un byte che inizia con i bit 11 e' un "puntatore"
    a un punto precedente del pacchetto dove il nome continua.
    """
    labels = []
    end = offset
    jumped = False
    hops = 0
    while True:
        if offset >= len(data):
            raise DnsError("truncated name")
        length = data[offset]
        if length == 0:
            offset += 1
            if not jumped:
                end = offset
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise DnsError("truncated pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end = offset + 2
            jumped = True
            hops += 1
            if hops > 20:
                raise DnsError("compression loop")
            offset = pointer
            continue
        offset += 1
        if offset + length > len(data):
            raise DnsError("truncated label")
        labels.append(data[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), end


def parse_rdata(rtype, data, offset, length):
    """Trasforma il contenuto di un record in testo leggibile."""
    raw = data[offset:offset + length]
    if rtype == 1 and length == 4:                       # A
        return socket.inet_ntoa(raw)
    if rtype == 28 and length == 16:                     # AAAA
        return socket.inet_ntop(socket.AF_INET6, raw)
    if rtype in (2, 5, 12):                              # NS, CNAME, PTR
        return decode_name(data, offset)[0]
    if rtype == 15:                                      # MX: priorita' + nome
        preference = struct.unpack("!H", data[offset:offset + 2])[0]
        return f"{preference} {decode_name(data, offset + 2)[0]}"
    if rtype == 16:                                      # TXT: una o piu' stringhe
        strings, position, end = [], offset, offset + length
        while position < end:
            size = data[position]
            strings.append(data[position + 1:position + 1 + size].decode("utf-8", errors="replace"))
            position += 1 + size
        return " ".join(f'"{text}"' for text in strings)
    if rtype == 6:                                       # SOA
        mname, position = decode_name(data, offset)
        rname, position = decode_name(data, position)
        numbers = struct.unpack("!IIIII", data[position:position + 20])
        return f"{mname} {rname} " + " ".join(str(n) for n in numbers)
    return raw.hex()                                     # tipo sconosciuto: esadecimale


def parse_message(data):
    """Decodifica una risposta DNS completa."""
    try:
        if len(data) < 12:
            raise DnsError("response too short")
        query_id, flags, questions, answers_count, _ns, _extra = struct.unpack("!HHHHHH", data[:12])
        offset = 12
        for _ in range(questions):                       # saltiamo la sezione "domande"
            _name, offset = decode_name(data, offset)
            offset += 4
        answers = []
        for _ in range(answers_count):
            name, offset = decode_name(data, offset)
            rtype, _rclass, ttl, rdlength = struct.unpack("!HHIH", data[offset:offset + 10])
            offset += 10
            if offset + rdlength > len(data):
                raise DnsError("truncated record")
            answers.append(Record(name, TYPE_NAMES.get(rtype, f"TYPE{rtype}"), ttl,
                                  parse_rdata(rtype, data, offset, rdlength)))
            offset += rdlength
    except (struct.error, IndexError, ValueError):
        raise DnsError("malformed DNS response")
    return Message(query_id, flags & 0x000F, bool(flags & 0x0200), answers)


def _family(server):
    return socket.AF_INET6 if ":" in server else socket.AF_INET


def _recv_exact(sock, size):
    """Legge esattamente `size` byte da una connessione TCP."""
    chunks = []
    while size > 0:
        chunk = sock.recv(size)
        if not chunk:
            raise DnsError("connection closed by the server")
        chunks.append(chunk)
        size -= len(chunk)
    return b"".join(chunks)


def _check_rcode(message):
    """NOERROR -> risposte; NXDOMAIN -> lista vuota (il nome non esiste); altro -> errore."""
    if message.rcode == 0:
        return message.answers
    if message.rcode == 3:
        return []
    raise DnsError(f"server answered {RCODES.get(message.rcode, message.rcode)}")


def _query_tcp(packet, server, port, timeout):
    try:
        with socket.create_connection((server, port), timeout=timeout) as sock:
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            length = struct.unpack("!H", _recv_exact(sock, 2))[0]
            return parse_message(_recv_exact(sock, length))
    except OSError as exc:
        raise DnsError(f"TCP query to {server} failed: {exc}")


def query(name, qtype, server, port=53, timeout=3.0):
    """Interroga `server` su UDP (e su TCP se la risposta e' troncata). Restituisce i Record."""
    packet = build_query(name, qtype)
    query_id = struct.unpack("!H", packet[:2])[0]
    data = None
    try:
        with socket.socket(_family(server), socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (server, port))
            for _ in range(5):                           # ignora pacchetti con un altro ID
                candidate, _sender = sock.recvfrom(4096)
                if len(candidate) >= 2 and struct.unpack("!H", candidate[:2])[0] == query_id:
                    data = candidate
                    break
    except socket.timeout:
        raise DnsError(f"timeout asking {server} for {name}")
    except OSError as exc:
        raise DnsError(f"cannot reach {server}: {exc}")
    if data is None:
        raise DnsError(f"no valid answer from {server}")

    message = parse_message(data)
    if message.truncated:                                # risposta troppo grande per UDP
        message = _query_tcp(packet, server, port, timeout)
    return _check_rcode(message)


def lookup(name, qtype, server, port=53, timeout=3.0):
    """Come query(), ma restituisce solo i valori (testo) del tipo richiesto."""
    return [r.data for r in query(name, qtype, server, port, timeout) if r.rtype == qtype]


def zone_transfer(domain, server, port=53, timeout=5.0):
    """
    Prova un trasferimento di zona (AXFR) via TCP.

    Il server manda uno o piu' messaggi: la zona inizia e finisce con un record SOA,
    quindi ci fermiamo al secondo SOA. Se il server rifiuta (cosa normale e giusta
    sui server ben configurati) solleva DnsError.
    """
    packet = build_query(domain, "AXFR", recursion=False)
    records = []
    soa_seen = 0
    try:
        with socket.create_connection((server, port), timeout=timeout) as sock:
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            while soa_seen < 2:
                length = struct.unpack("!H", _recv_exact(sock, 2))[0]
                message = parse_message(_recv_exact(sock, length))
                if message.rcode != 0:
                    raise DnsError(f"transfer refused ({RCODES.get(message.rcode, message.rcode)})")
                if not message.answers:
                    raise DnsError("transfer returned no records")
                for record in message.answers:
                    records.append(record)
                    if record.rtype == "SOA":
                        soa_seen += 1
                if len(records) > MAX_TRANSFER_RECORDS:
                    raise DnsError("transfer too large, stopped")
    except OSError as exc:
        raise DnsError(f"connection to {server} failed: {exc}")
    return records


def reverse_name(address):
    """'10.0.0.5' -> '5.0.0.10.in-addr.arpa'."""
    return ipaddress.ip_address(address).reverse_pointer


def default_dns_server(resolv_path="/etc/resolv.conf"):
    """Primo 'nameserver' del sistema, se c'e'."""
    try:
        with open(resolv_path, encoding="utf-8") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1]
    except OSError:
        pass
    return None


# ===========================================================================
# 3. DNS mapping: enumerazione di un dominio e reverse DNS
# ===========================================================================

# Lista breve di nomi comuni. Per una ricerca piu' ampia usa --wordlist.
BUILTIN_WORDS = (
    "www www1 www2 mail mail2 smtp pop pop3 imap webmail ftp sftp ssh vpn remote gateway "
    "ns ns1 ns2 ns3 dns mx admin administrator portal intranet internal extranet dev develop "
    "test testing qa stage staging uat prod demo beta old new api app apps web blog shop store "
    "cdn static assets media img images files download upload backup db database sql mysql "
    "git gitlab svn jenkins ci jira wiki confluence monitor nagios grafana kibana elk ldap ad "
    "dc dc1 fileserver nas proxy router firewall help support docs forum m mobile crm erp hr"
).split()


def load_wordlist(path):
    """Legge una wordlist (una parola per riga), scartando righe vuote, commenti e nomi non validi."""
    words, seen = [], set()
    try:
        with open(path, encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                word = line.strip().lower()
                if not word or word.startswith("#") or not re.match(r"^[a-z0-9_-]{1,63}$", word):
                    continue
                if word not in seen:
                    seen.add(word)
                    words.append(word)
    except OSError as exc:
        raise ReconError(f"cannot read wordlist {path}: {exc}")
    return words


def detect_wildcard(domain, server, port=53, timeout=2.0):
    """
    Chiede un nome inventato: se risponde, il dominio ha un record wildcard
    (*.dominio) e ogni nome sembrerebbe esistere. Restituisce gli IP del wildcard.
    """
    probe = f"zz{random.randint(0, 10**9)}.{domain}"
    try:
        return set(lookup(probe, "A", server, port, timeout))
    except DnsError:
        return set()


def resolve_names(names, server, port=53, threads=20, timeout=2.0, wildcard=()):
    """
    Risolve una lista di nomi completi. Restituisce {nome: [ip, ...]} solo per i
    nomi che esistono, scartando gli IP del wildcard.
    """
    def check(name):
        try:
            return name, lookup(name, "A", server, port, timeout)
        except DnsError:
            return name, []

    found = {}
    with ThreadPoolExecutor(max_workers=threads) as pool:
        for name, ips in pool.map(check, names):
            ips = [ip for ip in ips if ip not in wildcard]
            if ips:
                found[name] = ips
    return found


def find_subdomains(domain, words, server, port=53, threads=20, timeout=2.0, extra_names=()):
    """
    Prova ogni parola come sottodominio, piu' eventuali nomi gia' completi
    (ad esempio quelli trovati su crt.sh). Restituisce ({nome: [ip]}, ip_wildcard).

    Limite: un sottodominio reale che ha lo stesso IP del wildcard viene scartato.
    """
    wildcard = detect_wildcard(domain, server, port, timeout)
    names = [f"{word}.{domain}" for word in words]
    seen = set(names)
    for name in extra_names:
        if name not in seen:
            seen.add(name)
            names.append(name)
    return resolve_names(names, server, port, threads, timeout, wildcard), sorted(wildcard)


# ---------------------------------------------------------------------------
# Ricerca passiva: certificate transparency (crt.sh)
# ---------------------------------------------------------------------------
# I certificati TLS pubblici finiscono in log consultabili da chiunque: i nomi
# host che contengono sono una fonte "passiva" (non tocca il bersaglio). Ma il
# nome del dominio viene inviato a un servizio esterno, e nei lab privati i
# domini interni non compaiono mai in questi log: per questo e' un'opzione.

CRTSH_URL = "https://crt.sh/?q={query}&output=json"
USER_AGENT = "reconmap (authorized testing)"
MAX_CRTSH_BYTES = 20 * 1024 * 1024   # tetto alla risposta, per non esaurire la memoria


def parse_crtsh(raw, domain):
    """
    Estrae i nomi host dalla risposta JSON di crt.sh.

    Ogni voce ha "name_value" (uno o piu' nomi separati da a capo, anche wildcard
    come *.dominio) e "common_name". Teniamo solo nomi validi del dominio cercato.
    """
    domain = domain.lower().rstrip(".")
    try:
        entries = json.loads(raw)
    except (TypeError, ValueError):
        raise ReconError("crt.sh returned data that is not valid JSON")
    if not isinstance(entries, list):
        raise ReconError("crt.sh returned an unexpected format")

    names = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for key in ("name_value", "common_name"):
            value = entry.get(key)
            if not isinstance(value, str):
                continue
            for name in value.splitlines():
                name = name.strip().lower().rstrip(".")
                if name.startswith("*."):
                    name = name[2:]
                if (name == domain or name.endswith("." + domain)) and is_valid_hostname(name):
                    names.add(name)
    return sorted(names)


def passive_lookup(domain, timeout=30.0, opener=None):
    """
    Cerca il dominio nei log di certificate transparency tramite crt.sh.
    `opener` serve solo ai test, per sostituire la richiesta di rete.
    """
    opener = opener or urllib.request.urlopen
    url = CRTSH_URL.format(query=urllib.parse.quote(f"%.{domain}"))
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with opener(request, timeout=timeout) as response:
            raw = response.read(MAX_CRTSH_BYTES + 1)
    except (OSError, ValueError) as exc:          # URLError e HTTPError sono OSError
        raise ReconError(f"crt.sh is not reachable: {exc}")
    if len(raw) > MAX_CRTSH_BYTES:
        raise ReconError("crt.sh response is too large")
    return parse_crtsh(raw.decode("utf-8", errors="replace"), domain)


def enumerate_domain(domain, server, words, port=53, threads=20, timeout=2.0, extra_names=()):
    """Raccoglie record, prova l'AXFR su ogni name server e cerca sottodomini."""
    result = {"domain": domain, "server": server, "records": {}, "zone_transfers": [],
              "subdomains": {}, "wildcard": [], "errors": []}

    for rtype in ("A", "AAAA", "NS", "MX", "TXT", "SOA"):
        try:
            result["records"][rtype] = lookup(domain, rtype, server, port, timeout)
        except DnsError as exc:
            result["records"][rtype] = []
            result["errors"].append(f"{rtype}: {exc}")

    # Il trasferimento di zona va chiesto ai server autoritativi (NS). Proviamo anche
    # il server che stiamo interrogando, che nei lab e' spesso proprio quello giusto.
    candidates = {}
    for ns_name in result["records"].get("NS", []):
        try:
            for ip in lookup(ns_name, "A", server, port, timeout):
                candidates.setdefault(ip, ns_name)
        except DnsError as exc:
            result["errors"].append(f"A {ns_name}: {exc}")
    candidates.setdefault(server, "queried server")

    for ip, label in candidates.items():
        entry = {"nameserver": label, "address": ip, "ok": False, "records": [], "error": ""}
        try:
            records = zone_transfer(domain, ip, port, timeout=timeout * 2)
            entry["ok"] = True
            entry["records"] = [asdict(r) for r in records]
        except DnsError as exc:
            entry["error"] = str(exc)
        result["zone_transfers"].append(entry)

    result["subdomains"], result["wildcard"] = find_subdomains(
        domain, words, server, port, threads, timeout, extra_names)
    return result


def collect_dns_hosts(result):
    """Coppie (ip, nome) trovate: record A da AXFR e sottodomini scoperti."""
    pairs = []
    for transfer in result["zone_transfers"]:
        for record in transfer["records"]:
            if record["rtype"] == "A":
                pairs.append((record["data"], record["name"]))
    for name, ips in result["subdomains"].items():
        for ip in ips:
            pairs.append((ip, name))
    return pairs


def ptr_sweep(network, server, port=53, threads=20, timeout=2.0, max_hosts=1024):
    """Reverse DNS su ogni indirizzo di una rete. Restituisce {ip: [nomi]} (solo quelli con nome)."""
    if network.num_addresses > max_hosts + 2:
        raise ReconError(f"{network} has too many addresses (limit {max_hosts}, change it with --max-hosts)")
    addresses = [str(a) for a in network.hosts()] or [str(network.network_address)]

    def check(address):
        try:
            return address, lookup(reverse_name(address), "PTR", server, port, timeout)
        except DnsError:
            return address, []

    found = {}
    with ThreadPoolExecutor(max_workers=threads) as pool:
        for address, names in pool.map(check, addresses):
            if names:
                found[address] = names
    return found


# ===========================================================================
# 4. nmap: modelli, lettura dell'XML, costruzione dei comandi, flusso di scansione
# ===========================================================================

@dataclass
class Port:
    """Una porta trovata da nmap."""

    number: int
    protocol: str
    state: str
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""                                    # "ssl" se il servizio e' dentro TLS
    scripts: dict = field(default_factory=dict)         # id script -> output

    def version_text(self):
        """Prodotto, versione e dettagli in una riga."""
        parts = [self.product, self.version]
        if self.extrainfo:
            parts.append(f"({self.extrainfo})")
        return " ".join(p for p in parts if p)


@dataclass
class Host:
    """Un host con le sue porte."""

    address: str
    hostnames: list = field(default_factory=list)
    status: str = "up"
    ports: list = field(default_factory=list)
    os_guess: str = ""

    def open_ports(self):
        return [p for p in self.ports if p.state == "open"]


@dataclass
class ScanOptions:
    """Opzioni della scansione."""

    top_ports: int = None        # None = tutte le 65535 porte
    min_rate: int = 1000
    parallel: int = 3
    skip_discovery: bool = False
    os_detect: bool = False


def parse_nmap_xml(text):
    """Trasforma l'XML di nmap in una lista di Host."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        raise ReconError("could not read the nmap XML (was the scan interrupted?)")

    hosts = []
    for node in root.findall("host"):
        status_node = node.find("status")
        status = status_node.get("state", "unknown") if status_node is not None else "unknown"
        address = next((a.get("addr") for a in node.findall("address")
                        if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if not address:
            continue

        host = Host(address=address, status=status,
                    hostnames=[h.get("name") for h in node.findall("hostnames/hostname") if h.get("name")])

        for port_node in node.findall("ports/port"):
            state_node = port_node.find("state")
            port = Port(number=int(port_node.get("portid", "0")),
                        protocol=port_node.get("protocol", "tcp"),
                        state=state_node.get("state", "") if state_node is not None else "")
            service = port_node.find("service")
            if service is not None:
                port.service = service.get("name", "")
                port.product = service.get("product", "")
                port.version = service.get("version", "")
                port.extrainfo = service.get("extrainfo", "")
                port.tunnel = service.get("tunnel", "")
            for script in port_node.findall("script"):
                port.scripts[script.get("id", "")] = script.get("output", "")
            host.ports.append(port)

        match = node.find("os/osmatch")
        if match is not None:
            host.os_guess = f"{match.get('name', '')} ({match.get('accuracy', '?')}%)"
        hosts.append(host)
    return hosts


def parse_nmap_file(path):
    """Legge e interpreta un file XML prodotto da nmap."""
    try:
        with open(path, encoding="utf-8") as handle:
            return parse_nmap_xml(handle.read())
    except OSError as exc:
        raise ReconError(f"nmap did not produce {path}: {exc}")


# Comandi nmap: ogni funzione restituisce una LISTA di argomenti (mai una stringa di shell),
# cosi' nessun valore puo' essere interpretato dalla shell.

def discovery_command(targets, xml_path):
    """Host discovery (-sn): quali host sono accesi. -n evita risoluzioni DNS lente."""
    return ["nmap", "-sn", "-n", "-oX", xml_path] + list(targets)


def portscan_command(address, xml_path, top_ports=None, min_rate=1000):
    """Scansione veloce delle porte TCP aperte. -Pn: sappiamo gia' che l'host e' acceso."""
    command = ["nmap", "-n", "-Pn", "-T4", "--min-rate", str(min_rate), "--open", "-oX", xml_path]
    command += ["--top-ports", str(top_ports)] if top_ports else ["-p-"]
    return command + [address]


def service_command(address, ports, base_path, os_detect=False):
    """Versioni (-sV) e script di default (-sC) solo sulle porte aperte. -oA salva 3 formati."""
    command = ["nmap", "-n", "-Pn", "-sV", "-sC", "-p", ",".join(str(p) for p in ports),
               "-oA", base_path]
    if os_detect:
        command.append("-O")                             # richiede privilegi di root
    return command + [address]


def safe_name(text):
    """Nome sicuro per file e cartelle."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", text)


def ip_sort_key(address):
    try:
        return (0, int(ipaddress.ip_address(address)))
    except ValueError:
        return (1, address)


def expand_target(target, limit=4096):
    """Con --skip-discovery trasforma un CIDR nell'elenco dei suoi host."""
    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        return [target]                                  # e' un hostname
    if network.num_addresses == 1:
        return [str(network.network_address)]
    if network.num_addresses > limit:
        raise ReconError(f"{target} is too large to scan without host discovery (limit {limit})")
    return [str(a) for a in network.hosts()]


def plan_commands(targets, outdir, options):
    """Elenco dei comandi che verrebbero eseguiti (usato da --dry-run)."""
    plan = []
    if not options.skip_discovery:
        plan.append(discovery_command(targets, os.path.join(outdir, "discovery.xml")))
        plan.append(["# the commands below are repeated for every host found by discovery"])
        addresses = [t for t in targets if _is_single_host(t)][:1] or ["HOST"]
    else:
        addresses = [a for t in targets for a in expand_target(t)]
    for address in addresses:
        host_dir = os.path.join(outdir, safe_name(address))
        plan.append(portscan_command(address, os.path.join(host_dir, "ports.xml"),
                                     options.top_ports, options.min_rate))
        plan.append(service_command(address, ["<open-ports>"],
                                    os.path.join(host_dir, "services"), options.os_detect))
    return plan


def _is_single_host(target):
    try:
        return ipaddress.ip_network(target, strict=False).num_addresses == 1
    except ValueError:
        return True                                      # hostname


def run_command(command):
    """Esegue un comando (senza shell). Solleva ReconError se fallisce."""
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=False)
    except OSError as exc:
        raise ReconError(f"cannot run {command[0]}: {exc}")
    if result.returncode != 0:
        lines = result.stderr.strip().splitlines()
        raise ReconError(f"{command[0]} failed ({result.returncode}): {lines[0] if lines else 'unknown error'}")


def scan_host(address, outdir, options, runner):
    """Due fasi su un host: porte aperte (veloce) e poi servizi sulle sole porte aperte."""
    host_dir = os.path.join(outdir, safe_name(address))
    os.makedirs(host_dir, exist_ok=True)

    ports_xml = os.path.join(host_dir, "ports.xml")
    runner(portscan_command(address, ports_xml, options.top_ports, options.min_rate))
    open_ports = sorted({p.number for h in parse_nmap_file(ports_xml)
                         for p in h.open_ports() if p.protocol == "tcp"})
    if not open_ports:
        return Host(address=address)

    base = os.path.join(host_dir, "services")
    runner(service_command(address, open_ports, base, options.os_detect))
    parsed = parse_nmap_file(base + ".xml")
    return parsed[0] if parsed else Host(address=address)


def describe_host(host):
    """Riga di riepilogo per il terminale."""
    ports = ", ".join(f"{p.number}/{p.service or '?'}" for p in host.open_ports())
    return term_safe(f"{host.address:<16} {len(host.open_ports())} open: {ports or '-'}")


def scan_targets(targets, outdir, options, runner=run_command, log=print):
    """
    Flusso completo: discovery -> porte -> servizi. Restituisce (hosts, errori).

    Un errore su un host non ferma gli altri: viene annotato e si prosegue.
    """
    known_names = {}
    if options.skip_discovery:
        live = sorted({a for t in targets for a in expand_target(t)}, key=ip_sort_key)
    else:
        xml_path = os.path.join(outdir, "discovery.xml")
        log("[*] Host discovery...")
        runner(discovery_command(targets, xml_path))
        up = [h for h in parse_nmap_file(xml_path) if h.status == "up"]
        known_names = {h.address: h.hostnames for h in up}
        live = sorted((h.address for h in up), key=ip_sort_key)
        log(f"[*] {len(live)} host(s) up")
        if not live:
            log("[!] No hosts replied. If the target blocks ping, retry with --skip-discovery.")

    hosts, errors = [], []
    with ThreadPoolExecutor(max_workers=options.parallel) as pool:
        futures = {pool.submit(scan_host, a, outdir, options, runner): a for a in live}
        for future in as_completed(futures):
            address = futures[future]
            try:
                host = future.result()
            except ReconError as exc:
                errors.append(f"{address}: {exc}")
                log(f"[-] {address}: {term_safe(exc)}")
                continue
            host.hostnames = host.hostnames or known_names.get(address, [])
            hosts.append(host)
            log(f"[+] {describe_host(host)}")
    hosts.sort(key=lambda h: ip_sort_key(h.address))
    return hosts, errors


# ===========================================================================
# 5. Comandi consigliati per servizio
# ===========================================================================
# Sono SUGGERIMENTI da copiare e leggere prima di eseguire. Usali solo su bersagli
# autorizzati. I nomi degli strumenti sono quelli di una Kali standard.

WEB_PORTS = {80, 81, 443, 8000, 8008, 8080, 8081, 8443, 8888}

KEY_BY_SERVICE = {
    "ftp": "ftp", "ssh": "ssh", "telnet": "telnet", "smtp": "smtp", "domain": "dns",
    "pop3": "mail", "imap": "mail", "microsoft-ds": "smb", "netbios-ssn": "smb",
    "mysql": "mysql", "ms-sql-s": "mssql", "postgresql": "postgres", "ms-wbt-server": "rdp",
    "vnc": "vnc", "redis": "redis", "mongodb": "mongodb", "nfs": "nfs", "rpcbind": "rpc",
    "ldap": "ldap", "wsman": "winrm",
}
KEY_BY_PORT = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 110: "mail", 111: "rpc",
    139: "smb", 143: "mail", 389: "ldap", 445: "smb", 1433: "mssql", 2049: "nfs",
    3306: "mysql", 3389: "rdp", 5432: "postgres", 5900: "vnc", 5985: "winrm",
    6379: "redis", 27017: "mongodb",
}

COMMANDS = {
    "web": [
        "whatweb {url}",
        "curl -i {url}/robots.txt",
        "gobuster dir -u {url} -w /usr/share/wordlists/dirb/common.txt -x php,txt,html",
        "nikto -h {url}",
    ],
    "smb": [
        "smbclient -L //{ip}/ -N",
        "smbmap -H {ip}",
        "enum4linux -a {ip}",
        "nmap -p{port} --script smb-os-discovery,smb-enum-shares,smb-enum-users,smb-vuln-ms17-010 {ip}",
    ],
    "ftp": [
        "ftp {ip}    # try the user 'anonymous' with an empty password",
        "nmap -p{port} --script ftp-anon,ftp-syst {ip}",
        "hydra -L users.txt -P /usr/share/wordlists/rockyou.txt ftp://{ip}    # only if authorized",
    ],
    "ssh": [
        "ssh USER@{ip}",
        "nmap -p{port} --script ssh-auth-methods {ip}",
        "hydra -L users.txt -P /usr/share/wordlists/rockyou.txt ssh://{ip}    # only if authorized",
    ],
    "telnet": ["nc -nv {ip} {port}"],
    "smtp": [
        "nc -nv {ip} {port}    # then try: VRFY USER",
        "nmap -p{port} --script smtp-commands,smtp-enum-users {ip}",
    ],
    "dns": [
        "dig axfr DOMAIN @{ip}",
        "python3 reconmap.py dns DOMAIN --dns-server {ip}",
    ],
    "mail": ["nc -nv {ip} {port}"],
    "mysql": [
        "mysql -h {ip} -P {port} -u root",
        "nmap -p{port} --script mysql-info,mysql-empty-password {ip}",
    ],
    "mssql": ["nmap -p{port} --script ms-sql-info,ms-sql-empty-password {ip}"],
    "postgres": ["psql -h {ip} -p {port} -U postgres"],
    "rdp": ["nmap -p{port} --script rdp-enum-encryption {ip}"],
    "vnc": ["nmap -p{port} --script vnc-info {ip}"],
    "redis": ["redis-cli -h {ip} -p {port} info"],
    "mongodb": ["nmap -p{port} --script mongodb-info {ip}"],
    "nfs": ["showmount -e {ip}", "nmap -p{port} --script nfs-ls,nfs-showmount {ip}"],
    "rpc": ["rpcinfo -p {ip}"],
    "ldap": ["nmap -p{port} --script ldap-rootdse {ip}"],
    "winrm": ["# once you have valid credentials: evil-winrm -i {ip} -u USER -p PASSWORD"],
}


def service_key(port):
    """Sceglie la categoria di comandi in base al nome del servizio, o alla porta."""
    name = port.service.lower()
    if name.startswith("http") or port.number in WEB_PORTS:
        return "web"
    return KEY_BY_SERVICE.get(name) or KEY_BY_PORT.get(port.number)


def make_url(address, port):
    """URL del servizio web, senza la porta se e' quella standard."""
    secure = port.tunnel == "ssl" or port.service == "https" or port.number in (443, 8443)
    scheme = "https" if secure else "http"
    default = 443 if scheme == "https" else 80
    suffix = "" if port.number == default else f":{port.number}"
    host = f"[{address}]" if ":" in address else address
    return f"{scheme}://{host}{suffix}"


def commands_for_port(host, port):
    """
    Comandi consigliati per una porta.

    I valori letti dalla rete (indirizzo, prodotto, versione) passano da shlex.quote:
    un banner costruito ad arte, ad esempio con "; comando", non diventa un comando
    se copi e incolli la riga.
    """
    values = {"ip": shlex.quote(host.address), "port": str(port.number),
              "url": shlex.quote(make_url(host.address, port))}
    lines = [template.format(**values) for template in COMMANDS.get(service_key(port), [])]
    query_text = " ".join(f"{port.product} {port.version}".split())
    if query_text:
        lines.append(f"searchsploit {shlex.quote(query_text)}")
    return lines


# ===========================================================================
# 6. Report (Markdown, JSON, file hosts)
# ===========================================================================
# Banner e output degli script arrivano dai sistemi scansionati, quindi NON sono
# fidati: nelle tabelle si fa l'escape, nei blocchi di codice si neutralizzano i ```.

def term_safe(text, keep_newlines=False):
    """
    Testo arrivato dal bersaglio, reso innocuo per il terminale e per i file di testo.
    I caratteri di controllo diventano visibili (ESC -> \\x1b): una sequenza ANSI in un
    banner potrebbe cancellare lo schermo, cambiare il titolo della finestra o nascondere
    righe dell'output, e un "a capo" potrebbe falsificare una riga.
    """
    out = []
    for ch in str(text):
        if ch.isprintable() or (keep_newlines and ch in "\n\t"):
            out.append(ch)
        else:
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
    return "".join(out)


def md_cell(text):
    """Testo sicuro per una cella di tabella Markdown."""
    text = term_safe(str(text).replace("\r", " ").replace("\n", " "))
    # | spezzerebbe la tabella; [ ] ! < > ` * _ potrebbero creare link, immagini o HTML
    return re.sub(r"([\\`*_\[\]<>!|])", r"\\\1", text).strip()


def fence_safe(text, limit=600):
    """Testo sicuro dentro un blocco di codice: niente ``` e lunghezza limitata."""
    text = term_safe(text, keep_newlines=True).replace("```", "'''")
    return text if len(text) <= limit else text[:limit] + "\n[...truncated]"


def safe_label(text):
    """Etichetta senza caratteri strani (per i commenti nei file di comandi)."""
    return re.sub(r"[^A-Za-z0-9_./-]", "?", text or "") or "unknown"


def host_title(host):
    names = f" ({', '.join(host.hostnames)})" if host.hostnames else ""
    return f"{host.address}{names}"


def render_summary(hosts, generated):
    """Riepilogo Markdown: una sezione per host con tabella delle porte."""
    with_ports = sum(1 for h in hosts if h.open_ports())
    lines = ["# Recon summary", "",
             "> Authorized use only: lab, exam, CTF or systems you own / have written permission to test.", "",
             f"Generated: {generated}", f"Hosts up: {len(hosts)} | with open ports: {with_ports}", ""]
    for host in hosts:
        lines += [f"## {md_cell(host_title(host))}", ""]
        if host.os_guess:
            lines += [f"OS guess: {md_cell(host.os_guess)}", ""]
        if not host.open_ports():
            lines += ["No open TCP ports found.", ""]
            continue
        lines += ["| Port | Service | Version |", "|---|---|---|"]
        for port in host.open_ports():
            lines.append(f"| {port.number}/{md_cell(port.protocol)} | {md_cell(port.service)} | "
                         f"{md_cell(port.version_text())} |")
        lines.append("")
        for port in host.open_ports():
            for script_id, output in port.scripts.items():
                lines += [f"**{port.number}/{md_cell(port.protocol)} - {md_cell(script_id)}**", "",
                          "```", fence_safe(output), "```", ""]
    return "\n".join(lines)


def render_next_steps(hosts):
    """Comandi consigliati, raggruppati per host e porta."""
    lines = ["# Next steps", "",
             "> Suggestions only. Read each command before running it, replace USER / DOMAIN / PASSWORD,",
             "> and run them only against targets you are authorized to test.", ""]
    for host in hosts:
        if not host.open_ports():
            continue
        lines += [f"## {md_cell(host_title(host))}", "", "```bash"]
        for port in host.open_ports():
            commands = commands_for_port(host, port)
            if not commands:
                continue
            lines.append(f"# {port.number}/{safe_label(port.protocol)} {safe_label(port.service)}")
            lines += commands
            lines.append("")
        lines += ["# UDP is not scanned by reconmap. Quick check:",
                  f"nmap -sU --top-ports 20 -n {shlex.quote(host.address)}", "```", ""]
    return "\n".join(lines)


def render_hosts_file(pairs):
    """
    Righe in formato /etc/hosts da (ip, nome). Scarta i nomi non validi e i duplicati.

    I nomi arrivano da DNS e da nmap, cioe' da sistemi non fidati: li scriviamo solo
    se sono hostname validi (niente spazi, ';', ecc.).
    """
    by_ip = {}
    for ip, name in pairs:
        name = (name or "").rstrip(".").lower()
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not is_valid_hostname(name):
            continue
        names = by_ip.setdefault(ip, [])
        if name not in names:
            names.append(name)
    return "\n".join(f"{ip} {' '.join(names)}" for ip, names in sorted(by_ip.items(), key=lambda i: ip_sort_key(i[0])))


# --- Salvataggio -----------------------------------------------------------
# I file di un'operazione (scan, dns o ptr) si salvano insieme: prima si prepara tutto in
# memoria e in una cartella temporanea, poi si sostituiscono i file. Se qualcosa va storto
# si rimettono quelli di prima, cosi' nella cartella non resta mai un misto di due esecuzioni.

# Gli unici nomi che reconmap scrive come report. Tutto il resto (percorsi, "..") e' un errore.
REPORT_NAME_RE = re.compile(
    r"summary\.(md|json)|next-steps\.md|hosts\.txt|ptr\.json|dns_[A-Za-z0-9._-]+\.json"
    r"|(etc|dns|ptr)_hosts_suggested\.txt")


def error_reason(exc):
    """Causa di un errore in poche parole, senza i percorsi dei file temporanei."""
    return getattr(exc, "strerror", None) or str(exc) or type(exc).__name__


@contextlib.contextmanager
def saving(path):
    """Un errore del filesystem diventa un messaggio con il nome del report e la causa."""
    try:
        yield
    except OSError as exc:
        raise ReconError(f"cannot save {path}: {error_reason(exc)}") from exc


def report_exists(path):
    """True se c'e' un report da sostituire, False se manca. Rifiuta cartelle, link e file protetti."""
    try:
        mode = os.lstat(path).st_mode                    # lstat: un link non va seguito
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(mode):
        raise ReconError(f"cannot save {path}: not a regular file (directory or symbolic link?)")
    if not os.access(path, os.W_OK):                     # os.replace lo sostituirebbe lo stesso
        raise ReconError(f"cannot save {path}: the existing file is read-only")
    return True


def copy_owner_and_mode(source, target):
    """
    Il file nuovo prende permessi e proprietario di quello vecchio: dopo un "sudo ... --os"
    i report restano dell'utente. Senza root il proprietario non si puo' cambiare, e va bene cosi'.
    """
    info = os.stat(source)
    if hasattr(os, "chown"):                             # non c'e' su Windows
        with contextlib.suppress(OSError):
            os.chown(target, info.st_uid, info.st_gid)
    os.chmod(target, stat.S_IMODE(info.st_mode))


def restore_reports(outdir, new_dir, old_dir, files, existing):
    """Annulla una pubblicazione interrotta. Restituisce gli errori ([] se e' tutto come prima)."""
    failures = []
    for name in reversed(list(files)):
        target = os.path.join(outdir, name)
        # Cosa e' gia' stato fatto si legge dal disco: con un elenco delle operazioni riuscite, un
        # Ctrl+C arrivato subito dopo os.replace farebbe dimenticare l'ultima.
        pending = target if files[name] is None else os.path.join(new_dir, name)
        if os.path.lexists(pending):
            continue
        try:
            if name in existing:
                os.replace(os.path.join(old_dir, name), target)
            else:
                os.remove(target)
        except (OSError, KeyboardInterrupt) as exc:
            failures.append(f"{name}: {error_reason(exc)}")
    return failures


def remove_work_dir(path):
    """
    Elimina la cartella temporanea. Se non ci riesce avvisa su stderr, senza sollevare errori: i report
    sono gia' a posto (nuovi o ripristinati), quindi l'esito e l'eventuale errore originale non cambiano.
    """
    errors = []

    def record(_function, _path, error):                 # e poi rmtree prosegue con gli altri file
        errors.append(error if isinstance(error, BaseException) else error[1])

    try:
        # onerror e' deprecato da Python 3.12, onexc prima non esiste
        shutil.rmtree(path, **{"onexc" if sys.version_info >= (3, 12) else "onerror": record})
    except OSError as exc:
        errors.append(exc)
    finally:                                             # anche con Ctrl+C a meta' pulizia
        errors = [e for e in errors if not isinstance(e, FileNotFoundError)]    # gia' cancellato: va bene
        if errors or os.path.lexists(path):
            reason = error_reason(errors[0]) if errors else "not completed"
            print(f"[!] Warning: could not delete the temporary folder {term_safe(path)} ({term_safe(reason)}). "
                  "It may contain copies of the reports: delete it by hand.", file=sys.stderr)


def save_reports(outdir, files):
    """
    Salva insieme i file di un'operazione: o ci sono tutti quelli nuovi, o restano quelli di prima.

    files e' {nome: bytes}; None al posto dei bytes indica un allegato che non deve piu' esserci.
    I file non nominati non si toccano. Si suppone che un solo processo scriva nella cartella.

    Ogni sostituzione e' atomica, l'insieme no: il ripristino copre gli errori e Ctrl+C, non uno
    spegnimento improvviso a meta'.
    """
    for name in files:
        if not REPORT_NAME_RE.fullmatch(name):
            raise ReconError(f"unexpected report name: {name!r}")

    with saving(outdir):
        os.makedirs(outdir, exist_ok=True)
    existing = set()
    for name in files:                                   # tutti i controlli prima di toccare qualcosa
        path = os.path.join(outdir, name)
        with saving(path):
            if report_exists(path):
                existing.add(name)
    files = {name: content for name, content in files.items() if content is not None or name in existing}

    with saving(outdir):
        work_dir = tempfile.mkdtemp(prefix=".reconmap-", dir=outdir)    # stesso filesystem, solo per noi
    new_dir, old_dir = os.path.join(work_dir, "new"), os.path.join(work_dir, "old")
    keep_copies = False
    try:
        with saving(outdir):
            os.mkdir(new_dir)
            os.mkdir(old_dir)
        for name, content in files.items():
            target, new, old = (os.path.join(folder, name) for folder in (outdir, new_dir, old_dir))
            with saving(target):
                if content is not None:
                    with open(new, "wb") as handle:
                        handle.write(content)
                if name in existing:
                    shutil.copy2(target, old)
                    copy_owner_and_mode(target, old)
                    if content is not None:
                        copy_owner_and_mode(target, new)
        try:
            for name, content in files.items():
                target = os.path.join(outdir, name)
                with saving(target):
                    if content is None:
                        os.remove(target)
                    else:
                        os.replace(os.path.join(new_dir, name), target)
        except BaseException as exc:                     # anche Ctrl+C
            keep_copies = True                           # le copie si buttano solo a ripristino riuscito
            failures = restore_reports(outdir, new_dir, old_dir, files, existing)
            if failures:
                raise ReconError(f"{error_reason(exc)}. The previous reports could not be restored "
                                 f"({'; '.join(failures)}): their copies are in {old_dir}") from exc
            keep_copies = False
            raise
    finally:
        if not keep_copies:
            remove_work_dir(work_dir)


def text_bytes(text):
    """Testo di un report in UTF-8, con l'a capo finale."""
    return (text if text.endswith("\n") else text + "\n").encode("utf-8")


def json_bytes(name, data, ensure_ascii=False):
    try:
        return json.dumps(data, indent=2, ensure_ascii=ensure_ascii).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ReconError(f"cannot save {name}: {exc}") from exc


def suggested_hosts_bytes(pairs):
    """Allegato in formato /etc/hosts, oppure None (= nessun file) se non resta nessun nome valido."""
    text = render_hosts_file(pairs)
    return text_bytes(text) if text.strip() else None


def write_scan_outputs(outdir, hosts, generated):
    """Salva summary.md, next-steps.md, summary.json, hosts.txt e (se serve) etc_hosts_suggested.txt."""
    summary = {"generated": generated, "hosts": [asdict(h) for h in hosts]}
    save_reports(outdir, {
        "summary.md": text_bytes(render_summary(hosts, generated)),
        "next-steps.md": text_bytes(render_next_steps(hosts)),
        "summary.json": json_bytes("summary.json", summary) + b"\n",
        "hosts.txt": "".join(f"{h.address}\n" for h in hosts).encode("utf-8"),    # zero host = zero byte
        "etc_hosts_suggested.txt": suggested_hosts_bytes(
            [(h.address, name) for h in hosts for name in h.hostnames]),
    })


def write_dns_outputs(outdir, result):
    """Salva dns_<dominio>.json e (se serve) dns_hosts_suggested.txt. I JSON degli altri domini restano."""
    name = f"dns_{safe_name(result['domain'])}.json"
    save_reports(outdir, {
        name: json_bytes(name, result),
        "dns_hosts_suggested.txt": suggested_hosts_bytes(collect_dns_hosts(result)),
    })


def write_ptr_outputs(outdir, found):
    """Salva ptr.json e (se serve) ptr_hosts_suggested.txt."""
    save_reports(outdir, {
        "ptr.json": json_bytes("ptr.json", found, ensure_ascii=True),
        "ptr_hosts_suggested.txt": suggested_hosts_bytes(
            [(ip, name) for ip, names in found.items() for name in names]),
    })


def print_dns_result(result):
    """Stampa a terminale il risultato dell'enumerazione DNS."""
    print(f"\nDomain {result['domain']} (server {result['server']})")
    for rtype, values in result["records"].items():
        for value in values:
            print(f"  {rtype:<5} {term_safe(value)}")
    for transfer in result["zone_transfers"]:
        where = term_safe(f"{transfer['nameserver']} ({transfer['address']})")
        if transfer["ok"]:
            print(f"\n[+] ZONE TRANSFER ALLOWED by {where}: {len(transfer['records'])} records")
            for record in transfer["records"]:
                print(f"    {term_safe(record['name']):<35} {term_safe(record['rtype']):<6} {term_safe(record['data'])}")
        else:
            print(f"[-] zone transfer from {where}: {term_safe(transfer['error'])}")
    if result["wildcard"]:
        print(f"\n[!] Wildcard DNS detected ({', '.join(result['wildcard'])}): results with that IP were ignored")
    passive = result.get("passive")
    if passive:
        if passive["error"]:
            print(f"\n[-] crt.sh: {term_safe(passive['error'])}")
        else:
            print(f"\n[*] crt.sh: {len(passive['names'])} name(s) in certificate logs "
                  "(the ones that resolve are listed below)")
    print(f"\nSubdomains found: {len(result['subdomains'])}")
    for name, ips in sorted(result["subdomains"].items()):
        print(f"  {term_safe(name):<40} {term_safe(', '.join(ips))}")
    for error in result["errors"]:
        print(f"[!] {term_safe(error)}")


# ===========================================================================
# 7. Interfaccia a riga di comando
# ===========================================================================

def positive_int(text):
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{text}' is not a number")
    if value < 1:
        raise argparse.ArgumentTypeError("the value must be at least 1")
    return value


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--allow-public", action="store_true",
                        help="allow non-private targets (ONLY if you are explicitly authorized)")
    common.add_argument("-o", "--output", default="recon", metavar="DIR",
                        help="output folder (default: recon)")

    parser = argparse.ArgumentParser(
        prog="reconmap",
        description="Recon automation for authorized labs: nmap scanning and DNS mapping.",
        epilog="Authorized use only: lab, exam, CTF, or systems you own or may test in writing.")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", parents=[common], help="host discovery + port scan + service enumeration")
    scan.add_argument("targets", nargs="*", help="IP, hostname or CIDR range (e.g. 10.10.10.0/24)")
    scan.add_argument("-L", "--targets-file", metavar="FILE", help="file with one target per line")
    scan.add_argument("--top-ports", type=positive_int, help="scan only the N most common ports (faster)")
    scan.add_argument("--min-rate", type=positive_int, default=1000, help="nmap --min-rate (default 1000)")
    scan.add_argument("--parallel", type=positive_int, default=3, help="hosts scanned at the same time (default 3)")
    scan.add_argument("--skip-discovery", action="store_true", help="treat every target as up (nmap -Pn style)")
    scan.add_argument("--os", dest="os_detect", action="store_true", help="add OS detection (needs root)")
    scan.add_argument("--dry-run", action="store_true", help="print the nmap commands and exit")

    dns = sub.add_parser("dns", parents=[common], help="DNS mapping of a domain")
    dns.add_argument("domain")
    dns.add_argument("--dns-server", metavar="IP", help="DNS server to ask (default: first in /etc/resolv.conf)")
    dns.add_argument("--wordlist", metavar="FILE", help="subdomain wordlist (default: small built-in list)")
    dns.add_argument("--dns-port", type=positive_int, default=53, help="DNS server port (default 53)")
    dns.add_argument("--passive", action="store_true",
                     help="also search certificate transparency logs on crt.sh "
                          "(needs internet; sends the domain name to crt.sh)")
    dns.add_argument("--threads", type=positive_int, default=20)
    dns.add_argument("--timeout", type=float, default=2.0)

    ptr = sub.add_parser("ptr", parents=[common], help="reverse DNS sweep of a network")
    ptr.add_argument("network", help="CIDR range, e.g. 10.10.10.0/24")
    ptr.add_argument("--dns-server", metavar="IP")
    ptr.add_argument("--dns-port", type=positive_int, default=53, help="DNS server port (default 53)")
    ptr.add_argument("--threads", type=positive_int, default=20)
    ptr.add_argument("--timeout", type=float, default=2.0)
    ptr.add_argument("--max-hosts", type=positive_int, default=1024)
    return parser


def read_targets_file(path):
    try:
        with open(path, encoding="utf-8") as handle:
            lines = [line.strip() for line in handle]
    except OSError as exc:
        raise ReconError(f"cannot read {path}: {exc}")
    return [line for line in lines if line and not line.startswith("#")]


def now_text():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def pick_dns_server(args):
    """Sceglie il server DNS, controlla che sia un IP e che rientri nell'ambito consentito."""
    server = args.dns_server or default_dns_server()
    if not server:
        raise ReconError("no DNS server found: use --dns-server IP")
    try:
        ipaddress.ip_address(server)
    except ValueError:
        raise ReconError(f"--dns-server must be an IP address, got {server!r}")
    check_scope([server], args.allow_public)
    return server


def cmd_scan(args, runner=run_command):
    targets = [validate_target(t) for t in args.targets]
    if args.targets_file:
        targets += [validate_target(t) for t in read_targets_file(args.targets_file)]
    if not targets:
        raise ReconError("no targets given (pass them on the command line or with -L FILE)")
    check_scope(targets, args.allow_public)

    options = ScanOptions(top_ports=args.top_ports, min_rate=args.min_rate, parallel=args.parallel,
                          skip_discovery=args.skip_discovery, os_detect=args.os_detect)
    if args.dry_run:
        for command in plan_commands(targets, args.output, options):
            print(" ".join(shlex.quote(part) if not part.startswith("#") else part for part in command))
        return 0
    if shutil.which("nmap") is None:
        raise ReconError("nmap not found in PATH (it is preinstalled on Kali)")

    os.makedirs(args.output, exist_ok=True)
    hosts, errors = scan_targets(targets, args.output, options, runner)
    write_scan_outputs(args.output, hosts, now_text())
    print(f"\n[*] Results saved in {args.output}/ (summary.md, next-steps.md, summary.json, ...)")
    if errors:
        print(f"[!] {len(errors)} host(s) could not be scanned completely")
    return 0


def cmd_dns(args):
    domain = args.domain.strip().rstrip(".").lower()
    if not is_valid_hostname(domain):
        raise ReconError(f"invalid domain: {args.domain!r}")
    server = pick_dns_server(args)
    words = load_wordlist(args.wordlist) if args.wordlist else list(BUILTIN_WORDS)
    print(f"[*] Mapping {domain} using DNS server {server} ({len(words)} subdomain words)")

    passive = None
    if args.passive:
        print("[*] Searching certificate transparency logs on crt.sh...")
        passive = {"source": "crt.sh", "names": [], "error": ""}
        try:
            passive["names"] = passive_lookup(domain)
        except ReconError as exc:
            passive["error"] = str(exc)

    result = enumerate_domain(domain, server, words, args.dns_port, args.threads, args.timeout,
                              extra_names=passive["names"] if passive else ())
    if passive is not None:
        result["passive"] = passive
    print_dns_result(result)

    write_dns_outputs(args.output, result)
    print(f"\n[*] Results saved in {args.output}/")
    return 0


def cmd_ptr(args):
    try:
        network = ipaddress.ip_network(args.network, strict=False)
    except ValueError:
        raise ReconError(f"invalid network: {args.network!r}")
    check_scope([str(network)], args.allow_public)
    server = pick_dns_server(args)

    print(f"[*] Reverse DNS sweep of {network} using {server}")
    found = ptr_sweep(network, server, args.dns_port, args.threads, args.timeout, args.max_hosts)
    for address in sorted(found, key=ip_sort_key):
        print(f"  {address:<16} {term_safe(', '.join(found[address]))}")
    print(f"\n{len(found)} name(s) found")

    write_ptr_outputs(args.output, found)
    return 0


def main(argv=None, runner=run_command):
    """Codici di uscita: 0 ok, 2 errore d'uso o di rete, 130 interrotto con Ctrl+C."""
    args = build_parser().parse_args(argv)
    print(BANNER, file=sys.stderr)
    try:
        if args.command == "scan":
            return cmd_scan(args, runner)
        if args.command == "dns":
            return cmd_dns(args)
        return cmd_ptr(args)
    except ReconError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:              # es. cartella di output non scrivibile
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nInterrupted. Raw nmap files already written are kept in the output folder.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
