"""Test della parte nmap: lettura XML, comandi, controllo dell'ambito e flusso di scansione."""

import os
import socket
import tempfile
import threading
import unittest

import reconmap as rm

SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV -sC" start="1" version="7.94">
<host><status state="up" reason="syn-ack"/>
<address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames><hostname name="web01.lab.test" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="8.2p1 Ubuntu 4ubuntu0.5" extrainfo="Ubuntu Linux; protocol 2.0" method="probed" conf="10"/></port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http" product="Apache httpd" version="2.4.41" method="probed" conf="10"/><script id="http-title" output="Welcome | Test"/></port>
<port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/><service name="http" tunnel="ssl" product="nginx" method="probed" conf="10"/></port>
<port protocol="tcp" portid="3306"><state state="closed" reason="reset"/><service name="mysql" method="table" conf="3"/></port>
</ports>
<os><osmatch name="Linux 5.4" accuracy="95" line="1"/></os>
</host>
<host><status state="down" reason="no-response"/><address addr="10.0.0.9" addrtype="ipv4"/></host>
</nmaprun>
"""


def host_xml(address, ports=(), names=()):
    """XML nmap minimo per un host. ports: [(numero, nome_servizio)]."""
    hostnames = "".join(f'<hostname name="{n}" type="PTR"/>' for n in names)
    port_nodes = "".join(
        f'<port protocol="tcp" portid="{n}"><state state="open"/><service name="{s}"/></port>' for n, s in ports)
    return (f'<nmaprun><host><status state="up"/><address addr="{address}" addrtype="ipv4"/>'
            f'<hostnames>{hostnames}</hostnames><ports>{port_nodes}</ports></host></nmaprun>')


def two_hosts_xml():
    return ('<nmaprun>'
            '<host><status state="up"/><address addr="10.0.0.6" addrtype="ipv4"/></host>'
            '<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>'
            '<hostnames><hostname name="web01.lab.test" type="PTR"/></hostnames></host>'
            '</nmaprun>')


class FakeNmap:
    """Sostituisce nmap: scrive file XML finti dove nmap li scriverebbe davvero."""

    def __init__(self, fail_hosts=(), discovery_xml=None):
        self.commands, self.fail_hosts = [], set(fail_hosts)
        self.discovery_xml = discovery_xml if discovery_xml is not None else two_hosts_xml()
        self._lock = threading.Lock()

    @staticmethod
    def _write(path, text):
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)

    def __call__(self, command):
        with self._lock:
            self.commands.append(command)
        address = command[-1]
        if "-sn" in command:
            self._write(command[command.index("-oX") + 1], self.discovery_xml)
        elif "-sV" in command:
            ports = [(int(p), "ssh" if p == "22" else "http") for p in command[command.index("-p") + 1].split(",")]
            self._write(command[command.index("-oA") + 1] + ".xml", host_xml(address, ports))
        else:
            if address in self.fail_hosts:
                raise rm.ReconError("nmap failed (1): boom")
            ports = [(22, "ssh"), (80, "http")] if address.endswith(".5") else []
            self._write(command[command.index("-oX") + 1], host_xml(address, ports))


class ParsingTests(unittest.TestCase):
    def test_parse_sample(self):
        hosts = rm.parse_nmap_xml(SAMPLE_XML)
        self.assertEqual([h.address for h in hosts], ["10.0.0.5", "10.0.0.9"])
        host, down = hosts
        self.assertEqual(host.status, "up")
        self.assertEqual(down.status, "down")
        self.assertEqual(host.hostnames, ["web01.lab.test"])
        self.assertEqual(host.os_guess, "Linux 5.4 (95%)")
        self.assertEqual([p.number for p in host.ports], [22, 80, 443, 3306])
        self.assertEqual([p.number for p in host.open_ports()], [22, 80, 443])

    def test_service_details(self):
        ssh, http, https, _mysql = rm.parse_nmap_xml(SAMPLE_XML)[0].ports
        self.assertEqual(ssh.version_text(), "OpenSSH 8.2p1 Ubuntu 4ubuntu0.5 (Ubuntu Linux; protocol 2.0)")
        self.assertEqual(http.scripts, {"http-title": "Welcome | Test"})
        self.assertEqual(https.tunnel, "ssl")

    def test_invalid_xml(self):
        with self.assertRaises(rm.ReconError):
            rm.parse_nmap_xml("<nmaprun><host>")

    def test_missing_file(self):
        with self.assertRaises(rm.ReconError):
            rm.parse_nmap_file("/nonexistent/file.xml")

    def test_host_without_address_is_skipped(self):
        self.assertEqual(rm.parse_nmap_xml("<nmaprun><host><status state='up'/></host></nmaprun>"), [])


class CommandTests(unittest.TestCase):
    def test_discovery(self):
        self.assertEqual(rm.discovery_command(["10.0.0.0/24", "10.0.1.5"], "d.xml"),
                         ["nmap", "-sn", "-n", "-oX", "d.xml", "10.0.0.0/24", "10.0.1.5"])

    def test_portscan_all_ports_and_top_ports(self):
        full = rm.portscan_command("10.0.0.5", "p.xml")
        self.assertIn("-p-", full)
        self.assertEqual(full[-1], "10.0.0.5")
        self.assertEqual(full[full.index("--min-rate") + 1], "1000")
        top = rm.portscan_command("10.0.0.5", "p.xml", top_ports=100, min_rate=500)
        self.assertNotIn("-p-", top)
        self.assertEqual(top[top.index("--top-ports") + 1], "100")
        self.assertEqual(top[top.index("--min-rate") + 1], "500")

    def test_service_command(self):
        command = rm.service_command("10.0.0.5", [22, 80], "out/services")
        self.assertEqual(command[command.index("-p") + 1], "22,80")
        self.assertIn("-sV", command)
        self.assertIn("-sC", command)
        self.assertNotIn("-O", command)
        self.assertIn("-O", rm.service_command("10.0.0.5", [22], "x", os_detect=True))

    def test_plan_with_discovery(self):
        plan = rm.plan_commands(["10.0.0.0/30"], "out", rm.ScanOptions())
        self.assertIn("-sn", plan[0])
        self.assertTrue(plan[1][0].startswith("#"))

    def test_plan_skip_discovery_expands_network(self):
        plan = rm.plan_commands(["10.0.0.0/30"], "out", rm.ScanOptions(skip_discovery=True))
        targets = [c[-1] for c in plan if c[0] == "nmap" and "-p-" in c]
        self.assertEqual(targets, ["10.0.0.1", "10.0.0.2"])


class TargetTests(unittest.TestCase):
    def test_valid_targets(self):
        for target in ("10.0.0.5", "10.0.0.0/24", "host.lab.test", "fe80::1", "::1", " 10.0.0.5 "):
            rm.validate_target(target)

    def test_invalid_targets(self):
        for target in ("-oN/tmp/x", "--script=evil", "10.0.0.5;id", "a b", "$(id)", "", "x" * 300, "a`b"):
            with self.assertRaises(rm.ReconError, msg=target):
                rm.validate_target(target)

    def test_expand_target(self):
        self.assertEqual(rm.expand_target("10.0.0.0/30"), ["10.0.0.1", "10.0.0.2"])
        self.assertEqual(rm.expand_target("10.0.0.7"), ["10.0.0.7"])
        self.assertEqual(rm.expand_target("host.lab.test"), ["host.lab.test"])
        with self.assertRaises(rm.ReconError):
            rm.expand_target("10.0.0.0/8")

    def test_hostname_validation(self):
        for name in ("web01.lab.test", "a", "_dmarc.lab.test", "x-y.example.com"):
            self.assertTrue(rm.is_valid_hostname(name), name)
        for name in ("", "evil;name", "a b", "-bad.com", "bad-.com", "a..b", "x" * 300, None):
            self.assertFalse(rm.is_valid_hostname(name), name)


class ScopeTests(unittest.TestCase):
    @staticmethod
    def resolver_for(address):
        return lambda host, port: [(socket.AF_INET, None, None, "", (address, 0))]

    def test_private_targets_are_allowed(self):
        rm.check_scope(["10.0.0.5", "192.168.1.0/24", "172.16.0.0/12", "127.0.0.1", "fd00::/8"], False)

    def test_public_targets_are_refused(self):
        for target in ("8.8.8.8", "93.184.216.34", "1.1.1.0/24", "10.0.0.0/7"):
            with self.assertRaises(rm.ReconError, msg=target):
                rm.check_scope([target], False)

    def test_allow_public(self):
        rm.check_scope(["8.8.8.8"], True)

    def test_hostname_resolving_to_private(self):
        rm.check_scope(["web01.lab.test"], False, self.resolver_for("192.168.1.5"))

    def test_hostname_resolving_to_public(self):
        with self.assertRaises(rm.ReconError) as context:
            rm.check_scope(["example.com"], False, self.resolver_for("93.184.216.34"))
        self.assertIn("--allow-public", str(context.exception))

    def test_unresolvable_hostname(self):
        def failing(host, port):
            raise socket.gaierror("no such host")
        with self.assertRaises(rm.ReconError) as context:
            rm.check_scope(["nope.lab.test"], False, failing)
        self.assertIn("/etc/hosts", str(context.exception))

    def test_one_public_target_among_private_ones(self):
        with self.assertRaises(rm.ReconError):
            rm.check_scope(["10.0.0.5", "8.8.8.8"], False)


class ScanFlowTests(unittest.TestCase):
    def run_scan(self, targets, options=None, **fake_kwargs):
        fake = FakeNmap(**fake_kwargs)
        messages = []
        with tempfile.TemporaryDirectory() as folder:
            hosts, errors = rm.scan_targets(targets, folder, options or rm.ScanOptions(), fake, messages.append)
            files = sorted(os.listdir(folder))
            host_files = sorted(os.listdir(os.path.join(folder, "10.0.0.5"))) if "10.0.0.5" in files else []
        return hosts, errors, fake, messages, files, host_files

    def test_full_flow(self):
        hosts, errors, fake, _messages, files, host_files = self.run_scan(["10.0.0.0/29"])
        self.assertEqual(errors, [])
        self.assertEqual([h.address for h in hosts], ["10.0.0.5", "10.0.0.6"])     # ordinati per IP
        web, empty = hosts
        self.assertEqual([p.number for p in web.open_ports()], [22, 80])
        self.assertEqual(web.hostnames, ["web01.lab.test"])                         # nomi dalla discovery
        self.assertEqual(empty.open_ports(), [])
        # 1 discovery + 2 scansioni porte + 1 scansione servizi (solo per l'host con porte aperte)
        self.assertEqual(len(fake.commands), 4)
        self.assertEqual(sum(1 for c in fake.commands if "-sV" in c), 1)
        self.assertIn("discovery.xml", files)
        self.assertEqual(host_files, ["ports.xml", "services.xml"])

    def test_one_failing_host_does_not_stop_the_others(self):
        hosts, errors, _fake, messages, *_ = self.run_scan(["10.0.0.0/29"], fail_hosts={"10.0.0.6"})
        self.assertEqual([h.address for h in hosts], ["10.0.0.5"])
        self.assertEqual(len(errors), 1)
        self.assertIn("10.0.0.6", errors[0])
        self.assertTrue(any("boom" in m for m in messages))

    def test_skip_discovery(self):
        options = rm.ScanOptions(skip_discovery=True)
        hosts, _errors, fake, *_ = self.run_scan(["10.0.0.5"], options)
        self.assertFalse(any("-sn" in c for c in fake.commands))
        self.assertEqual([h.address for h in hosts], ["10.0.0.5"])

    def test_no_hosts_up_suggests_skip_discovery(self):
        hosts, _errors, _fake, messages, *_ = self.run_scan(["10.0.0.5"], discovery_xml="<nmaprun></nmaprun>")
        self.assertEqual(hosts, [])
        self.assertTrue(any("--skip-discovery" in m for m in messages))

    def test_run_command_reports_failures(self):
        with self.assertRaises(rm.ReconError):
            rm.run_command(["python3", "-c", "import sys; sys.stderr.write('bad thing'); sys.exit(3)"])
        with self.assertRaises(rm.ReconError):
            rm.run_command(["this-command-does-not-exist-xyz"])
        rm.run_command(["python3", "-c", "pass"])


if __name__ == "__main__":
    unittest.main()
