"""Test dei comandi consigliati e dei report (Markdown, JSON, file hosts)."""

import json
import os
import tempfile
import unittest

import reconmap as rm


def make_host(*ports, address="10.0.0.5", hostnames=(), os_guess=""):
    return rm.Host(address=address, hostnames=list(hostnames), ports=list(ports), os_guess=os_guess)


def open_port(number, service="", product="", version="", tunnel="", scripts=None, extrainfo=""):
    return rm.Port(number, "tcp", "open", service, product, version, extrainfo, tunnel, scripts or {})


class SuggestionTests(unittest.TestCase):
    def test_service_key(self):
        self.assertEqual(rm.service_key(open_port(22, "ssh")), "ssh")
        self.assertEqual(rm.service_key(open_port(8080, "http-proxy")), "web")
        self.assertEqual(rm.service_key(open_port(9999, "http")), "web")
        self.assertEqual(rm.service_key(open_port(445, "microsoft-ds")), "smb")
        self.assertEqual(rm.service_key(open_port(139, "")), "smb")
        self.assertEqual(rm.service_key(open_port(3306, "mysql")), "mysql")
        self.assertIsNone(rm.service_key(open_port(31337, "elite")))

    def test_make_url(self):
        self.assertEqual(rm.make_url("10.0.0.5", open_port(80, "http")), "http://10.0.0.5")
        self.assertEqual(rm.make_url("10.0.0.5", open_port(443, "http", tunnel="ssl")), "https://10.0.0.5")
        self.assertEqual(rm.make_url("10.0.0.5", open_port(8080, "http")), "http://10.0.0.5:8080")
        self.assertEqual(rm.make_url("10.0.0.5", open_port(8443, "https")), "https://10.0.0.5:8443")
        self.assertEqual(rm.make_url("fd00::5", open_port(80, "http")), "http://[fd00::5]")

    def test_web_commands(self):
        commands = rm.commands_for_port(make_host(), open_port(8080, "http"))
        self.assertIn("whatweb http://10.0.0.5:8080", commands)
        self.assertTrue(any(c.startswith("gobuster dir -u http://10.0.0.5:8080") for c in commands))

    def test_smb_commands(self):
        commands = rm.commands_for_port(make_host(), open_port(445, "microsoft-ds"))
        self.assertIn("smbclient -L //10.0.0.5/ -N", commands)
        self.assertTrue(any("smb-vuln-ms17-010" in c and "-p445" in c for c in commands))

    def test_unknown_service_without_version_has_no_commands(self):
        self.assertEqual(rm.commands_for_port(make_host(), open_port(31337, "elite")), [])

    def test_searchsploit_line(self):
        commands = rm.commands_for_port(make_host(), open_port(21, "ftp", "vsftpd", "2.3.4"))
        self.assertIn("searchsploit 'vsftpd 2.3.4'", commands)

    def test_banner_cannot_inject_commands(self):
        # Il banner lo decide la macchina scansionata: non deve diventare un comando
        evil = open_port(21, "ftp", "Evil; rm -rf / $(id)", "1.0\nsecond line")
        searchsploit = [c for c in rm.commands_for_port(make_host(), evil) if c.startswith("searchsploit")]
        self.assertEqual(searchsploit, ["searchsploit 'Evil; rm -rf / $(id) 1.0 second line'"])

    def test_address_is_quoted(self):
        commands = rm.commands_for_port(make_host(address="10.0.0.5;id"), open_port(23, "telnet"))
        self.assertEqual(commands, ["nc -nv '10.0.0.5;id' 23"])


class RenderTests(unittest.TestCase):
    def test_summary_table_and_notice(self):
        host = make_host(open_port(22, "ssh", "OpenSSH", "8.2p1"), open_port(80, "http", "Apache httpd", "2.4.41"),
                         hostnames=["web01.lab.test"], os_guess="Linux 5.4 (95%)")
        text = rm.render_summary([host], "2026-12-16 10:00:00 UTC")
        self.assertIn("## 10.0.0.5 (web01.lab.test)", text)
        self.assertIn("| 22/tcp | ssh | OpenSSH 8.2p1 |", text)
        self.assertIn("OS guess: Linux 5.4 (95%)", text)
        self.assertIn("Authorized use only", text)
        self.assertIn("Hosts up: 1 | with open ports: 1", text)

    def test_untrusted_text_is_neutralised(self):
        port = open_port(80, "http", "Evil | Server", "1.0", scripts={"http-title": "```\n# injected heading"})
        text = rm.render_summary([make_host(port)], "now")
        self.assertIn("Evil \\| Server 1.0", text)
        self.assertNotIn("```\n# injected", text)
        self.assertEqual(text.count("```"), 2)                 # solo l'apertura e la chiusura del nostro blocco

    def test_long_script_output_is_truncated(self):
        port = open_port(80, "http", scripts={"x": "A" * 5000})
        self.assertIn("[...truncated]", rm.render_summary([make_host(port)], "now"))

    def test_host_without_ports(self):
        self.assertIn("No open TCP ports found.", rm.render_summary([make_host()], "now"))

    def test_next_steps(self):
        text = rm.render_next_steps([make_host(open_port(22, "ssh")), make_host(address="10.0.0.9")])
        self.assertIn("## 10.0.0.5", text)
        self.assertNotIn("10.0.0.9", text)                     # host senza porte aperte: omesso
        self.assertIn("nmap -sU --top-ports 20 -n 10.0.0.5", text)
        self.assertIn("authorized to test", text)

    def test_next_steps_labels_are_sanitised(self):
        port = open_port(80, "http\nrm -rf /", "Apache")
        text = rm.render_next_steps([make_host(port)])
        self.assertFalse(any(line.startswith("rm ") for line in text.splitlines()))

    def test_hosts_file(self):
        pairs = [("10.0.0.6", "Dev.Lab.Test."), ("10.0.0.5", "web01.lab.test"), ("10.0.0.5", "www.lab.test"),
                 ("10.0.0.5", "web01.lab.test"), ("10.0.0.7", "evil;name"), ("10.0.0.8", "a b"),
                 ("not-an-ip", "x.lab.test"), ("10.0.0.9", "")]
        self.assertEqual(rm.render_hosts_file(pairs), "10.0.0.5 web01.lab.test www.lab.test\n10.0.0.6 dev.lab.test")

    def test_describe_host(self):
        line = rm.describe_host(make_host(open_port(22, "ssh"), open_port(80, "http")))
        self.assertIn("2 open: 22/ssh, 80/http", line)

    def test_write_scan_outputs(self):
        host = make_host(open_port(22, "ssh"), hostnames=["web01.lab.test"])
        with tempfile.TemporaryDirectory() as folder:
            out = os.path.join(folder, "recon")
            rm.write_scan_outputs(out, [host, make_host(address="10.0.0.9")], "now")
            names = sorted(os.listdir(out))
            with open(os.path.join(out, "summary.json"), encoding="utf-8") as handle:
                data = json.load(handle)
            with open(os.path.join(out, "hosts.txt"), encoding="utf-8") as handle:
                hosts_txt = handle.read()
            with open(os.path.join(out, "etc_hosts_suggested.txt"), encoding="utf-8") as handle:
                etc_hosts = handle.read()
        self.assertEqual(names, ["etc_hosts_suggested.txt", "hosts.txt", "next-steps.md", "summary.json", "summary.md"])
        self.assertEqual(data["hosts"][0]["ports"][0]["service"], "ssh")
        self.assertEqual(hosts_txt, "10.0.0.5\n10.0.0.9\n")
        self.assertEqual(etc_hosts, "10.0.0.5 web01.lab.test\n")

    def test_no_hostnames_no_etc_hosts_file(self):
        with tempfile.TemporaryDirectory() as folder:
            rm.write_scan_outputs(folder, [make_host(open_port(22, "ssh"))], "now")
            self.assertNotIn("etc_hosts_suggested.txt", os.listdir(folder))


if __name__ == "__main__":
    unittest.main()
