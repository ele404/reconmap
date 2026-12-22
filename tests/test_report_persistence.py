"""
Test del salvataggio dei report: cartelle riutilizzate, errori a meta' scrittura, file vuoti.

Tutto offline: dati inventati, cartelle temporanee, nessuna scansione. Le funzioni di
salvataggio sono quelle vere; i mock servono solo a provocare errori del filesystem.
"""

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import reconmap as rm
from tests.test_cli import run_main
from tests.test_nmap import FakeNmap
from tests.test_output import make_host, open_port

SCAN_FILES = {"summary.md", "next-steps.md", "summary.json", "hosts.txt"}
IS_ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


def snapshot(folder):
    """{percorso: contenuto} di tutta la cartella, comprese sottocartelle, link e temporanei."""
    content = {}
    for path in sorted(Path(folder).rglob("*")):
        name = path.relative_to(folder).as_posix()
        if path.is_symlink():
            content[name] = ("link", os.readlink(path))
        else:
            content[name] = "dir" if path.is_dir() else path.read_bytes()
    return content


def save_scan(folder, address, names=(), generated="now"):
    host = make_host(open_port(22, "ssh"), address=address, hostnames=names)
    rm.write_scan_outputs(str(folder), [host], generated)


def save_dns(folder, domain, subdomains):
    """Comando dns completo, con il risultato dell'enumerazione gia' pronto."""
    result = {"domain": domain, "server": "127.0.0.1", "records": {}, "zone_transfers": [],
              "wildcard": [], "subdomains": subdomains, "errors": []}
    with mock.patch("reconmap.enumerate_domain", return_value=result):
        return run_main(["dns", domain, "--dns-server", "127.0.0.1", "-o", str(folder)])


def save_ptr(folder, found):
    """Comando ptr completo, con il risultato della ricerca gia' pronto."""
    with mock.patch("reconmap.ptr_sweep", return_value=found):
        return run_main(["ptr", "10.0.0.0/29", "--dns-server", "127.0.0.1", "-o", str(folder)])


class FailAt:
    """Come la funzione vera, ma alle chiamate indicate solleva un errore (prima o dopo averla eseguita)."""

    def __init__(self, real, calls, error, after=False):
        self.real, self.calls, self.error, self.after = real, calls, error, after
        self.count = 0

    def __call__(self, *args, **kwargs):
        self.count += 1
        if self.count not in self.calls:
            return self.real(*args, **kwargs)
        if self.after:
            self.real(*args, **kwargs)
        raise self.error


class TempFolderTestCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.folder = self.base / "recon"
        self.folder.mkdir()


class OptionalFileTests(TempFolderTestCase):
    """R01: etc_hosts_suggested.txt deve parlare dell'ultima scansione, o non esserci."""

    def test_t01_stale_attachment_is_removed(self):
        save_scan(self.folder, "192.0.2.1", ["old.test"])
        save_scan(self.folder, "192.0.2.2")
        files = snapshot(self.folder)
        self.assertEqual(set(files), SCAN_FILES)
        self.assertEqual(files["hosts.txt"], b"192.0.2.2\n")
        self.assertNotIn(b"192.0.2.1", b"".join(files.values()))

    def test_t02_only_invalid_names_means_no_attachment(self):
        save_scan(self.folder, "192.0.2.1", ["evil;name", "a b"])
        self.assertEqual(set(snapshot(self.folder)), SCAN_FILES)

    def test_t03_attachment_has_only_the_new_names(self):
        save_scan(self.folder, "192.0.2.1", ["old.test"])
        save_scan(self.folder, "192.0.2.2", ["new.test"])
        self.assertEqual(snapshot(self.folder)["etc_hosts_suggested.txt"], b"192.0.2.2 new.test\n")


class AllOrNothingTests(TempFolderTestCase):
    """R02: dopo un errore la cartella contiene il report di prima, non un misto."""

    def assert_save_fails_without_changes(self, *causes):
        before = snapshot(self.folder)
        with self.assertRaises(rm.ReconError) as context:
            save_scan(self.folder, "192.0.2.2")
        self.assertEqual(snapshot(self.folder), before)
        for cause in causes:
            self.assertIn(cause, str(context.exception))

    def test_t04_directory_in_place_of_a_report(self):
        save_scan(self.folder, "192.0.2.1", ["old.test"])
        (self.folder / "next-steps.md").unlink()
        (self.folder / "next-steps.md").mkdir()
        self.assert_save_fails_without_changes("next-steps.md", "not a regular file")

    def test_t05_json_serialization_error(self):
        save_scan(self.folder, "192.0.2.1", ["old.test"])
        before = snapshot(self.folder)
        broken = make_host(open_port(80, "http", scripts={"id": object()}), address="192.0.2.2")
        with self.assertRaises(rm.ReconError) as context:
            rm.write_scan_outputs(str(self.folder), [broken], "now")
        self.assertIn("summary.json", str(context.exception))
        self.assertEqual(snapshot(self.folder), before)

    def test_t06_second_replacement_fails(self):
        save_scan(self.folder, "192.0.2.1", ["old.test"])
        with mock.patch("reconmap.os.replace", FailAt(os.replace, {2}, OSError(28, "No space left on device"))):
            self.assert_save_fails_without_changes("next-steps.md", "No space left on device")

    def test_t06_failure_at_any_step(self):
        # B non ha nomi: 4 sostituzioni (os.replace) e poi la rimozione del vecchio allegato (os.remove)
        save_scan(self.folder, "192.0.2.1", ["old.test"])
        for function, step in [("replace", 1), ("replace", 2), ("replace", 3), ("replace", 4), ("remove", 1)]:
            fail = FailAt(getattr(os, function), {step}, OSError(5, "Input/output error"))
            with self.subTest(function=function, step=step), mock.patch(f"reconmap.os.{function}", fail):
                self.assert_save_fails_without_changes("Input/output error")

    def test_t07_failure_in_an_empty_folder(self):
        with mock.patch("reconmap.os.replace", FailAt(os.replace, {2}, OSError(28, "No space left on device"))):
            self.assert_save_fails_without_changes("No space left on device")
        self.assertEqual(snapshot(self.folder), {})

    def test_failure_while_preparing_the_files(self):
        save_scan(self.folder, "192.0.2.1", ["old.test"])
        with mock.patch("reconmap.shutil.copy2", FailAt(None, {1}, OSError(28, "No space left on device"))):
            self.assert_save_fails_without_changes("No space left on device")

    def test_ctrl_c_right_after_a_replacement(self):
        # Il file e' gia' stato sostituito ma il programma non ha fatto in tempo ad annotarlo
        save_scan(self.folder, "192.0.2.1", ["old.test"])
        before = snapshot(self.folder)
        for step in (1, 2, 3, 4):
            fail = FailAt(os.replace, {step}, KeyboardInterrupt(), after=True)
            with self.subTest(step=step), mock.patch("reconmap.os.replace", fail):
                with self.assertRaises(KeyboardInterrupt):
                    save_scan(self.folder, "192.0.2.2")
                self.assertEqual(snapshot(self.folder), before)

    def test_t08_restore_fails_too(self):
        save_scan(self.folder, "192.0.2.1", ["old.test"])
        before = snapshot(self.folder)
        # 1: summary.md pubblicato; 2: next-steps.md fallisce; 3: fallisce il ripristino di summary.md
        errors = iter([OSError(28, "No space left on device"), OSError(5, "Input/output error")])
        real, calls = os.replace, []

        def replace(source, target):
            calls.append(target)
            if len(calls) > 1:
                raise next(errors)
            real(source, target)

        with mock.patch("reconmap.os.replace", replace), self.assertRaises(rm.ReconError) as context:
            save_scan(self.folder, "192.0.2.2")
        message = str(context.exception)
        self.assertIn("No space left on device", message)
        self.assertIn("Input/output error", message)
        copies = [p for p in self.folder.rglob("summary.md") if p.parent != self.folder]
        self.assertEqual([p.read_bytes() for p in copies], [before["summary.md"]])
        self.assertIn(str(copies[0].parent), message)

    def test_t12_other_files_are_left_alone(self):
        (self.folder / "notes.md").write_bytes(b"my notes\r\n")
        (self.folder / "192.0.2.1").mkdir()
        (self.folder / "192.0.2.1" / "ports.xml").write_bytes(b"<raw/>")
        save_scan(self.folder, "192.0.2.1", ["old.test"])
        first = snapshot(self.folder)
        save_scan(self.folder, "192.0.2.1", ["old.test"])
        self.assertEqual(snapshot(self.folder), first)
        self.assertEqual(first["notes.md"], b"my notes\r\n")
        self.assertEqual(first["192.0.2.1/ports.xml"], b"<raw/>")

    def test_t13_symbolic_link_is_refused(self):
        outside = self.base / "outside.txt"
        outside.write_bytes(b"do not touch")
        for name, target in [("summary.json", outside), ("etc_hosts_suggested.txt", self.base / "missing")]:
            link = self.folder / name
            link.symlink_to(target)
            with self.subTest(name=name):
                self.assert_save_fails_without_changes(name, "not a regular file")
            link.unlink()
        self.assertEqual(outside.read_bytes(), b"do not touch")
        self.assertFalse((self.base / "missing").exists())

    def test_unexpected_names_are_refused(self):
        for name in ("../summary.md", str(self.base / "summary.md"), "sub/summary.md", "sub\\summary.md",
                     "", ".", "..", "notes.md", "summary.md\n", "dns_../x.json"):
            with self.subTest(name=name), self.assertRaises(rm.ReconError):
                rm.save_reports(str(self.folder), {"hosts.txt": b"", name: b"x"})
        self.assertEqual(snapshot(self.base), {"recon": "dir"})


class FileAttributeTests(TempFolderTestCase):
    """Sostituire un file ne crea uno nuovo: permessi e proprietario non devono cambiare."""

    def test_permissions_are_kept(self):
        save_scan(self.folder, "192.0.2.1")
        (self.folder / "summary.md").chmod(0o600)
        save_scan(self.folder, "192.0.2.2")
        self.assertEqual(stat.S_IMODE((self.folder / "summary.md").stat().st_mode), 0o600)

    def test_new_files_follow_the_umask(self):
        self.addCleanup(os.umask, os.umask(0o027))
        save_scan(self.folder, "192.0.2.1")
        self.assertEqual(stat.S_IMODE((self.folder / "summary.md").stat().st_mode), 0o640)

    @unittest.skipUnless(IS_ROOT, "changing the owner needs root")
    def test_owner_is_kept_when_running_as_root(self):
        # scan normale, poi "sudo ... --os": i report devono restare dell'utente
        save_scan(self.folder, "192.0.2.1")
        os.chown(self.folder / "summary.md", 12345, 12345)
        save_scan(self.folder, "192.0.2.2")
        info = (self.folder / "summary.md").stat()
        self.assertEqual((info.st_uid, info.st_gid), (12345, 12345))

    @unittest.skipIf(IS_ROOT, "root can write read-only files")
    def test_read_only_report_is_not_replaced(self):
        save_scan(self.folder, "192.0.2.1")
        (self.folder / "summary.json").chmod(0o444)
        before = snapshot(self.folder)
        with self.assertRaises(rm.ReconError) as context:
            save_scan(self.folder, "192.0.2.2")
        self.assertIn("summary.json", str(context.exception))
        self.assertEqual(snapshot(self.folder), before)


class EmptyListTests(TempFolderTestCase):
    """R03: un host per riga, quindi zero host = zero byte."""

    def test_t09_hosts_file_bytes(self):
        for addresses, expected in [([], b""), (["192.0.2.1"], b"192.0.2.1\n"),
                                    (["192.0.2.1", "192.0.2.2"], b"192.0.2.1\n192.0.2.2\n")]:
            with self.subTest(hosts=len(addresses)):
                rm.write_scan_outputs(str(self.folder), [make_host(address=a) for a in addresses], "now")
                self.assertEqual((self.folder / "hosts.txt").read_bytes(), expected)


class DnsAndPtrFileTests(TempFolderTestCase):
    """R04: la stessa regola di R01 per gli allegati di dns e ptr."""

    def setUp(self):
        super().setUp()
        save_dns(self.folder, "other.test", {"www.other.test": ["192.0.2.9"]})
        save_dns(self.folder, "lab.test", {"www.lab.test": ["192.0.2.1"]})
        save_ptr(self.folder, {"192.0.2.3": ["ptr.lab.test"]})
        self.before = snapshot(self.folder)

    def test_formats(self):
        self.assertEqual(set(self.before), {"dns_other.test.json", "dns_lab.test.json", "dns_hosts_suggested.txt",
                                            "ptr.json", "ptr_hosts_suggested.txt"})
        self.assertEqual(self.before["dns_hosts_suggested.txt"], b"192.0.2.1 www.lab.test\n")
        self.assertEqual(self.before["ptr_hosts_suggested.txt"], b"192.0.2.3 ptr.lab.test\n")
        self.assertEqual(self.before["ptr.json"], b'{\n  "192.0.2.3": [\n    "ptr.lab.test"\n  ]\n}')

    def test_t10_dns_attachment_is_removed(self):
        code, out, _err = save_dns(self.folder, "lab.test", {})
        after = snapshot(self.folder)
        self.assertEqual(code, 0)
        self.assertIn("Results saved", out)
        self.assertEqual(json.loads(after.pop("dns_lab.test.json"))["subdomains"], {})
        del self.before["dns_lab.test.json"], self.before["dns_hosts_suggested.txt"]
        self.assertEqual(after, self.before)                    # altri domini e file ptr intatti

    def test_t11_ptr_attachment_is_removed(self):
        code, _out, _err = save_ptr(self.folder, {})
        after = snapshot(self.folder)
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(after.pop("ptr.json")), {})
        del self.before["ptr.json"], self.before["ptr_hosts_suggested.txt"]
        self.assertEqual(after, self.before)                    # file dns intatti


class CliErrorTests(TempFolderTestCase):
    """T14: se il salvataggio fallisce si vede dal codice di uscita, e niente "Results saved"."""

    def assert_reported(self, result, name):
        code, out, err = result
        self.assertEqual(code, 2)
        self.assertNotIn("Results saved", out)
        self.assertIn("Error:", err)
        self.assertIn(name, err)

    def test_t14_scan(self):
        (self.folder / "summary.json").mkdir()
        with mock.patch("reconmap.shutil.which", return_value="/usr/bin/nmap"):
            result = run_main(["scan", "10.0.0.0/29", "-o", str(self.folder)], runner=FakeNmap())
        self.assert_reported(result, "summary.json")
        self.assertFalse((self.folder / "summary.md").exists())

    def test_t14_dns(self):
        (self.folder / "dns_hosts_suggested.txt").mkdir()
        self.assert_reported(save_dns(self.folder, "lab.test", {"www.lab.test": ["192.0.2.1"]}),
                             "dns_hosts_suggested.txt")
        self.assertFalse((self.folder / "dns_lab.test.json").exists())

    def test_t14_ptr(self):
        (self.folder / "ptr_hosts_suggested.txt").mkdir()
        self.assert_reported(save_ptr(self.folder, {"192.0.2.3": ["ptr.lab.test"]}), "ptr_hosts_suggested.txt")
        self.assertFalse((self.folder / "ptr.json").exists())


if __name__ == "__main__":
    unittest.main()
