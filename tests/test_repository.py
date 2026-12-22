"""
Controlli sul repository, non sul programma: .gitignore, README e CI devono restare coerenti.

I test su .gitignore usano git in una cartella temporanea. Nelle immagini slim di Python git
non c'e' e vengono saltati: in CI li esegue il job "lint".
"""

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.test_cli import run_main
from tests.test_nmap import FakeNmap

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


@unittest.skipUnless(shutil.which("git"), "git is not installed")
class GitignoreTests(unittest.TestCase):
    """RM-03: i risultati di una scansione non devono poter finire in un commit per sbaglio."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name) / "repo"
        self.repo.mkdir()
        # niente configurazione personale: un excludesFile globale falserebbe il risultato
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(HOME=temporary.name, XDG_CONFIG_HOME=temporary.name, GIT_CONFIG_NOSYSTEM="1")
        self.git("init", "-q")
        shutil.copy(ROOT / ".gitignore", self.repo)

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True,
                              capture_output=True, text=True).stdout

    def committable(self):
        """I file che "git add ." aggiungerebbe."""
        return set(self.git("ls-files", "--others", "--exclude-standard").splitlines()) - {".gitignore"}

    def run_every_command(self, folder):
        dns = {"domain": "lab.test", "server": "127.0.0.1", "records": {}, "zone_transfers": [],
               "wildcard": [], "subdomains": {"www.lab.test": ["10.0.0.5"]}, "errors": []}
        with mock.patch("reconmap.shutil.which", return_value="/usr/bin/nmap"), \
                mock.patch("reconmap.enumerate_domain", return_value=dns), \
                mock.patch("reconmap.ptr_sweep", return_value={"10.0.0.5": ["www.lab.test"]}):
            for argv in (["scan", "10.0.0.0/29"], ["dns", "lab.test", "--dns-server", "127.0.0.1"],
                         ["ptr", "10.0.0.0/29", "--dns-server", "127.0.0.1"]):
                code, _out, err = run_main([*argv, "-o", str(folder)], runner=FakeNmap())
                self.assertEqual(code, 0, err)
        # nmap vero, con -oA, scrive anche questi due
        for name in ("services.nmap", "services.gnmap"):
            (folder / "10.0.0.5" / name).write_text("raw")

    def test_results_are_ignored_whatever_the_folder(self):
        for folder in ("recon", "recon_lab", "output", "clients/acme", "."):
            with self.subTest(folder=folder):
                self.run_every_command(self.repo / folder)
                self.assertTrue((self.repo / folder / "etc_hosts_suggested.txt").exists())
                self.assertEqual(self.committable(), set())

    def test_leftover_temporary_folder_is_ignored(self):
        old = self.repo / "output" / ".reconmap-ab12" / "old"
        old.mkdir(parents=True)
        (old / "anything.txt").write_text("previous report")
        self.assertEqual(self.committable(), set())

    def test_legitimate_files_can_be_committed(self):
        names = {"tests/fixtures/summary.json", "tests/fixtures/ports.xml", "docs/hosts.txt", "docs/summary.md",
                 "examples/config.json", "examples/notes.xml", "output.py", "CHANGELOG.md"}
        names |= {path.relative_to(ROOT).as_posix() for pattern in ("*.py", "*.md", "tests/*.py", "docs/*.md",
                                                                    ".github/**/*.yml", ".github/**/*.txt")
                  for path in ROOT.glob(pattern)}
        for name in names:
            path = self.repo / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("x")
        self.assertEqual(self.committable(), names)

    def test_python_cache_is_ignored_in_tests_too(self):
        cache = self.repo / "tests" / "__pycache__"
        cache.mkdir(parents=True)
        (cache / "x.cpython-313.pyc").write_bytes(b"x")
        self.assertEqual(self.committable(), set())


class ContinuousIntegrationTests(unittest.TestCase):
    def test_readme_lists_the_versions_tested_in_ci(self):
        # RM-02
        matrix = re.search(r"python-version: \[(.+)\]", (ROOT / ".github/workflows/ci.yml").read_text("utf-8"))
        tested = re.findall(r"\d+\.\d+", matrix.group(1))
        readme = (ROOT / "README.md").read_text("utf-8")
        sentence = re.search(r"CI runs the tests on Python (.+?) \(", readme)
        self.assertEqual(re.findall(r"\d+\.\d+", sentence.group(1)), tested)
        self.assertIn(f"Python {tested[0]} or newer", readme)

    def test_actions_are_pinned_to_a_commit(self):
        # RM-04: un tag si puo' spostare su un altro commit, uno SHA no
        self.assertTrue(WORKFLOWS)
        for workflow in WORKFLOWS:
            uses = re.findall(r"uses:\s*(.+)", workflow.read_text("utf-8"))
            for line in uses:
                with self.subTest(workflow=workflow.name, uses=line):
                    self.assertRegex(line, r"^[\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$")

    def test_ci_tools_have_an_exact_version(self):
        # RM-04
        for workflow in WORKFLOWS:
            for line in re.findall(r"pip install (.+)", workflow.read_text("utf-8")):
                with self.subTest(workflow=workflow.name, install=line):
                    self.assertRegex(line, r"^-r \.github/[\w-]+\.txt$")
                    requirements = (ROOT / line[3:].strip()).read_text("utf-8").splitlines()
                    for requirement in [r for r in requirements if r and not r.startswith("#")]:
                        self.assertRegex(requirement, r"^[\w-]+==\d+(\.\d+)+$")


if __name__ == "__main__":
    unittest.main()
