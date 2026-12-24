"""Files marked as false alarms: no longer blocked, still warned about, and only that exact content."""

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gitprotector import trust
from gitprotector.rules import Finding
from gitprotector.scanner import ScanReport, scan_content

from . import samples
from .test_git_hooks import GitHooksEndToEnd as Base

CODE = samples.EXEC_B64 + "\nprint(1)\n"


class Marks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gp-trust-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        patch = mock.patch.dict(os.environ, {"GITPROTECTOR_HOME": self.tmp})
        patch.start()
        self.addCleanup(patch.stop)

    def one(self, path, text):
        found = scan_content(path, text if isinstance(text, bytes) else text.encode())
        self.assertEqual(1, len(found), found)
        return found[0]

    def test_mark_and_unmark(self):
        before = trust.digest()
        self.assertFalse(self.one("a.py", CODE).trusted)
        self.assertEqual(["exec-hidden-code"], trust.mark("C:\\x\\a.py", CODE.encode(), ["exec-hidden-code"]))
        f = self.one("src/a.py", CODE)
        self.assertEqual((True, "info"), (f.trusted, f.severity))
        self.assertTrue(f.title.startswith(trust.PREFIX))
        self.assertNotEqual(before, trust.digest())
        entry = trust.entries()[0]
        self.assertEqual({"id", "path", "rule", "sha256", "time"}, set(entry))
        self.assertTrue(trust.unmark(entry["id"]))
        self.assertFalse(trust.unmark(entry["id"]))
        self.assertFalse(self.one("a.py", CODE).trusted)
        events = [json.loads(x)["type"] for x in (Path(self.tmp) / "events.jsonl").read_text().splitlines()]
        self.assertEqual(["marked_safe", "unmarked_safe"], events)

    def test_only_this_content_name_and_rule(self):
        trust.mark("a.py", CODE.encode(), ["exec-hidden-code"])
        self.assertFalse(self.one("a.py", CODE + "x = 1\n").trusted)
        self.assertFalse(self.one("b.py", CODE).trusted)
        trust.mark("c.py", CODE.encode(), ["pipe-to-shell"])
        self.assertFalse(self.one("c.py", CODE).trusted)

    def test_line_ends_do_not_matter(self):
        trust.mark("a.py", CODE.replace("\n", "\r\n").encode(), ["exec-hidden-code"])
        self.assertTrue(self.one("a.py", CODE).trusted)

    def test_never_marked(self):
        for rule in ("known-malware", "could-not-check", "too-large-to-check"):
            self.assertFalse(trust.can_mark(rule))
        text = f"A = '{samples.IOC_ADDRESS}'\n"
        self.assertEqual([], trust.mark("a.py", text.encode(), ["known-malware"]))
        # not by editing the list either
        sha = trust._content_id(text.encode())
        (Path(self.tmp) / "trusted.json").write_text(json.dumps([
            {"id": "x", "path": "a.py", "rule": "known-malware", "sha256": sha, "time": ""}]))
        self.assertEqual("critical", self.one("a.py", text).severity)

    def test_content_that_was_not_read_completely(self):
        self.assertEqual([], trust.mark("a", None, ["obfuscated-js"]))
        self.assertEqual([], trust.mark("a", b"\0" * 8000, ["vscode-hidden-script"]))
        self.assertTrue(scan_content("big.js", None))

    def test_broken_list_trusts_nothing(self):
        trust.mark("a.py", CODE.encode(), ["exec-hidden-code"])
        for bad in ("{", "{}", "[1]", '[{"path": 1}]', "null"):
            (Path(self.tmp) / "trusted.json").write_text(bad)
            self.assertEqual([], trust.entries())
            self.assertFalse(self.one("a.py", CODE).trusted)

    def test_untrusted_version_is_never_hidden(self):
        safe = Finding("r", "info", "t", "a.py", trusted=True)
        bad = Finding("r", "high", "t", "a.py")
        for order in ([safe, bad], [bad, safe]):
            report = ScanReport()
            report.add(order[:1])
            report.add(order[1:])
            self.assertEqual([bad], report.findings)
            self.assertEqual([bad], report.at_least("high"))


class EndToEnd(Base):
    """The same test repository as test_git_hooks (its own tests are not repeated)."""

    def commit(self, text, message):
        self.write(self.victim, "tool.py", text)
        self.git("add", ".", cwd=self.victim)
        self.git("commit", "-q", "-m", message, cwd=self.victim)

    def push(self):
        return self.git("push", "origin", "main", cwd=self.victim, check=False)

    def test_marked_file_warns_and_changed_file_blocks(self):
        self.commit(CODE, "tool")
        p = self.push()
        self.assertNotEqual(0, p.returncode)
        self.assertIn("trust add", p.stderr)

        self.gp("trust", "add", str(self.victim / "tool.py"), "--yes")
        self.assertIn("exec-hidden-code", self.gp("trust", "list").stdout)
        p = self.push()
        self.assertEqual(0, p.returncode, p.stderr)
        self.assertIn("marked as a false alarm", p.stderr)
        self.assertIn("tool.py", p.stderr)
        self.assertEqual("push_warning", self.events()[-1]["type"])

        # Someone else who marked nothing is refused; with the mark, a clone works and warns.
        p = self.git("clone", str(self.remote), str(self.tmp / "copy"), cwd=self.tmp)
        self.assertIn("marked as a false alarm", p.stderr)
        self.assertEqual("fetch_warning", self.events()[-1]["type"])

        entry = self.gp("trust", "list").stdout.split()[0]
        self.gp("trust", "remove", entry)
        p = self.git("clone", str(self.remote), str(self.tmp / "copy2"), cwd=self.tmp, check=False)
        self.assertNotEqual(0, p.returncode)
        self.assertIn("INCOMING UPDATE BLOCKED", p.stderr)

    def test_edited_after_marking(self):
        self.commit(CODE, "tool")
        self.gp("trust", "add", str(self.victim / "tool.py"), "--yes")
        self.commit(CODE + "x = 1\n", "edited")
        p = self.push()  # the marked version and the changed one, in one push
        self.assertNotEqual(0, p.returncode)
        self.assertIn("PUSH BLOCKED", p.stderr)

    def test_known_malware_cannot_be_marked(self):
        self.commit(f"A = '{samples.IOC_ADDRESS}'\n", "x")
        p = self.run_([sys.executable, "-m", "gitprotector", "trust", "add", str(self.victim / "tool.py"), "--yes"],
                      self.tmp, check=False)
        self.assertEqual(1, p.returncode, p.stdout)
        self.assertNotEqual(0, self.push().returncode)


for _name in [n for n in dir(Base) if n.startswith("test_")]:
    setattr(EndToEnd, _name, None)
del Base


if __name__ == "__main__":
    unittest.main()
