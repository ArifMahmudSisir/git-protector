"""Marking a finding as a false alarm from the app: which content is marked, and when it is refused. No window."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

try:
    from gitprotector import gui
except ImportError:  # no Tkinter here
    gui = None
from gitprotector import scanner, trust

from . import samples

NAME = "tool.py"
FLAGGED = samples.EXEC_B64 + "\n"


@unittest.skipIf(gui is None, "Tkinter is not installed")
class FlaggedContent(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="gp-guitrust-"))
        env = mock.patch.dict(os.environ, {"GITPROTECTOR_HOME": str(self.tmp / "home"), "GIT_CONFIG_GLOBAL": str(self.tmp / "gc"),
                                           "GIT_CONFIG_NOSYSTEM": "1"})
        env.start()
        self.addCleanup(shutil.rmtree, self.tmp, onerror=lambda f, p, _e: (os.chmod(p, 0o700), f(p)))
        self.addCleanup(env.stop)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.git("init", "-q")

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=d", "-c", "user.email=d@example.com", "-c", "core.autocrlf=false", *args],
                              cwd=self.repo, check=True, capture_output=True, text=True).stdout.strip()

    def commit(self, text):
        (self.repo / NAME).write_text(text, newline="\n")
        self.git("add", ".")
        self.git("commit", "-q", "-m", "x")
        return self.git("rev-parse", "HEAD")

    def finding(self, commit="", path=NAME, text=FLAGGED):
        f = next(f for f in scanner.scan_content(path, text.encode()) if f.rule == "exec-hidden-code")
        f.commit = commit[:12]
        return f

    def test_commit_finding_reads_the_flagged_version_not_the_disk(self):
        sha = self.commit(FLAGGED)
        self.commit("print('clean now')\n")
        self.assertEqual(FLAGGED.encode(), gui.flagged_content(self.finding(sha), str(self.repo)))

    def test_disk_finding_in_a_project_and_with_a_full_path(self):
        (self.repo / NAME).write_text(FLAGGED, newline="\n")
        self.assertEqual(FLAGGED.encode(), gui.flagged_content(self.finding(), str(self.repo)))
        self.assertEqual(FLAGGED.encode(), gui.flagged_content(self.finding(path=str(self.repo / NAME)), ""))

    def test_unreadable_content_is_refused(self):
        for f, root in ((self.finding(), str(self.repo)), (self.finding(), ""), (self.finding("ab" * 20), str(self.repo)),
                        (self.finding("--output=x"), str(self.repo)), (self.finding(), str(self.tmp / "gone"))):
            with self.assertRaises(ValueError):
                gui.flagged_content(f, root)
        startup = self.finding()
        startup.location = "startup"
        with self.assertRaises(ValueError):
            gui.flagged_content(startup, str(self.repo))

    def test_changed_file_is_refused(self):
        (self.repo / NAME).write_text("print(1)\n")
        with self.assertRaisesRegex(ValueError, "changed"):
            gui.recheck([self.finding()], str(self.repo))

    def test_marked_then_changed(self):
        (self.repo / NAME).write_text(FLAGGED, newline="\n")
        found = self.finding()
        data, _ = gui.recheck([found], str(self.repo))
        trust.mark(found.path, data, [found.rule])
        _, now = gui.recheck([found], str(self.repo))
        self.assertEqual([("info", True)], [(f.severity, f.trusted) for f in now])
        self.assertEqual([], gui._untrusted(now))
        self.assertIn("1 marked", gui._marked_note(now))
        changed = scanner.scan_content(NAME, data + b"# more\n")
        self.assertEqual(changed, gui._untrusted(changed))
        for entry in trust.entries():
            self.assertTrue(trust.unmark(entry["id"]))
        self.assertFalse(gui.recheck([found], str(self.repo))[1][0].trusted)

    def test_code_to_read_shows_what_an_editor_hides(self):
        shown = gui.readable(b"export default {}" + b" " * 3000 + b"run()\r\n" + "a\u200bb".encode())
        self.assertIn("export default {}", shown)
        self.assertIn("3,000 spaces", shown)
        self.assertIn("run()", shown)
        self.assertIn("a\\x200bb", shown)
        self.assertIn("NOT SHOWN", gui.readable(b"x" * (gui.MAX_SHOWN + 5)))


if __name__ == "__main__":
    unittest.main()
