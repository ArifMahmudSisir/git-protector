import os
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gitprotector import autostart, fullscan


class LoginItems(unittest.TestCase):
    """The file-based startup entries. The Windows registry is not touched by tests."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        for p in (mock.patch.object(Path, "home", lambda: self.home), mock.patch.object(autostart, "WINDOWS", False),
                  mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(self.home / ".config")})):
            p.start()
            self.addCleanup(p.stop)

    def test_linux(self):
        with mock.patch.object(autostart, "MAC", False):
            autostart.set_enabled(True)
            self.assertTrue(autostart.is_enabled())
            self.assertIn("--background", (self.home / ".config/autostart/gitprotector.desktop").read_text())
            autostart.set_enabled(False)
            self.assertFalse(autostart.is_enabled())

    def test_mac(self):
        with mock.patch.object(autostart, "MAC", True):
            autostart.set_enabled(True)
            self.assertTrue(autostart.is_enabled())
            path, = (self.home / "Library/LaunchAgents").glob("*.plist")
            data = plistlib.loads(path.read_bytes())
            self.assertTrue(data["RunAtLoad"])
            self.assertEqual("--background", data["ProgramArguments"][-1])
            autostart.set_enabled(False)
            self.assertFalse(autostart.is_enabled())

    def test_mac_login_items_are_scanned(self):
        folder = self.home / "Library/LaunchAgents"
        folder.mkdir(parents=True)
        (folder / "bad.plist").write_bytes(plistlib.dumps({"ProgramArguments": ["node", "/x/.vscode/ino"]}))
        (folder / "broken.plist").write_text("not a plist")
        self.assertEqual(["node /x/.vscode/ino"], [c for p, c in fullscan.mac_login_items() if str(self.home) in p])


if __name__ == "__main__":
    unittest.main()
