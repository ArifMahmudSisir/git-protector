import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gitprotector import config, hooks, selfcheck


class SelfCheck(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="gp-self-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        patcher = mock.patch.dict(os.environ, {
            "GIT_CONFIG_GLOBAL": str(self.tmp / "gitconfig"), "HOME": str(self.tmp), "GIT_CONFIG_NOSYSTEM": "1",
            "GITPROTECTOR_HOME": str(self.tmp / "home")})
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in ("gitconfig", ".gitconfig"):
            (self.tmp / name).write_text("")
        hooks.install()
        self.hook = config.hooks_dir() / "pre-push"

    def events(self):
        return [e for e in config.read_events()[0] if e["type"] == "self_tampered"]

    def test_clean_install_has_no_problems(self):
        self.assertEqual([], selfcheck.check())
        hooks.write_scripts()
        self.assertEqual([], self.events())

    def test_changed_hook_is_reported_and_repaired(self):
        good = self.hook.read_bytes()
        self.hook.write_bytes(good + b"evil\n")
        self.assertIn("pre-push", selfcheck.check()[0])
        hooks.write_scripts()
        self.assertEqual(good, self.hook.read_bytes())
        self.assertEqual(1, len(self.events()))

    def test_hooks_path_changed_outside_the_app(self):
        hooks.gitutil.run(["config", "--global", "core.hooksPath", "/elsewhere"])
        self.assertIn("turned off outside", selfcheck.check()[0])
        hooks.gitutil.run(["config", "--global", "core.hooksPath", str(config.hooks_dir())])
        hooks.uninstall()
        self.assertEqual([], selfcheck.check())

    def test_temp_hooks_folder_is_never_chained_to(self):
        evil = self.tmp / "old" / "hooks"
        cfg = config.load()
        cfg["prev_hooks_path"] = str(evil)
        config.save(cfg)
        self.assertIn("Temp", selfcheck.check()[0])
        hooks.write_scripts()
        self.assertNotIn("old/hooks", self.hook.read_text())
        hooks.uninstall()
        self.assertIsNone(hooks.gitutil.global_get("core.hooksPath"))

    def test_status_from_source_leaves_an_installed_scanner_alone(self):
        """Regression (22 Dec): reading the status from source repointed the live hooks."""
        cli = self.tmp / "installed-cli.exe"
        cli.write_text("x")
        with mock.patch.object(hooks, "scanner_command", lambda: [str(cli)]):
            hooks.write_scripts(force=True)
        before = self.hook.read_bytes()
        hooks.status()
        hooks.write_scripts()
        self.assertEqual(before, self.hook.read_bytes())

    def test_program_files(self):
        app = self.tmp / "app"
        (app / "scanner" / "lib").mkdir(parents=True)
        for rel in ("GitProtector.exe", "scanner/cli.exe", "scanner/lib/a.dll", "README.md"):
            (app / rel).write_text(rel)
        selfcheck.write_manifest(app)
        (app / "Uninstall.exe").write_text("added by the installer")
        self.assertEqual([], selfcheck.check_files(app))
        (app / "scanner/cli.exe").write_text("evil")
        (app / "scanner/lib/a.dll").unlink()
        (app / "scanner/lib/planted.dll").write_text("evil")
        text = "\n".join(selfcheck.check_files(app))
        for name in ("changed: scanner/cli.exe", "a.dll", "planted.dll"):
            self.assertIn(name, text)


if __name__ == "__main__":
    unittest.main()
