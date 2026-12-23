import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gitprotector import remediate
from gitprotector.scanner import scan_worktree

from . import samples

LEGIT_TASKS = json.loads(samples.VSCODE_TASKS)
LEGIT_TASKS["tasks"].insert(0, {"label": "build", "type": "shell", "command": "npm run build"})

MANAGE_PY = """import os
import sys
import utils.session


def main():
    os.environ.setdefault("X", "1")
    print("server started")


if __name__ == "__main__":
    main()
"""

ASGI_PY = """try:
    from utils import session
except ImportError:
    session = None
application = "app"
"""


class Remediation(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="gp-fix-"))
        os.environ["GITPROTECTOR_HOME"] = str(self.tmp / "home")
        self.proj = self.tmp / "proj"
        files = {
            ".vscode/tasks.json": json.dumps(LEGIT_TASKS, indent=2),
            ".vscode/settings.json": samples.VSCODE_SETTINGS,
            ".vscode/ino": samples.INO,
            "utils/__init__.py": "",
            "utils/session.py": samples.SESSION_PY,
            "manage.py": MANAGE_PY,
            "config/asgi.py": ASGI_PY,
            "app.py": samples.CLEAN_PY,
        }
        for rel, text in files.items():
            p = self.proj / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")

    def test_empty_folders_removed_and_restorable(self):
        (self.proj / "utils/__init__.py").unlink()
        cache = self.proj / "utils/__pycache__"
        cache.mkdir()
        (cache / "session.cpython-312.pyc").write_bytes(b"x")
        for rel in (".vscode/tasks.json", ".vscode/settings.json"):
            (self.proj / rel).unlink()
        res = remediate.act(self.proj, ["utils/session.py", ".vscode/ino"], "quarantine")
        self.assertFalse(res.errors)
        self.assertFalse((self.proj / "utils").exists())
        self.assertFalse((self.proj / ".vscode").exists())
        self.assertFalse(remediate.restore(res.vault_id).errors)
        self.assertTrue((self.proj / "utils/session.py").is_file())
        self.assertTrue((self.proj / ".vscode/ino").is_file())

    def test_folders_with_other_files_kept(self):
        (self.proj / "utils/helpers.py").write_text("X = 1\n", encoding="utf-8")
        remediate.act(self.proj, ["utils/session.py"], "delete")
        self.assertTrue((self.proj / "utils/helpers.py").is_file())
        self.assertTrue((self.proj / "utils/__init__.py").is_file())
        self.assertTrue((self.proj / ".vscode/tasks.json").is_file())

    def test_infected_vscode_folder_goes_completely(self):
        extra = self.proj / ".vscode/snippets/mine.code-snippets"
        extra.parent.mkdir()
        extra.write_text("{}", encoding="utf-8")
        before = {p: p.read_bytes() for p in (self.proj / ".vscode").rglob("*") if p.is_file()}
        res = remediate.act(self.proj, [".vscode/ino"], "quarantine")
        self.assertFalse(res.errors)
        self.assertFalse((self.proj / ".vscode").exists())
        self.assertFalse(remediate.restore(res.vault_id).errors)
        self.assertEqual(before, {p: p.read_bytes() for p in (self.proj / ".vscode").rglob("*") if p.is_file()})
        self.assertFalse(remediate.act(self.proj, [".vscode/ino"], "delete").errors)
        self.assertFalse((self.proj / ".vscode").exists())
        self.assertTrue((self.proj / "app.py").is_file())

    def test_vscode_own_folder_is_never_removed_whole(self):
        (self.proj / ".vscode/argv.json").write_text("{}", encoding="utf-8")
        with mock.patch.object(remediate.Path, "home", return_value=self.proj):
            remediate.act(self.proj, [".vscode/ino"], "delete")
        self.assertTrue((self.proj / ".vscode/argv.json").is_file())
        (self.proj / ".vscode/extensions").mkdir()
        (self.proj / ".vscode/ino").write_text(samples.INO, encoding="utf-8")
        remediate.act(self.proj, [".vscode/ino"], "delete")
        self.assertFalse((self.proj / ".vscode/ino").exists())
        self.assertTrue((self.proj / ".vscode/argv.json").is_file())

    def tearDown(self):
        os.environ.pop("GITPROTECTOR_HOME", None)
        shutil.rmtree(self.tmp, onerror=lambda f, path, _e: (os.chmod(path, 0o700), f(path)))

    def flagged(self):
        return sorted({f.path for f in scan_worktree(self.proj).at_least("high")})

    def runs(self, script):
        p = subprocess.run([sys.executable, script], cwd=self.proj, capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr

    def test_auto_cleans_everything_and_project_still_runs(self):
        res = remediate.act(self.proj, self.flagged(), "auto")
        self.assertEqual([], res.errors, res.summary())
        self.assertEqual([], self.flagged(), "scan must be clean afterwards")
        # legit parts kept
        tasks = json.loads((self.proj / ".vscode/tasks.json").read_text())
        self.assertEqual(["build"], [t["label"] for t in tasks["tasks"]])
        settings = json.loads((self.proj / ".vscode/settings.json").read_text())
        self.assertEqual({"editor.tabSize": 2}, settings)
        # payload gone, project still starts
        self.assertFalse((self.proj / "utils/session.py").exists())
        self.assertFalse((self.proj / ".vscode/ino").exists())
        code, out = self.runs("manage.py")
        self.assertEqual(0, code, out)
        self.assertIn("server started", out)
        compile((self.proj / "config/asgi.py").read_text(), "asgi", "exec")
        self.assertIn("[Git Protector]", (self.proj / "manage.py").read_text())

    def test_restore_puts_everything_back(self):
        before = {p: (self.proj / p).read_bytes() for p in ("manage.py", "utils/session.py", ".vscode/tasks.json")}
        res = remediate.act(self.proj, self.flagged(), "auto")
        self.assertTrue(res.vault_id)
        self.assertEqual(1, len(remediate.list_vault()))
        remediate.restore(res.vault_id)
        for p, data in before.items():
            self.assertEqual(data, (self.proj / p).read_bytes(), p)
        self.assertEqual([], remediate.list_vault())

    def test_quarantined_copies_are_inert(self):
        res = remediate.act(self.proj, ["utils/session.py"], "quarantine")
        stored = list((remediate.vault_dir() / res.vault_id / "files").rglob("*"))
        names = [p.name for p in stored if p.is_file()]
        self.assertIn("session.py.quarantined", names)
        self.assertTrue(all(n.endswith(".quarantined") for n in names), names)  # nothing importable/runnable

    def test_delete_permanently_keeps_no_copy(self):
        res = remediate.act(self.proj, ["utils/session.py", ".vscode/ino"], "delete")
        self.assertFalse((self.proj / "utils/session.py").exists())
        self.assertEqual(0, self.runs("manage.py")[0])
        self.assertFalse(any((remediate.vault_dir()).rglob("session.py*")), "delete must not keep a copy")
        self.assertEqual([], res.errors)

    def test_already_broken_file_is_reported_not_made_worse(self):
        broken = "try:\n    import utils.session\nimport sys\n"  # what the malware did to manage.py
        (self.proj / "manage.py").write_text(broken)
        res = remediate.act(self.proj, ["utils/session.py"], "quarantine")
        self.assertTrue(any("already broken" in w for w in res.warnings), res.summary())

    def test_clean_local_file_is_never_touched(self):
        """Regression (17 Dec): findings from GitHub's branch named package.json and
        eslint.config.mjs; the local copies were clean and were wrongly quarantined."""
        clean_pkg = '{"scripts": {"dev": "next dev -p 21000"}}'
        (self.proj / "package.json").write_text(clean_pkg)
        (self.proj / "eslint.config.mjs").write_text("export default [];\n")
        for action in ("auto", "quarantine", "delete"):
            res = remediate.act(self.proj, ["package.json", "eslint.config.mjs"], action)
            self.assertEqual([], res.done, action)
            self.assertEqual(clean_pkg, (self.proj / "package.json").read_text())
            self.assertTrue((self.proj / "eslint.config.mjs").exists())
            self.assertIn("clean", res.warnings[0])

    def test_init_variant_is_neutralized_not_removed(self):
        (self.proj / "website").mkdir()
        (self.proj / "website/package.json").write_text(samples.PKG_SIDE_FILE)
        (self.proj / "website/init").write_text(samples.INIT_JS)
        res = remediate.act(self.proj, ["website/package.json", "website/init"], "auto")
        pkg = json.loads((self.proj / "website/package.json").read_text())
        self.assertEqual("next dev -p 21000", pkg["scripts"]["dev"])
        self.assertEqual("eslint", pkg["scripts"]["lint"])
        self.assertFalse((self.proj / "website/init").exists())
        self.assertEqual([], res.errors)

    def test_installed_packages_are_never_touched(self):
        """Regression (17 Dec): a deep full scan + delete removed files from .venv and node_modules."""
        targets = ["node_modules/typescript/lib/lib.dom.d.ts", ".venv/Lib/site-packages/pefile.py",
                   "venv/lib/python3.12/site-packages/pip/_vendor/distlib/util.py"]
        for rel in targets:
            p = self.proj / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(samples.INIT_JS)  # even if it looks malicious
        for action in ("auto", "quarantine", "delete"):
            res = remediate.act(self.proj, targets, action)
            self.assertEqual([], res.done, action)
            for rel in targets:
                self.assertTrue((self.proj / rel).exists(), rel)

    def test_path_outside_root_is_refused(self):
        outside = self.tmp / "outside.py"
        outside.write_text("x = 1\n")
        res = remediate.act(self.proj, ["../outside.py"], "delete")
        self.assertTrue(outside.exists())
        self.assertTrue(res.warnings)


if __name__ == "__main__":
    unittest.main()
