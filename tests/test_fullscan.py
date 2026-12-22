import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from gitprotector import fullscan

from . import samples


class FullScan(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="gp-full-"))
        os.environ["GITPROTECTOR_HOME"] = str(self.tmp / "home")
        files = {
            "projects/site/package.json": samples.PKG_SIDE_FILE,
            "projects/site/init": samples.INIT_JS,
            "projects/site/node_modules/lib/index.js": samples.INIT_JS,  # minified-looking: never in packages
            "projects/site/node_modules/evil/session.py": samples.SESSION_PY,  # known malware: deep mode only
            "Downloads/task/.vscode/tasks.json": samples.VSCODE_TASKS,
            "Downloads/task/utils/session.py": samples.SESSION_PY,
            "projects/clean/app.py": samples.CLEAN_PY,
        }
        for rel, text in files.items():
            p = self.tmp / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(self.tmp / "projects" / "clean")], check=True)

    def tearDown(self):
        os.environ.pop("GITPROTECTOR_HOME", None)
        shutil.rmtree(self.tmp, onerror=lambda f, p, _e: (os.chmod(p, 0o700), f(p)))

    def paths(self, res):
        return {os.path.relpath(f.path, self.tmp).replace("\\", "/") for f in res.findings if not f.location}

    def test_finds_planted_files_and_repos(self):
        res = fullscan.run(roots=[str(self.tmp)])
        found = self.paths(res)
        for p in ("projects/site/package.json", "projects/site/init", "Downloads/task/.vscode/tasks.json",
                  "Downloads/task/utils/session.py"):
            self.assertIn(p, found)
        self.assertNotIn("projects/site/node_modules/evil/session.py", found)  # quick mode skips packages
        self.assertIn(str(self.tmp / "projects" / "clean"), res.repos)
        deep = self.paths(fullscan.run(roots=[str(self.tmp)], deep=True))
        self.assertIn("projects/site/node_modules/evil/session.py", deep)
        self.assertNotIn("projects/site/node_modules/lib/index.js", deep)  # heuristics stay out of packages

    def test_act_on_cleans_and_project_still_works(self):
        res = fullscan.run(roots=[str(self.tmp)])
        results = fullscan.act_on([f for f in res.findings if f.severity in ("high", "critical")], "auto")
        self.assertTrue(results)
        pkg = json.loads((self.tmp / "projects/site/package.json").read_text())
        self.assertEqual("next dev -p 21000", pkg["scripts"]["dev"])
        again = fullscan.run(roots=[str(self.tmp)])
        self.assertEqual(set(), {p for p in self.paths(again)})

    def test_rescan_reflects_deletion_immediately(self):
        """Regression (17 Dec): after deleting a flagged file, rescans kept showing it (they read the commit)."""
        from gitprotector import remediate, scanner
        repo = self.tmp / "projects" / "clean"
        (repo / "utils").mkdir()
        (repo / "utils/session.py").write_text(samples.SESSION_PY)
        env = dict(os.environ, GIT_AUTHOR_NAME="d", GIT_AUTHOR_EMAIL="d@x", GIT_COMMITTER_NAME="d",
                   GIT_COMMITTER_EMAIL="d@x")
        git = lambda *a: subprocess.run(["git", "-c", "core.hooksPath=nohooks", *a], cwd=repo, env=env, check=True,
                                        capture_output=True)
        git("add", "-A")
        git("commit", "-qm", "x")
        self.assertTrue(scanner.split_by_location(scanner.scan_repo(str(repo)))[0])
        remediate.act(repo, ["utils/session.py"], "delete")
        rep = scanner.scan_repo(str(repo))
        self.assertEqual([], scanner.split_by_location(rep)[0])          # your files: clean right away
        self.assertTrue(all(f.location == "commit:last commit" for f in rep.findings) and rep.findings)
        git("add", "-A")
        git("commit", "-qm", "remove malware")
        self.assertEqual([], scanner.scan_repo(str(repo)).findings)     # fully gone after commit

    def test_cancel(self):
        import threading
        ev = threading.Event()
        ev.set()
        self.assertTrue(fullscan.run(roots=[str(self.tmp)], cancel=ev).cancelled)


if __name__ == "__main__":
    unittest.main()
