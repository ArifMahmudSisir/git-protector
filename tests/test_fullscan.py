import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from gitprotector import fullscan, remediate, rules, scanner, workers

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

    def test_git_repositories_are_listed_but_not_scanned(self):
        (self.tmp / "projects/clean/session.py").write_text(samples.SESSION_PY, encoding="utf-8")
        with mock.patch.object(scanner, "scan_repo", side_effect=AssertionError("must not run")):
            res = fullscan.run(roots=[str(self.tmp)])
        self.assertEqual(0, res.errors)
        self.assertEqual([str(self.tmp / "projects" / "clean")], res.repos)
        self.assertIn("projects/clean/session.py", self.paths(res))  # its files are still checked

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

    def test_everything_means_every_folder(self):
        planted = ["Program Files/Tool/app/session.py", "Windows/Temp/session.py", "cache/x/session.py",
                   "AppData/Local/Google/session.py", ".vscode/extensions/evil/session.py", "projects/clean/.git/hooks/session.py"]
        for rel in planted:
            p = self.tmp / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(samples.SESSION_PY, encoding="utf-8")
        (self.tmp / "Program Files/Tool/app/min.js").write_text(samples.INIT_JS, encoding="utf-8")
        found = self.paths(fullscan.run(roots=[str(self.tmp)], deep=True))
        self.assertEqual(set(), set(planted) - found)
        self.assertNotIn("Program Files/Tool/app/min.js", found)  # only looks odd: normal in installed programs
        quick = self.paths(fullscan.run(roots=[str(self.tmp)]))
        self.assertEqual(set(), {"Program Files/Tool/app/session.py", "cache/x/session.py"} & quick)

    def test_worker_processes_find_the_same(self):
        def result():
            res = fullscan.run(roots=[str(self.tmp)], deep=True)
            return res.files, res.errors, sorted((f.rule, f.path, f.line, f.location) for f in res.findings)
        one = result()
        with mock.patch.object(workers, "MIN_FILES", 1), mock.patch.object(workers, "count", lambda: 3), \
             mock.patch.object(fullscan, "BATCH", 2):
            self.assertEqual(one, result())
        self.assertTrue(one[2])

    def test_known_only_gives_exactly_the_high_confidence_findings(self):
        for name in ("a.py", "init", ".vscode/tasks.json", "package.json"):
            for text in (samples.SESSION_PY, samples.INIT_JS, samples.VSCODE_TASKS, samples.PKG_SIDE_FILE, samples.CLEAN_PY):
                full = [f for f in scanner.scan_content(name, text.encode()) if f.rule in rules.HIGH_CONFIDENCE_RULES]
                fast = [f for f in scanner.scan_content(name, text.encode(), known_only=True)
                        if f.rule in rules.HIGH_CONFIDENCE_RULES]
                self.assertEqual(full, fast)

    @unittest.skipUnless(os.name == "nt", "Windows paths")
    def test_windows_and_programs_are_never_changed(self):
        for path in (r"C:\Windows\System32\x.js", r"C:\Program Files\App\x.js", r"C:\ProgramData\Microsoft\x.js",
                     r"C:\Users\me\.vscode\extensions\a\x.js"):
            self.assertTrue(remediate.third_party_reason(path), path)
        self.assertEqual("", remediate.third_party_reason(r"C:\Users\me\windows\x.js"))

    @unittest.skipUnless(os.name == "nt", "Windows tasks")
    def test_scheduled_tasks(self):
        good = "\\Evil\tnode C:\\Temp\\x.js\r\n\\Ok\tC:\\ok.exe \r\nEND-OF-TASKS\r\n".encode()
        table = b'"HostName","TaskName","Task To Run"\r\n"PC","\\Evil","node C:\\Temp\\x.js"\r\n' \
                b'"PC","\\Microsoft\\a","node x"\r\n'
        slow = subprocess.TimeoutExpired("x", 1)
        for answers, found in (([good], "startup-item"), ([good[:20], table], "startup-item"),  # cut off: fallback
                               ([slow, table], "startup-item"), ([slow, slow], "startup-unchecked")):
            with mock.patch.object(fullscan, "_run_windows", side_effect=answers):
                hits = [f for f in fullscan.check_startup() if "cheduled task" in f.path]
            self.assertEqual([found], [f.rule for f in hits])

    def test_cancel(self):
        import threading
        ev = threading.Event()
        ev.set()
        self.assertTrue(fullscan.run(roots=[str(self.tmp)], cancel=ev).cancelled)


if __name__ == "__main__":
    unittest.main()
