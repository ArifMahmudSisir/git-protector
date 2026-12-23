"""End-to-end: real git, real hooks, isolated global config and data folder.

Reproduces the incident: an attacker force-pushes a commit that reuses the victim's
name, message and date and adds the .vscode auto-run payload. The victim's fetch, pull
and clone must be refused, and pushing those files must be blocked.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from . import samples

ROOT = Path(__file__).resolve().parent.parent


class GitHooksEndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="gp-test-"))
        self.env = dict(os.environ)
        self.env.update({
            "GIT_CONFIG_GLOBAL": str(self.tmp / "gitconfig"),
            "HOME": str(self.tmp),  # git < 2.32 ignores GIT_CONFIG_GLOBAL and uses ~/.gitconfig
            "GIT_CONFIG_NOSYSTEM": "1",
            "GITPROTECTOR_HOME": str(self.tmp / "gp-home"),
            "PYTHONPATH": str(ROOT),
            "GIT_AUTHOR_NAME": "Dev", "GIT_AUTHOR_EMAIL": "dev@example.com",
            "GIT_COMMITTER_NAME": "Dev", "GIT_COMMITTER_EMAIL": "dev@example.com",
        })
        self.env.pop("GITPROTECTOR_ALLOW", None)
        for name in ("gitconfig", ".gitconfig"):
            (self.tmp / name).write_text("[init]\n\tdefaultBranch = main\n")
        self.gp("install")
        self.remote = self.tmp / "remote.git"
        self.git("init", "--bare", "-q", str(self.remote), cwd=self.tmp)
        self.victim = self.tmp / "victim"
        self.git("clone", "-q", str(self.remote), str(self.victim), cwd=self.tmp)
        self.write(self.victim, "app.py", samples.CLEAN_PY)
        self.git("add", ".", cwd=self.victim)
        self.git("commit", "-q", "-m", "Deployment hardening", cwd=self.victim)
        self.git("push", "-q", "origin", "main", cwd=self.victim)

    def tearDown(self):
        shutil.rmtree(self.tmp, onerror=lambda f, path, _e: (os.chmod(path, 0o700), f(path)))

    # helpers
    def run_(self, cmd, cwd, check=True):
        p = subprocess.run(cmd, cwd=cwd, env=self.env, capture_output=True, text=True, encoding="utf-8",
                           errors="replace")
        if check and p.returncode:
            self.fail(f"{cmd} failed:\n{p.stdout}\n{p.stderr}")
        return p

    def git(self, *args, cwd, check=True):
        return self.run_(["git", *args], cwd, check)

    def gp(self, *args):
        return self.run_([sys.executable, "-m", "gitprotector", *args], self.tmp)

    def write(self, repo, rel, text):
        path = Path(repo) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")

    def add_malware(self, repo):
        self.write(repo, ".vscode/tasks.json", samples.VSCODE_TASKS)
        self.write(repo, ".vscode/settings.json", samples.VSCODE_SETTINGS)
        self.write(repo, ".vscode/ino", samples.INO)
        self.write(repo, "utils/session.py", samples.SESSION_PY)

    def attacker_force_push(self):
        """Attacker (no hooks: their own machine) rewrites main with the payload."""
        attacker = self.tmp / "attacker"
        self.git("-c", "core.hooksPath=/nonexistent", "clone", "-q", str(self.remote), str(attacker), cwd=self.tmp)
        self.add_malware(attacker)
        self.git("add", ".", cwd=attacker)
        self.git("commit", "-q", "--amend", "--no-edit", cwd=attacker)
        self.git("-c", "core.hooksPath=/nonexistent", "push", "-q", "--force", "origin", "main", cwd=attacker)

    def events(self):
        path = self.tmp / "gp-home" / "events.jsonl"
        return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []

    # tests
    def test_install_sets_global_hooks_path(self):
        out = self.git("config", "--global", "core.hooksPath", cwd=self.tmp).stdout.strip()
        self.assertTrue(out.endswith("gp-home/hooks"), out)
        self.assertIn("ON", self.gp("status").stdout)

    def test_push_with_malware_is_blocked(self):
        self.add_malware(self.victim)
        self.git("add", ".", cwd=self.victim)
        self.git("commit", "-q", "-m", "update", cwd=self.victim)
        before = self.git("rev-parse", "main", cwd=self.remote).stdout
        p = self.git("push", "origin", "main", cwd=self.victim, check=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("PUSH BLOCKED", p.stderr)
        self.assertIn(".vscode/tasks.json", p.stderr)
        self.assertEqual(before, self.git("rev-parse", "main", cwd=self.remote).stdout)
        self.assertEqual("push_blocked", self.events()[-1]["type"])

    def test_symbolic_ref_is_understood(self):
        """Regression: git passes "ref:refs/remotes/origin/main" for origin/HEAD; that must not end the scan."""
        self.git("remote", "set-head", "origin", "-d", cwd=self.victim, check=False)
        p = self.git("remote", "set-head", "origin", "main", cwd=self.victim)
        self.assertNotIn("NOT", p.stderr.upper().replace("NOTE", ""))
        self.assertNotIn("scan failed", p.stderr)
        self.assertNotIn("scan failed", self.git("fetch", "origin", cwd=self.victim).stderr)

    def test_symbolic_ref_does_not_hide_malware_in_the_same_update(self):
        self.attacker_force_push()
        self.git("-c", "core.hooksPath=/nonexistent", "fetch", "-q", str(self.remote), "main", cwd=self.victim)
        evil = self.git("rev-parse", "FETCH_HEAD", cwd=self.victim).stdout.strip()
        zero = "0" * 40
        for lines in ([f"{zero} ref:refs/remotes/origin/main refs/remotes/origin/HEAD", f"{zero} {evil} refs/remotes/origin/x"],
                      [f"ref:refs/remotes/origin/main {evil} refs/remotes/origin/HEAD"]):
            p = subprocess.run([sys.executable, "-m", "gitprotector", "hook", "reference-transaction", "prepared"],
                               cwd=self.victim, env=self.env, input="\n".join(lines) + "\n", capture_output=True, text=True)
            self.assertEqual(1, p.returncode, p.stderr)
            self.assertIn("INCOMING UPDATE BLOCKED", p.stderr)

    def test_malware_in_older_commit_is_blocked(self):
        self.write(self.victim, "utils/session.py", samples.SESSION_PY)
        self.git("add", ".", cwd=self.victim)
        self.git("commit", "-q", "-m", "a", cwd=self.victim)
        self.write(self.victim, "b.py", samples.CLEAN_PY)
        self.git("add", ".", cwd=self.victim)
        self.git("commit", "-q", "-m", "b", cwd=self.victim)
        p = self.git("push", "origin", "main", cwd=self.victim, check=False)
        self.assertNotEqual(p.returncode, 0, p.stderr)
        self.assertIn("utils/session.py", p.stderr)

    def test_clean_push_and_override(self):
        self.write(self.victim, "b.py", samples.CLEAN_PY)
        self.git("add", ".", cwd=self.victim)
        self.git("commit", "-q", "-m", "clean", cwd=self.victim)
        self.git("push", "-q", "origin", "main", cwd=self.victim)
        self.add_malware(self.victim)
        self.git("add", ".", cwd=self.victim)
        self.git("commit", "-q", "-m", "flagged", cwd=self.victim)
        self.env["GITPROTECTOR_ALLOW"] = "1"
        self.git("push", "-q", "origin", "main", cwd=self.victim)
        self.assertEqual("push_allowed", self.events()[-1]["type"])

    def test_incident_force_push_is_refused_on_fetch_and_pull(self):
        good = self.git("rev-parse", "origin/main", cwd=self.victim).stdout.strip()
        self.attacker_force_push()
        p = self.git("fetch", "origin", cwd=self.victim, check=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("INCOMING UPDATE BLOCKED", p.stderr)
        self.assertIn("rewritten", p.stderr)
        self.assertEqual(good, self.git("rev-parse", "origin/main", cwd=self.victim).stdout.strip())
        p = self.git("pull", "origin", "main", cwd=self.victim, check=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse((self.victim / ".vscode").exists())
        ev = [e for e in self.events() if e["type"] == "fetch_blocked"]
        self.assertTrue(ev and ev[-1]["forced"])

    def test_clone_of_infected_repo_fails(self):
        self.attacker_force_push()
        target = self.tmp / "fresh"
        p = self.git("clone", str(self.remote), str(target), cwd=self.tmp, check=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse((target / ".vscode" / "ino").exists())

    def test_watcher_reports_blocked(self):
        self.attacker_force_push()
        from gitprotector import watcher
        old = dict(os.environ)
        os.environ.update(self.env)
        try:
            result = watcher.check_repo(str(self.victim))
        finally:
            os.environ.clear()
            os.environ.update(old)
        self.assertEqual("blocked", result["status"], result)

    def test_remote_only_malware_is_labelled_not_local(self):
        """The user's case: GitHub's branch is infected, local files are clean (fetched before protection)."""
        self.gp("uninstall")
        self.attacker_force_push()
        self.git("fetch", "-q", "origin", cwd=self.victim)
        from gitprotector import remediate, scanner
        report = scanner.scan_repo(str(self.victim))
        local, remote = scanner.split_by_location(report)
        self.assertEqual([], local)
        self.assertIn("origin/main", remote)
        old = os.environ.get("GITPROTECTOR_HOME")
        os.environ["GITPROTECTOR_HOME"] = self.env["GITPROTECTOR_HOME"]
        try:
            res = remediate.act(str(self.victim), [f.path for f in report.findings], "delete")
        finally:
            os.environ.pop("GITPROTECTOR_HOME") if old is None else os.environ.__setitem__("GITPROTECTOR_HOME", old)
        self.assertEqual([], res.done)
        self.assertIn("only in the remote", res.warnings[0])

    def test_existing_repo_hook_still_runs(self):
        marker = self.tmp / "local-hook-ran"
        hook = self.victim / ".git" / "hooks" / "pre-push"
        hook.write_text(f"#!/bin/sh\necho ran > '{marker.as_posix()}'\n", newline="\n")
        hook.chmod(0o755)
        self.write(self.victim, "c.py", samples.CLEAN_PY)
        self.git("add", ".", cwd=self.victim)
        self.git("commit", "-q", "-m", "c", cwd=self.victim)
        self.git("push", "-q", "origin", "main", cwd=self.victim)
        self.assertTrue(marker.exists())

    def test_uninstall_restores(self):
        self.gp("uninstall")
        p = self.git("config", "--global", "--get", "core.hooksPath", cwd=self.tmp, check=False)
        self.assertEqual("", p.stdout.strip())


if __name__ == "__main__":
    unittest.main()
