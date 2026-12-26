"""Find malware in every GitHub repository of an account, and remove it there.

How it stays safe:
* Repositories are fetched as bare clones, so no infected file is ever written out or run here.
* The token is never saved, logged, or put on a command line. It comes from git's own saved
  GitHub login, or is pasted for this session, and is only sent to github.com.
* "commit" mode adds a normal commit without the malware. It never rewrites anything.
* "history" mode rebuilds the infected commits without the malware (same messages, authors and
  dates) and force-pushes. The original branch is saved as a git bundle first, and the push is
  refused if the branch changed since it was scanned.
* Without an explicit choice of files, only rules that match known malware are acted on.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import signal
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field, replace
from pathlib import Path

from . import __version__, config, gitutil, remediate, trust, workers
from .progress import QUIET
from .remediate import ActionResult
from .rules import HIGH_CONFIDENCE_RULES, NODE_ODD_FILE, RANK, Finding
from .scanner import MAX_BLOB, scan_content, size_limit

API = "https://api.github.com"
WEB = "https://github.com/"
CHUNK = 200  # files read from git at a time
SCANS_AT_ONCE = 8  # repositories downloaded and scanned at the same time
CLEANS_AT_ONCE = 4
_events = threading.Lock()
HISTORY_LIMIT = 3000  # commits looked at per branch when scanning
PACKAGE_DIRS = remediate.THIRD_PARTY_DIRS
BLOB_MODES = ("100644", "100755", "120000")


class GitHubError(RuntimeError):
    pass


class Cancelled(Exception):
    pass


# ---------------------------------------------------------------- login and API

def saved_token() -> str:
    """The GitHub login git already uses on this computer ("" if there is none). Never prompts."""
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never", "GIT_ASKPASS": "", "SSH_ASKPASS": ""}
    try:
        text = gitutil.run(["credential", "fill"], input="protocol=https\nhost=github.com\n\n", check=False, env=env,
                           timeout=30).stdout
    except Exception:  # no git, or a helper that hangs
        return ""
    return next((ln[len("password="):] for ln in text.splitlines() if ln.startswith("password=")), "")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kw):  # urllib would send the token on to the new address
        return None


def _ssl_context():
    ctx = ssl.create_default_context()
    if os.name != "nt" and not ctx.cert_store_stats().get("x509_ca"):
        # A packaged build may look for certificates where the build machine kept them.
        for path in ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem",
                     "/etc/ssl/ca-bundle.pem"):
            if os.path.exists(path):
                ctx.load_verify_locations(path)
                break
    return ctx


class Client:
    def __init__(self, token: str, api: str = API, web: str = WEB):
        self.token = token.strip()
        if not self.token or re.search(r"\s", self.token):
            raise GitHubError("No GitHub login. Paste a token, or sign in to GitHub with git first.")
        self.api, self.web = api, web
        self._opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=_ssl_context()))

    def get(self, path: str):
        req = urllib.request.Request(self.api + path, headers={
            "Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": f"GitProtector/{__version__}"})
        try:
            with self._opener.open(req, timeout=30) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as exc:
            if exc.code == 401:
                raise GitHubError("GitHub did not accept this login: the token is wrong, expired or revoked.") from None
            if exc.code in (403, 429):
                raise GitHubError("GitHub refused the request: rate limit reached, or the token lacks "
                                  "permission.") from None
            raise GitHubError(f"GitHub answered with error {exc.code}.") from None
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise GitHubError(f"Could not reach GitHub: {exc}") from None

    def user(self) -> dict:
        return self.get("/user")

    def repos(self, owned_only=False) -> list[dict]:
        """Every repository this login can see: own, shared with it, and in its organizations."""
        who = "owner" if owned_only else "owner,collaborator,organization_member"
        found, page = [], 1
        while True:
            batch = self.get(f"/user/repos?per_page=100&page={page}&sort=full_name&affiliation={who}")
            found += batch
            if len(batch) < 100:
                return found
            page += 1

    def git_auth(self) -> tuple[list, dict]:
        """(git options, environment) that log git in to GitHub, and to no other host."""
        helper = '!f() { test "$1" = get && echo username=x-access-token && echo "password=$GP_GITHUB_TOKEN"; }; f'
        return (["-c", "credential.helper=", "-c", f"credential.{self.web}.helper={helper}"],
                {**os.environ, "GP_GITHUB_TOKEN": self.token, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"})


# ---------------------------------------------------------------- one repository

@dataclass
class Hit:
    """A finding on GitHub. ``in_history``: only in older commits; the newest version is clean."""
    repo: str
    branch: str
    sha: str
    finding: Finding
    in_history: bool = False
    blob: str = ""  # git's id of the exact file content

    @property
    def known(self) -> bool:
        return self.finding.rule in HIGH_CONFIDENCE_RULES

    def to_dict(self) -> dict:
        return {"repo": self.repo, "branch": self.branch, "sha": self.sha, "in_history": self.in_history,
                **self.finding.to_dict()}


@dataclass
class ScanResult:
    repos: int = 0
    hits: list = field(default_factory=list)
    errors: list = field(default_factory=list)  # "owner/name: why"
    notes: list = field(default_factory=list)
    cancelled: bool = False


def _in_package(path: str) -> bool:
    return any(p in PACKAGE_DIRS for p in path.lower().split("/")[:-1])


def _remove_tree(path) -> None:
    def unlock(func, target, _exc):
        try:
            os.chmod(target, 0o700)
            func(target)
        except OSError:
            pass
    shutil.rmtree(path, onerror=unlock)


DROPPED = re.compile(r"RPC failed|early EOF|unexpected disconnect|hung up unexpectedly|Could not resolve host"
                     r"|Failed to connect|Connection (?:was )?(?:reset|timed out)|Operation timed out"
                     r"|returned error: (?:429|5\d\d)", re.I)
RETRY_WAITS = (2, 6)  # seconds before the second and third try


def _run_stoppable(args, cwd, env, cancel) -> None:
    """Run git; if ``cancel`` is set meanwhile, end it and its helper processes."""
    if cancel is None:
        gitutil.run(args, cwd=cwd, env=env)
        return
    own_group = {"creationflags": gitutil._NO_WINDOW} if os.name == "nt" else {"start_new_session": True}
    proc = subprocess.Popen([gitutil.program("git"), *args], cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, **own_group)
    while True:
        try:
            _, err = proc.communicate(timeout=0.2)
            break
        except subprocess.TimeoutExpired:
            if cancel.is_set():
                if os.name == "nt":
                    subprocess.run([gitutil.program("taskkill"), "/F", "/T", "/PID", str(proc.pid)], capture_output=True,
                                   creationflags=gitutil._NO_WINDOW)
                else:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                proc.communicate()
                raise Cancelled from None
    if proc.returncode:
        raise gitutil.GitError(f"git clone failed: {err.decode('utf-8', 'replace').strip()[:500]}")


def check_files(items, extra_iocs=()) -> list:
    """Findings for each (path, content). Also runs in worker processes."""
    out = []
    for path, data in items:
        found = scan_content(path, data, extra_iocs, in_git=True)
        if _in_package(path):  # heuristics raise false alarms on library code
            found = [f for f in found if f.rule in HIGH_CONFIDENCE_RULES]
        out.append(found)
    return out


def flagged_file(client: Client, hits: list, extra_iocs=()) -> bytes:
    """The exact content that gave these findings (all of one file version), downloaded again from GitHub."""
    hit = hits[0]
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", hit.blob):
        raise GitHubError("This version of the file is not known. Scan again.")
    answer = client.get(f"/repos/{hit.repo}/git/blobs/{hit.blob}")
    try:
        if answer["encoding"] != "base64":
            raise ValueError
        data = base64.b64decode(answer["content"])
    except (KeyError, TypeError, ValueError):
        raise GitHubError("GitHub did not send this file.") from None
    kind = hashlib.sha1 if len(hit.blob) == 40 else hashlib.sha256
    if kind(b"blob %d\0" % len(data) + data).hexdigest() != hit.blob:
        raise GitHubError("GitHub sent another content than the one that was scanned. Scan again.")
    if len(data) > size_limit(hit.finding.path):
        raise GitHubError("The file is too large to be checked, so it cannot be marked.")
    now, = check_files([(hit.finding.path, data)], extra_iocs)
    if {h.finding.rule for h in hits} - {f.rule for f in now}:
        raise GitHubError("This file no longer gives this finding. Scan again.")
    return data


def apply_marks(hits, marked: Hit, data: bytes) -> list:
    """The same hits after a file was marked as a false alarm: also its copies on other branches and repositories."""
    return [replace(h, finding=trust.apply(h.finding.path, data, [h.finding])[0]) if h.blob == marked.blob else h
            for h in hits]


class RepoClone:
    """A temporary bare clone (no working files). Use as a context manager."""

    def __init__(self, client: Client, repo: dict, extra_iocs=(), branch: str | None = None,
                 pool: workers.Pool | None = None, cancel=None):
        self.pool, self.cancel = pool, cancel
        self.client, self.repo, self.iocs = client, repo, tuple(extra_iocs)
        self.name, self.url, self.only = repo["full_name"], repo["clone_url"], branch
        if not self.url.startswith(client.web):
            raise GitHubError(f"unexpected repository address {self.url}")
        self.cache: dict = {}  # (path, blob) -> findings

    def __enter__(self):
        work = config.data_dir() / "github-work"
        work.mkdir(parents=True, exist_ok=True)
        self.tmp = Path(tempfile.mkdtemp(prefix="r-", dir=work))
        self.dir = self.tmp / "repo.git"
        # Our own hooks would (rightly) refuse to fetch malware. Here it stays inside a bare clone.
        self.base = ["-c", f"core.hooksPath={(self.tmp / 'no-hooks').as_posix()}", "-c", "core.protectNTFS=false",
                     "-c", "core.quotePath=false", "-c", "core.longPaths=true"]
        try:
            opts, env = self.client.git_auth()
            only = ["--single-branch", "--branch", self.only] if self.only else []
            self._download([*opts, "clone", "-q", "--bare", *only, "--", self.url, str(self.dir)], env)
        except gitutil.GitError as exc:
            self.__exit__()
            raise GitHubError(self._why(exc)) from None
        except BaseException:
            self.__exit__()
            raise
        return self

    def __exit__(self, *_):
        _remove_tree(self.tmp)

    def _download(self, args, env) -> None:
        """Clone, trying again when the connection dropped. HTTP/1.1 is steadier on poor connections."""
        for delay in (*RETRY_WAITS, None):
            try:
                _run_stoppable([*self.base, *args], self.tmp, env, self.cancel)
                return
            except gitutil.GitError as exc:
                if delay is None or not DROPPED.search(str(exc)):
                    raise
            if self.cancel is None:
                time.sleep(delay)
            elif self.cancel.wait(delay):
                raise Cancelled
            _remove_tree(self.dir)
            if args[0] != "-c" or args[1] != "http.version=HTTP/1.1":
                args = ["-c", "http.version=HTTP/1.1", *args]

    @staticmethod
    def _why(exc) -> str:
        text = str(exc).partition("failed: ")[2] or str(exc)
        if DROPPED.search(text):
            return (f"the connection to GitHub dropped during the download ({len(RETRY_WAITS) + 1} tries). "
                    "Not scanned; scan again later.")
        if re.search(r"repository .*not found", text, re.I | re.S):
            return ("GitHub does not let this login download it. It may have been deleted or renamed, or the token "
                    "has no access to its contents. Not scanned.")
        return " ".join(text.split())[:400]

    def git(self, *args, **kw):
        return gitutil.run([*self.base, *args], cwd=self.dir, **kw)

    def branches(self) -> dict:
        lines = self.git("for-each-ref", "--format=%(objectname) %(refname)", "refs/heads").stdout.splitlines()
        return {ref[len("refs/heads/"):]: sha for sha, _, ref in (ln.partition(" ") for ln in lines)}

    def tree(self, rev: str) -> dict:
        """{path: (mode, blob)} of one commit."""
        files = {}
        for item in self.git("ls-tree", "-r", "-z", "--full-tree", rev).stdout.split("\0"):
            meta, _, path = item.partition("\t")
            if path:
                mode, _kind, sha = meta.split()
                if mode in BLOB_MODES:  # not submodules
                    files[path] = (mode, sha)
        return files

    def history(self, tip: str, limit: int | None = None) -> list:
        """Every distinct (path, blob, commit) that ever existed on the branch."""
        args = ["-c", "log.showRoot=true", "log", "-m", "-z", "--raw", "--no-abbrev", "--no-renames",
                "--diff-filter=AMT", "--format=%x01%H"] + ([f"-n{limit}"] if limit else []) + [tip, "--"]
        tokens = self.git(*args).stdout.split("\0")
        seen, commit, i = {}, "", 0
        while i < len(tokens):
            tok = tokens[i].lstrip("\n")
            i += 1
            if tok.startswith("\x01"):
                commit = tok[1:].strip()
            elif tok.startswith(":") and i < len(tokens):
                parts, path = tok[1:].split(), tokens[i]
                i += 1
                if parts[1] in BLOB_MODES:
                    seen.setdefault((path, parts[3]), commit)
        return [(path, blob, commit) for (path, blob), commit in seen.items()]

    def judge(self, pairs, check=lambda: None, report=lambda share: None) -> None:
        """Scan (path, blob) pairs into the cache. ``report`` gets the share done, 0 to 1."""
        todo = [p for p in dict.fromkeys(pairs) if p not in self.cache]
        # Worker processes pay off for large jobs, and for small ones too once they run anyway.
        shared = self.pool if self.pool and len(todo) >= (
            CHUNK if self.pool.executor else workers.MIN_FILES // 4) else None
        running, finished = {}, 0

        def keep(part, results):
            nonlocal finished
            self.cache.update(zip(part, results))
            finished += len(part)
            report(finished / len(todo))
        try:
            for start in range(0, len(todo), CHUNK):
                check()
                part = todo[start:start + CHUNK]
                blobs = gitutil.read_blobs([b for _, b in part], cwd=self.dir,
                                           max_size={b: size_limit(p) for p, b in part})
                items = [(path, blobs.get(blob)) for path, blob in part]
                if not shared:
                    keep(part, check_files(items, self.iocs))
                    continue
                running[shared.submit(check_files, items, self.iocs)] = part
                while len(running) >= 4:  # few at a time: they hold the files' contents
                    self._collect(running, keep, check)
            while running:
                self._collect(running, keep, check)
        finally:
            for future in running:
                future.cancel()

    @staticmethod
    def _collect(running, keep, check):
        check()
        done, _ = wait(running, timeout=0.2, return_when=FIRST_COMPLETED)
        for future in done:
            keep(running.pop(future), future.result())

    def blob(self, sha: str) -> bytes:
        return gitutil.read_blobs([sha], cwd=self.dir, max_size=MAX_BLOB).get(sha) or b""

    # ------------------------------------------------------------ what to remove

    def targets(self, files: dict, paths=None) -> set:
        """Paths in one commit to clean: the chosen ones, or everything that matches known malware."""
        out = set()
        for path, (_mode, blob) in files.items():
            found = [f for f in self.cache.get((path, blob)) or () if not f.trusted]  # not the user's false alarms
            if not found or _in_package(path):
                continue
            if paths is not None:
                if path in paths:
                    out.add(path)
                continue
            rules = {f.rule for f in found}
            if rules & HIGH_CONFIDENCE_RULES:
                out.add(path)
            if "npm-script-side-file" in rules:
                out |= self._side_files(path, blob, files)
        return out

    def _side_files(self, path: str, blob: str, files: dict) -> set:
        """The obfuscated file that an injected "node init && ..." script runs."""
        try:
            scripts = json.loads(self.blob(blob).decode("utf-8", "replace")).get("scripts")
        except (ValueError, AttributeError, RecursionError):
            return set()
        if not isinstance(scripts, dict):
            return set()
        folder = path.rpartition("/")[0]
        out = set()
        for cmd in scripts.values():
            m = NODE_ODD_FILE.search(cmd) if isinstance(cmd, str) else None
            side = "/".join(x for x in (folder, m.group(1)) if x) if m else ""
            if side in files and any(
                    RANK[f.severity] >= RANK["high"] and not f.trusted for f in self.cache.get((side, files[side][1]), [])):
                out.add(side)
        return out

    # ------------------------------------------------------------ rebuild commits without it

    def clean_tree(self, rev: str, files: dict, targets: set, res: ActionResult) -> str:
        """Write a copy of the commit's tree without the malware; return its id."""
        changes, removed = {}, []
        # An infected .vscode folder goes completely, not only the infected files in it.
        folders = {remediate.vscode_folder(p) for p in targets} - {""}
        for path in sorted(p for p in files if remediate.vscode_folder(p) in folders):
            changes[path] = None
            removed.append(path)
            _note(res.done, f"{path}: deleted" + ("" if path in targets else " (rest of the infected .vscode folder)"))
        for path in sorted(targets - set(changes)):
            mode, blob = files[path]
            new, how = None, ""
            if remediate.NEUTRALIZABLE.search(path) and mode != "120000":
                new, how = remediate.neutralize_text(path, self.blob(blob).decode("utf-8", "replace"))
            elif mode != "120000":
                try:
                    new, how = remediate.strip_injected(path, self.blob(blob).decode("utf-8"), self.iocs)
                except UnicodeDecodeError:
                    pass
            is_package = path.lower().rsplit("/", 1)[-1] == "package.json"
            still = new is not None and any(f.rule in HIGH_CONFIDENCE_RULES
                                            for f in scan_content(path, new.encode("utf-8"), self.iocs))
            if is_package and (new is None or still):
                _note(res.warnings, f"{path}: could not be cleaned automatically and deleting it would break the "
                                    "project. Edit it by hand.")
            if new is not None and (not still or is_package):
                changes[path] = (mode, self.write_blob(new.encode("utf-8")))
                _note(res.done, f"{path}: {how}")
            elif not is_package:
                changes[path] = None
                removed.append(path)
                _note(res.done, f"{path}: deleted")
        self._fix_imports(files, removed, changes, res)
        if not changes:
            return self.git("rev-parse", f"{rev}^{{tree}}").stdout.strip()
        env = {**os.environ, "GIT_INDEX_FILE": str(self.tmp / "index")}
        self.git("read-tree", rev, env=env)
        lines = "".join(f"0 {'0' * 40}\t{p}\0" if c is None else f"{c[0]} {c[1]}\t{p}\0" for p, c in changes.items())
        self.git("update-index", "-z", "--index-info", input=lines, env=env)
        return self.git("write-tree", env=env).stdout.strip()

    def write_blob(self, data: bytes) -> str:
        return self.git("hash-object", "-w", "--stdin", input=data, binary=True).stdout.decode().strip()

    def _fix_imports(self, files, removed, changes, res) -> None:
        patterns = remediate.import_patterns(removed)
        if not patterns:
            return
        code = [(p, m, b) for p, (m, b) in files.items()
                if p.endswith(".py") and m != "120000" and changes.get(p, 0) is not None and not _in_package(p)]
        for start in range(0, len(code), CHUNK):
            part = code[start:start + CHUNK]
            blobs = gitutil.read_blobs([b for _, _, b in part], cwd=self.dir, max_size=MAX_BLOB)
            for path, mode, blob in part:
                try:
                    text = (blobs.get(blob) or b"").decode("utf-8")
                except UnicodeDecodeError:
                    continue
                new, hits = remediate.defuse_imports(text, patterns)
                if not hits:
                    continue
                worked = remediate._compiles(text, path)
                if worked and not remediate._compiles(new, path):
                    _note(res.warnings, f"{path} imports the removed code ({hits[0]}); edit it by hand: an automatic "
                                        "fix would have broken it.")
                    continue
                changes[path] = (mode, self.write_blob(new.encode("utf-8")))
                _note(res.done, f"{path}: made import(s) of removed code harmless")
                if not worked:
                    _note(res.warnings, f"{path} was already broken by the malware; restore it from a clean commit.")

    def fix_commit(self, tip: str, paths, user: dict, res: ActionResult) -> str:
        files = self.tree(tip)
        self.judge((p, b) for p, (_m, b) in files.items())
        tree = self.clean_tree(tip, files, self.targets(files, paths), res)
        if tree == self.git("rev-parse", f"{tip}^{{tree}}").stdout.strip():
            return tip
        login = user["login"]
        mail = f"{user['id']}+{login}@users.noreply.github.com"
        env = {**os.environ, "GIT_AUTHOR_NAME": login, "GIT_AUTHOR_EMAIL": mail,
               "GIT_COMMITTER_NAME": login, "GIT_COMMITTER_EMAIL": mail}
        message = "Remove malware found by Git Protector\n\n" + "\n".join(f"- {d}" for d in res.done) + "\n"
        return self.git("commit-tree", tree, "-p", tip, input=message, env=env).stdout.strip()

    def rewrite_history(self, tip: str, paths, res: ActionResult, check=lambda: None) -> str:
        """Rebuild every commit that contains the malware, and the commits after it."""
        pairs = self.history(tip)
        self.judge([(p, b) for p, b, _ in pairs], check)
        suspect = {(p, b) for p, b, _ in pairs if any(not f.trusted for f in self.cache.get((p, b)) or ())}
        if not suspect:
            return tip
        # Commits before the first suspicious one stay exactly as they are.
        new_id: dict = {}
        for line in self.git("rev-list", "--topo-order", "--reverse", "--parents", tip).stdout.splitlines():
            check()
            commit, *parents = line.split()
            files = self.tree(commit)
            targets = self.targets(files, paths)
            if not targets and all(new_id[p] == p for p in parents):
                new_id[commit] = commit
                continue
            old_tree = self.git("rev-parse", f"{commit}^{{tree}}").stdout.strip()
            tree = self.clean_tree(commit, files, targets, res) if targets else old_tree
            raw = self.git("cat-file", "commit", commit, binary=True).stdout
            new_id[commit] = self._rebuild(raw, tree, [new_id[p] for p in parents]) if (
                tree != old_tree or any(new_id[p] != p for p in parents)) else commit
        return new_id[tip]

    def _rebuild(self, raw: bytes, tree: str, parents: list) -> str:
        """Same author, dates and message; new tree and parents. Signatures no longer match: dropped."""
        head, _, message = raw.partition(b"\n\n")
        out, skipping = [f"tree {tree}".encode()] + [f"parent {p}".encode() for p in parents], False
        for line in head.split(b"\n"):
            if line.startswith(b" "):
                if not skipping:
                    out.append(line)
                continue
            skipping = line.split(b" ", 1)[0] in (b"tree", b"parent", b"gpgsig", b"gpgsig-sha256", b"mergetag")
            if not skipping:
                out.append(line)
        return self.git("hash-object", "-t", "commit", "-w", "--stdin", input=b"\n".join(out) + b"\n\n" + message,
                        binary=True).stdout.decode().strip()

    # ------------------------------------------------------------ checks and push

    def remaining(self, tip: str, paths, history: bool) -> set:
        """Targets still present in the result (must be empty before anything is pushed)."""
        commits = self.git("rev-list", tip).stdout.split() if history else [tip]
        if history:
            self.judge((p, b) for p, b, _ in self.history(tip))
        left = set()
        for commit in commits:
            files = self.tree(commit)
            if not history:
                self.judge((p, b) for p, (_m, b) in files.items())
            left |= self.targets(files, paths)
        return left

    def backup(self, branch: str) -> Path:
        folder = config.data_dir() / "github-backups"
        folder.mkdir(parents=True, exist_ok=True)
        name = re.sub(r"[^\w.-]+", "_", f"{self.name}-{branch}")
        # The last part keeps two repositories with similar names apart: several are cleaned at once.
        path = folder / f"{name}-{time.strftime('%Y%m%d-%H%M%S')}-{self.tmp.name[2:]}.bundle"
        self.git("bundle", "create", "-q", str(path), f"refs/heads/{branch}")
        self.git("bundle", "verify", "-q", str(path))
        return path

    def push(self, branch: str, old: str, new: str, force: bool) -> None:
        opts, env = self.client.git_auth()
        lease = [f"--force-with-lease=refs/heads/{branch}:{old}"] if force else []
        try:
            self.git(*opts, "push", "-q", *lease, self.url, f"{new}:refs/heads/{branch}", env=env)
            now = self.git(*opts, "ls-remote", self.url, f"refs/heads/{branch}", env=env).stdout.split()
        except gitutil.GitError as exc:
            raise GitHubError(f"GitHub did not accept the change: {self._why(exc)}") from None
        if not now or now[0] != new:
            raise GitHubError("the branch on GitHub changed right after the clean-up; scan it again")


def _note(lines: list, text: str) -> None:
    if text not in lines:  # the same file is cleaned in many commits
        lines.append(text)


# ---------------------------------------------------------------- scan and clean

def _checker(cancel):
    def check():
        if cancel is not None and cancel.is_set():
            raise Cancelled
    return check


SCAN_STEPS = [("download", "Download", 5), ("newest", "Newest files", 2), ("history", "Old commits", 3)]
CLEAN_STEPS = [("download", "Download", 4), ("remove", "Remove malware", 3), ("verify", "Check the result", 2),
               ("push", "Send to GitHub", 1)]


def scan_repo(client: Client, repo: dict, extra_iocs=(), cancel=None, progress=QUIET, pool=None) -> tuple[list, list]:
    """(hits, notes) for every branch of one GitHub repository."""
    progress.step("download")
    hits, notes, check = [], [], _checker(cancel)
    check()
    with RepoClone(client, repo, extra_iocs, pool=pool, cancel=cancel) as clone:
        branches, seen_on = clone.branches(), {}

        def reporter(key, i, branch):
            def report(share):
                progress.step(key, i + share, len(branches), f"branch {branch}")
            report(0)
            return report
        for i, (branch, sha) in enumerate(branches.items()):
            check()
            report = reporter("newest", i, branch)
            files = clone.tree(sha)
            now = [(p, b) for p, (_m, b) in files.items()]
            clone.judge(now, check, report)
            seen = seen_on[branch] = set()
            for pair in now:
                for f in clone.cache[pair]:
                    seen.add((f.rule, f.path, f.trusted))
                    hits.append(Hit(clone.name, branch, sha, Finding(**{**f.to_dict(), "commit": sha[:12]}),
                                    blob=pair[1]))
        progress.step("newest", len(branches), len(branches))
        for i, (branch, sha) in enumerate(branches.items()):
            check()
            report, seen = reporter("history", i, branch), seen_on[branch]
            past = clone.history(sha, HISTORY_LIMIT)
            clone.judge([(p, b) for p, b, _ in past], check, report)
            for path, blob, commit in past:
                for f in clone.cache[(path, blob)]:
                    # Old heuristic findings are noise; old copies of known malware still matter. A version
                    # marked as a false alarm must not hide another one that is not.
                    if f.rule in HIGH_CONFIDENCE_RULES and (f.rule, f.path, f.trusted) not in seen:
                        seen.add((f.rule, f.path, f.trusted))
                        hits.append(Hit(clone.name, branch, sha,
                                        Finding(**{**f.to_dict(), "commit": commit[:12]}), in_history=True, blob=blob))
            if int(clone.git("rev-list", "--count", sha).stdout) > HISTORY_LIMIT:
                notes.append(f"{clone.name} ({branch}): only the newest {HISTORY_LIMIT} commits were checked")
    hits.sort(key=lambda h: (h.branch, h.in_history, -RANK.get(h.finding.severity, 0), h.finding.path))
    return hits, notes


def scan_all(client: Client, repos: list, extra_iocs=(), cancel=None, progress=QUIET) -> ScanResult:
    """Several repositories at the same time; results in the given order. One failing never stops the others."""
    result, lock, found = ScanResult(), threading.Lock(), 0
    cancel = cancel or threading.Event()

    def one(repo):
        nonlocal found
        if cancel.is_set():
            return None
        try:
            with progress.part(repo["full_name"], len(repos)) as part:
                try:
                    hits, notes = scan_repo(client, repo, extra_iocs, cancel, part, pool)
                except Cancelled:
                    raise
                except Exception as exc:
                    return [], [], f"{repo['full_name']}: {exc}"
                with lock:
                    found += len(hits)
                    progress.found(found)
                return hits, notes, ""
        except Cancelled:
            return None

    with workers.Pool() as pool:
        for outcome in _at_once(one, repos, SCANS_AT_ONCE, cancel):
            if outcome is None:
                result.cancelled = True
                continue
            hits, notes, error = outcome
            result.hits += hits
            result.notes += notes
            if error:
                result.errors.append(error)
            else:
                result.repos += 1
    return result


def _at_once(fn, jobs, limit, cancel) -> list:
    """[fn(job)] in order, ``limit`` at a time. Ctrl+C sets ``cancel``, so the rest ends quickly."""
    with ThreadPoolExecutor(limit) as threads:
        try:
            return list(threads.map(fn, jobs))
        except BaseException:
            cancel.set()
            threads.shutdown(wait=False, cancel_futures=True)
            raise


def plan(hits, chosen=None, history=False) -> dict:
    """{(repo, branch): (sha, paths or None)}. ``chosen`` = hits the user picked; None = all known malware."""
    jobs: dict = {}
    for h in hits if chosen is None else chosen:
        if (h.in_history and not history) or (chosen is None and not h.known) or h.finding.trusted or (
                _in_package(h.finding.path)):
            continue
        sha, paths = jobs.setdefault((h.repo, h.branch), (h.sha, None if chosen is None else set()))
        if paths is not None:
            paths.add(h.finding.path)
    return jobs


def clean_branch(client: Client, repo: dict, branch: str, sha: str, user: dict, paths=None, history=False,
                 extra_iocs=(), dry_run=False, progress=QUIET, pool=None) -> ActionResult:
    """Remove malware from one branch on GitHub. ``sha`` is the commit that was scanned."""
    res = ActionResult()
    name = repo["full_name"]
    try:
        if repo.get("archived"):
            raise GitHubError("the repository is archived (read-only). Unarchive it on GitHub first.")
        if not (repo.get("permissions") or {}).get("push"):
            raise GitHubError("this login has no write access to the repository.")
        progress.step("download")
        with RepoClone(client, repo, extra_iocs, branch, pool) as clone:
            progress.step("remove")
            if clone.branches().get(branch) != sha:
                raise GitHubError("the branch changed since the scan. Scan again.")
            new = clone.rewrite_history(sha, paths, res) if history else clone.fix_commit(sha, paths, user, res)
            if new == sha:
                res.done.clear()
                res.warnings.append("Nothing was changed.")
                return res
            progress.step("verify")
            left = clone.remaining(new, paths, history)
            left = {p for p in left if not p.lower().endswith("package.json")}  # already reported: edit by hand
            if left:
                raise GitHubError(f"could not remove everything ({', '.join(sorted(left)[:5])}); nothing was pushed.")
            if dry_run:
                return res
            progress.step("push")
            if history:
                saved = clone.backup(branch)
            clone.push(branch, sha, new, force=history)
            if history:
                res.warnings.append(f"Backup of the original branch (contains the malware): {saved}")
                res.warnings.append("Other copies of this repository still have the old history. In each one, save "
                                    f"your work, then run: git fetch origin && git reset --hard origin/{branch}")
            else:
                res.warnings.append("Older commits still contain the malware, so Git Protector will still block "
                                    "cloning. Use 'remove from history' to clear those too.")
    except Exception as exc:
        res.done.clear()
        res.errors.append(str(exc))
        return res
    with _events:
        config.append_event({"type": "remediated", "repo": f"{WEB}{name} ({branch})", "sha": new[:12],
                             "message": f"GitHub {'history rewrite' if history else 'commit'}: {len(res.done)} change(s)",
                             "actions": res.done, "warnings": res.warnings})
    return res


def clean_all(client: Client, repos_by_name: dict, jobs: dict, user: dict, history=False, extra_iocs=(), cancel=None,
              progress=QUIET, dry_run=False) -> list:
    """Clean every branch in ``jobs`` (from ``plan``): [((repo, branch), ActionResult)] in the same order.

    Several repositories at the same time, but the branches of one repository one after another. After
    ``cancel`` no new branch is started; one that is being cleaned is finished."""
    cancel = cancel or threading.Event()
    by_repo: dict = {}
    for key in jobs:
        by_repo.setdefault(key[0], []).append(key)
    results = {}

    def one(keys):
        for repo, branch in keys:
            if cancel.is_set():
                res = ActionResult()
                res.warnings.append("Stopped before this branch was started. It was not changed.")
            else:
                sha, paths = jobs[(repo, branch)]
                with progress.part(f"{repo} ({branch})", len(jobs)) as part:
                    res = clean_branch(client, repos_by_name[repo], branch, sha, user, paths, history, extra_iocs,
                                       dry_run, part, pool)
            results[(repo, branch)] = res

    with workers.Pool() as pool:
        _at_once(one, list(by_repo.values()), CLEANS_AT_ONCE, cancel)
    return [(key, results[key]) for key in jobs]


AFTER_NOTE = ("GitHub can keep old commits reachable by their id, in pull requests and in forks. Tags are not "
              "changed. If you did not push the malware yourself, change your GitHub password, turn on 2FA, "
              "revoke tokens and SSH keys you do not know, and rotate every secret stored in these repositories.")
