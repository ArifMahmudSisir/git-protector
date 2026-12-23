"""Scan files, folders, git trees and ranges of commits with the rules."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

from . import gitutil
from .progress import QUIET
from .rules import RANK, Finding, content_rules, git_path_rules, norm_path, path_rules

MAX_BLOB = 2 * 1024 * 1024
MAX_COMMITS = 500
MAX_BLOBS = 8000

# Files that run by themselves (editor, package manager, container, CI). Always scanned
# in full at the tip of anything pushed or fetched, even when history is too big to scan.
AUTORUN_SURFACE = re.compile(
    r"(^|/)(\.vscode/|\.devcontainer|\.github/workflows/|\.husky/)|(^|/)package\.json$|\.code-workspace$", re.I)

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "site-packages", ".tox", ".mypy_cache", ".pytest_cache"}


@dataclass
class ScanReport:
    findings: list = field(default_factory=list)
    scanned: int = 0
    truncated: bool = False

    def add(self, findings) -> None:
        seen = {(f.rule, f.path, f.location) for f in self.findings}
        for f in findings:
            if (f.rule, f.path, f.location) not in seen:
                seen.add((f.rule, f.path, f.location))
                self.findings.append(f)
        self.findings.sort(key=lambda f: (-RANK.get(f.severity, 0), f.path))

    def merge(self, other: "ScanReport") -> None:
        self.add(other.findings)
        self.scanned += other.scanned
        self.truncated = self.truncated or other.truncated

    def at_least(self, severity: str) -> list:
        floor = RANK.get(severity, RANK["high"])
        return [f for f in self.findings if RANK.get(f.severity, 0) >= floor]

    @property
    def worst(self) -> str:
        return self.findings[0].severity if self.findings else ""


def scan_content(path: str, data, extra_iocs=(), in_git=False, known_only=False) -> list:
    path = norm_path(path)
    found = path_rules(path) + (git_path_rules(path) if in_git else [])
    if data is None or b"\0" in data[:8000]:
        return found
    text = data.decode("utf-8", "replace")
    found += content_rules(path, text, extra_iocs, known_only)
    if not any(f.rule in COMMENT_SAFE_RULES for f in found):
        return found
    # A command written in a comment (install instructions) cannot run.
    lines = text.splitlines()
    return [f for f in found if not (f.rule in COMMENT_SAFE_RULES and f.line and 0 < f.line <= len(lines)
                                     and lines[f.line - 1].lstrip().startswith(("#", "//", "REM ", "rem ", "::")))]


# ---------------------------------------------------------------- folders on disk

FOLDER_STEPS = [("find", "Find files", 1), ("files", "Check files", 9)]


def _files(root, skip):
    """Every file below ``root``."""
    stack = [str(root)]
    while stack:
        try:
            entries = list(os.scandir(stack.pop()))
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    if entry.name not in skip:
                        stack.append(entry.path)
                elif entry.is_file(follow_symlinks=False):
                    yield entry
            except OSError:
                continue


def scan_worktree(root, include_node_modules=False, max_files=60000, progress=QUIET, extra_iocs=()) -> ScanReport:
    report = ScanReport()
    skip = set(SKIP_DIRS) | (set() if include_node_modules else {"node_modules"})
    total = 0
    if progress is not QUIET:  # count first, so the bar shows a real share of the work
        progress.step("find")
        for entry in _files(root, skip):
            if total >= max_files:
                break
            total += 1
            progress.step("find", total, detail=entry.path)
        progress.step("files", 0, total)
    for entry in _files(root, skip):
        if report.scanned >= max_files:
            report.truncated = True
            break
        try:
            rel = os.path.relpath(entry.path, root)
            size = entry.stat().st_size
            data = None
            if size <= MAX_BLOB:
                with open(entry.path, "rb") as fh:
                    data = fh.read()
            report.scanned += 1
            found = scan_content(rel, data, extra_iocs)
            if found:
                report.add(found)
                progress.found(len(report.findings))
            progress.step("files", report.scanned, total, rel)
        except OSError:
            continue
    return report


# ---------------------------------------------------------------- git objects

def _scan_blob_entries(repo, entries, extra_iocs, report: ScanReport) -> None:
    """entries: list of (blob_sha, path, commit)."""
    if len(entries) > MAX_BLOBS:
        report.truncated = True
        entries = entries[:MAX_BLOBS]
    blobs = gitutil.read_blobs([e[0] for e in entries], cwd=repo, max_size=MAX_BLOB)
    for sha, path, commit in entries:
        found = scan_content(path, blobs.get(sha), extra_iocs, in_git=True)
        for f in found:
            f.commit = commit
        report.scanned += 1
        report.add(found)


def scan_tree(repo, rev: str, surface_only=False, extra_iocs=(), max_files=40000) -> ScanReport:
    """Scan the files of one commit (all of them, or only the auto-run surface)."""
    report = ScanReport()
    listing = gitutil.run(["ls-tree", "-r", "-z", "--full-tree", rev], cwd=repo).stdout
    entries = []
    for item in listing.split("\0"):
        if not item:
            continue
        meta, _, path = item.partition("\t")
        mode, kind, sha = meta.split()
        if kind != "blob" or (surface_only and not AUTORUN_SURFACE.search(path)):
            continue
        entries.append((sha, path, rev[:12]))
    if len(entries) > max_files:
        report.truncated = True
        entries = entries[:max_files]
    _scan_blob_entries(repo, entries, extra_iocs, report)
    return report


def scan_commits(repo, include, exclude, extra_iocs=(), max_commits=MAX_COMMITS) -> ScanReport:
    """Scan every file added or changed by commits reachable from ``include`` but not ``exclude``.

    ``exclude`` takes revisions or options such as ``--all`` / ``--remotes=origin``.
    """
    report = ScanReport()
    if not include:
        return report
    args = ["log", "-z", "--raw", "--no-abbrev", "--no-renames", "--diff-filter=AMT",
            "--format=%x01%H", f"-n{max_commits + 1}", *include]
    if gitutil.version() >= (2, 31):  # older git: merge commits are skipped, their parents still scanned
        args.insert(5, "--diff-merges=first-parent")
    if exclude:
        args += ["--not", *exclude]
    args.append("--")
    raw = gitutil.run(args, cwd=repo).stdout
    commit, commits, entries, seen = "", 0, [], set()
    tokens = raw.split("\0")
    i = 0
    while i < len(tokens):
        tok = tokens[i].lstrip("\n")
        i += 1
        if tok.startswith("\x01"):
            commits += 1
            if commits > max_commits:
                report.truncated = True
                break
            commit = tok[1:].strip()[:12]
        elif tok.startswith(":"):
            parts = tok[1:].split()
            path = tokens[i] if i < len(tokens) else ""
            i += 1
            if len(parts) >= 4 and parts[1] != "160000" and not gitutil.is_zero(parts[3]) and parts[3] not in seen:
                seen.add(parts[3])
                entries.append((parts[3], path, commit))
    _scan_blob_entries(repo, entries, extra_iocs, report)
    return report


REPO_STEPS = [*FOLDER_STEPS, ("commit", "Last commit", 3), ("remote", "Remote branches", 4)]


def scan_repo(repo, extra_iocs=(), progress=QUIET) -> ScanReport:
    """Full check of a local repository: its checked-out commit and every remote-tracking tip."""
    report = ScanReport()
    head = gitutil.run(["rev-parse", "--verify", "-q", "HEAD"], cwd=repo, check=False).stdout.strip()
    # "Your files" = what is on disk right now (so deleting or cleaning a file shows up at once).
    disk = scan_worktree(repo, extra_iocs=extra_iocs, progress=progress)
    report.merge(disk)
    progress.step("commit")
    if head:
        # Things still in the last commit but no longer on disk: deleted/cleaned, not committed yet.
        on_disk = {(f.rule, f.path) for f in disk.findings}
        for f in scan_tree(repo, head, extra_iocs=extra_iocs).findings:
            if f.rule in PATH_ONLY_IN_GIT:
                report.add([f])  # e.g. your own committed .env: a real problem in your repo
            elif (f.rule, f.path) not in on_disk:
                f.location = "commit:last commit"
                report.add([f])
    refs = gitutil.out(["for-each-ref", "--format=%(objectname) %(refname)", "refs/remotes"], cwd=repo)
    tips = {}
    for line in refs.splitlines():
        sha, _, name = line.partition(" ")
        name = name[len("refs/remotes/"):]
        if name and not name.endswith("/HEAD"):
            tips.setdefault(sha, name)
    progress.found(len(report.findings))
    progress.step("remote", 0, len(tips))
    for i, (tip, name) in enumerate(tips.items()):
        progress.step("remote", i, len(tips), name)
        if tip == head or (head and gitutil.is_ancestor(tip, head, cwd=repo)):
            continue  # nothing there that is not already in the checked-out commit
        remote = ScanReport()
        remote.merge(scan_tree(repo, tip, surface_only=True, extra_iocs=extra_iocs))
        if head:
            remote.merge(scan_commits(repo, [tip], [head], extra_iocs, max_commits=200))
        for f in remote.findings:
            f.location = f"remote:{name}"
        report.merge(remote)
        progress.found(len(report.findings))
    progress.step("remote", len(tips), len(tips))
    return report


COMMENT_SAFE_RULES = {"pipe-to-shell", "exec-hidden-code", "download-write-run"}
PATH_ONLY_IN_GIT = {"secrets-file-committed"}  # a .env on disk is normal; only report it from git


def split_by_location(report: ScanReport):
    """(findings in your files on disk, {remote branch: findings only there}).
    "commit:" items (removed from disk, deletion not committed yet) are in neither."""
    local = [f for f in report.findings if not f.location]
    remote = {}
    for f in report.findings:
        if f.location.startswith("remote:"):
            remote.setdefault(f.location.split(":", 1)[1], []).append(f)
    return local, remote
