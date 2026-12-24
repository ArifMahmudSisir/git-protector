"""Scan files, folders, git trees and ranges of commits with the rules."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

from . import gitutil, trust
from .progress import QUIET
from .rules import CODE_EXT, RANK, Finding, content_rules, git_path_rules, is_vendor, norm_path, path_rules

MAX_BLOB = 2 * 1024 * 1024
MAX_CODE = 8 * 1024 * 1024  # code padded to be large still runs
PART = 512 * 1024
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
        seen = {(f.rule, f.path, f.location): i for i, f in enumerate(self.findings)}
        for f in findings:
            key = (f.rule, f.path, f.location)
            if key not in seen:
                seen[key] = len(self.findings)
                self.findings.append(f)
            elif self.findings[seen[key]].trusted and not f.trusted:
                self.findings[seen[key]] = f  # another version of a file marked as a false alarm: never hide it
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


def _can_run(path: str) -> bool:
    return path.lower().endswith(CODE_EXT) or bool(AUTORUN_SURFACE.search(path))


def size_limit(path: str) -> int:
    """Larger files are not read."""
    path = norm_path(path)
    return MAX_CODE if _can_run(path) or "." not in path.rsplit("/", 1)[-1] else MAX_BLOB


def read_file(path):
    """A file's content; only its beginning if it is not text; None if it is too large."""
    limit = size_limit(str(path))
    with open(path, "rb") as fh:
        head = fh.read(8000)
        if b"\0" in head and not _can_run(norm_path(str(path))):
            return head
        rest = fh.read(limit + 1 - len(head))
    return None if len(head) + len(rest) > limit else head + rest


def link_rules(path: str) -> list:
    """For symbolic links: the file really used has another name, which the rules would not recognise."""
    if AUTORUN_SURFACE.search(path) or LINKED_FOLDER.search(path):
        return [Finding("autorun-link", "medium" if path.lower().endswith("package.json") else "high",
                        "A link in place of something that can run by itself (hides which file is used)", path)]
    return []


LINKED_FOLDER = re.compile(r"(^|/)(\.vscode|\.devcontainer|\.husky|\.github|\.github/workflows)$", re.I)
OBFUSCATION_RULES = {"obfuscated-js", "very-long-line", "invisible-unicode"}


def scan_content(path: str, data, extra_iocs=(), in_git=False, known_only=False) -> list:
    """Findings in one file. Those the user marked as false alarms have ``trusted`` set and severity "info"."""
    path = norm_path(path)
    return trust.apply(path, data, _scan_content(path, data, extra_iocs, in_git, known_only))


def _scan_content(path: str, data, extra_iocs, in_git, known_only) -> list:
    found = path_rules(path) + (git_path_rules(path) if in_git else [])
    if data is None:
        if path.lower().endswith(CODE_EXT) and not known_only and not is_vendor(path):
            found.append(Finding("too-large-to-check", "medium", "Code file too large to be checked", path))
        return found
    binary = False
    if b"\0" in data[:8000]:
        if not _can_run(path):
            return found
        # One zero byte does not stop a program from running, but would hide it from a scan.
        binary = data.count(b"\0") * 100 > len(data)
        data = data.replace(b"\0", b"")
    text = data.decode("utf-8", "replace").removeprefix("\ufeff")
    if len(text) <= MAX_BLOB:
        hits = content_rules(path, text, extra_iocs, known_only)
    else:  # everything for known malware, both ends for the slower rules
        hits = content_rules(path, text, extra_iocs, True)
        if not known_only:
            hits += content_rules(path, text[:PART], extra_iocs)
            tail, before = content_rules(path, text[-PART:], extra_iocs), text.count("\n", 0, len(text) - PART)
            for f in tail:
                f.line += before if f.line else 0
            hits += tail
            hits = list({f.rule: f for f in reversed(hits)}.values())
    if binary:  # really binary (such as a video named .ts): it only looks obfuscated
        hits = [f for f in hits if f.rule not in OBFUSCATION_RULES]
    found += hits
    if not any(f.rule in COMMENT_SAFE_RULES for f in found):
        return found
    # A command written in a comment (install instructions) cannot run.
    marks = _comment_marks(path)
    lines = text.split("\n")
    return [f for f in found if not (f.rule in COMMENT_SAFE_RULES and f.line and 0 < f.line <= len(lines)
                                     and lines[f.line - 1].lstrip(" \t").startswith(marks))]


def _comment_marks(path: str) -> tuple:
    ext = os.path.splitext(path.lower())[1]
    if ext in (".bat", ".cmd"):
        return "REM ", "rem ", "::"
    return ("#",) if ext in ("", ".sh", ".py", ".ps1", ".rb", ".yml", ".yaml") else ("#", "//")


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
                elif entry.is_symlink() and link_rules(norm_path(entry.path)):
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
            report.scanned += 1
            found = link_rules(norm_path(rel)) if entry.is_symlink() else scan_content(
                rel, read_file(entry.path), extra_iocs)
            if found:
                report.add(found)
                progress.found(len(report.findings))
            progress.step("files", report.scanned, total, rel)
        except OSError:
            continue
    return report


# ---------------------------------------------------------------- git objects

def _scan_blob_entries(repo, entries, extra_iocs, report: ScanReport, limit=MAX_BLOBS) -> None:
    """entries: list of (blob_sha, path, commit, is_link)."""
    if len(entries) > limit:
        report.truncated = True
        entries = entries[:limit]
    # The same content can be harmless under one name and run under another: check it for every name.
    uses, limits = {}, {}
    for sha, path, commit, link in entries:
        uses.setdefault(sha, []).append((path, commit, link))
        limits[sha] = max(limits.get(sha, 0), size_limit(path))
    findings = []
    for sha, data in gitutil.iter_blobs(uses, cwd=repo, max_size=limits):
        for path, commit, link in uses[sha]:
            found = (link_rules(path) if link else []) + scan_content(path, data, extra_iocs, in_git=True)
            for f in found:
                f.commit = commit
            findings += found
            report.scanned += 1
    report.add(findings)


def scan_tree(repo, rev: str, surface_only=False, extra_iocs=(), max_files=40000) -> ScanReport:
    """Scan the files of one commit (all of them, or only the auto-run surface)."""
    report = ScanReport()
    _scan_blob_entries(repo, _tree_entries(repo, rev, surface_only), extra_iocs, report, max_files)
    return report


def _tree_entries(repo, rev: str, surface_only: bool, done=None) -> list:
    """``done``: a set of (blob, path) to leave out; it is updated."""
    listing = gitutil.run(["ls-tree", "-r", "-z", "--full-tree", rev], cwd=repo).stdout
    entries = []
    for item in listing.split("\0"):
        if not item:
            continue
        meta, _, path = item.partition("\t")
        mode, kind, sha = meta.split()
        link = mode == "120000"
        if kind != "blob" or (surface_only and not AUTORUN_SURFACE.search(path) and not (link and link_rules(path))):
            continue
        if done is not None:
            if (sha, path) in done:
                continue
            done.add((sha, path))
        entries.append((sha, path, rev[:12], link))
    return entries


def scan_commits(repo, include, exclude, extra_iocs=(), max_commits=MAX_COMMITS) -> ScanReport:
    """Scan every file added or changed by commits reachable from ``include`` but not ``exclude``.

    ``exclude`` takes revisions or options such as ``--all`` / ``--remotes=origin``.
    """
    report = ScanReport()
    if not include:
        return report
    args = ["log", "-z", "--raw", "--no-abbrev", "--no-renames", "--diff-filter=AMT",
            "--format=%x01%H", f"-n{max_commits + 1}", "--stdin"]  # stdin: hundreds of ids do not fit a command line
    if gitutil.version() >= (2, 31):  # older git: merge commits are skipped, their parents still scanned
        args.insert(5, "--diff-merges=first-parent")
    if exclude:
        args += ["--not", *exclude]
    raw = gitutil.run(args, cwd=repo, input="".join(f"{sha}\n" for sha in include)).stdout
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
            if len(parts) >= 4 and parts[1] != "160000" and not gitutil.is_zero(parts[3]) and (parts[3], path) not in seen:
                seen.add((parts[3], path))
                entries.append((parts[3], path, commit, parts[1] == "120000"))
    _scan_blob_entries(repo, entries, extra_iocs, report)
    return report


FULL_TIPS = 20


def scan_new(repo, tips, exclude, extra_iocs=()) -> ScanReport:
    """What ``tips`` bring: every changed file of the new commits. If those are too many to check, also every file
    of the newest version (what a checkout would put on disk), so malware cannot hide behind a pile of commits."""
    report = scan_commits(repo, tips, exclude, extra_iocs)
    large, done, entries = report.truncated, set(), []
    for i, tip in enumerate(tips):
        entries += _tree_entries(repo, tip, not large or i >= FULL_TIPS, done)
    entries.sort(key=lambda e: not AUTORUN_SURFACE.search(e[1]))  # these first, in case there are too many
    _scan_blob_entries(repo, entries, extra_iocs, report, 40000)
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
            if remote.truncated:
                remote.merge(scan_tree(repo, tip, extra_iocs=extra_iocs))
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
