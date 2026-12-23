"""Full computer scan: the files on every drive, and the places malware uses to start itself.

The whole-computer mode ("deep") opens every file in every folder, including Windows, installed programs,
AppData and package folders. Quick mode reads projects and code only. Inside installed programs, packages
and caches only rules that match known malware count, because ordinary minified code looks suspicious.
Notes, logs and data tables are left out: they cannot run, and often quote malware. Both modes:
  * list the git repositories found, so they can be watched. Their files are read like all others, but
    commits and remote branches are not: the Repositories and GitHub tabs check those,
  * check VS Code / Cursor user settings for automatic tasks,
  * check startup persistence: Windows Run keys, Startup folders and scheduled tasks; Linux
    autostart entries, crontab, systemd user units and shell profiles.
Findings carry absolute paths. Startup items have location "startup" and are reported only.
"""

from __future__ import annotations

import csv
import os
import re
import string
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path

from . import remediate, scanner, workers
from .progress import QUIET
from .rules import HIGH_CONFIDENCE_RULES, Finding, RANK

MAX_FILE = 2 * 1024 * 1024
PACKAGE_DIRS = {"node_modules", "site-packages", ".venv", "venv", "env", "bower_components", ".tox", "dist-packages"}
ALWAYS_SKIP = {".git", "__pycache__", ".cache", ".npm", ".gradle", ".m2", ".nuget", ".cargo", ".rustup",
               ".pytest_cache", ".mypy_cache", "$Recycle.Bin", "System Volume Information", "$WinREAgent",
               "Windows", "WinSxS", "proc", "sys", "dev"}
# Browser / Electron / app caches and profiles: huge amounts of minified third-party code, not projects.
CACHE_DIRS = {"cache", "cache_data", "code cache", "gpucache", "cachestorage", "service worker", "indexeddb",
              "blob_storage", "local storage", "session storage", "crashpad", "ebwebview", "shadercache",
              "dawncache", "grshadercache", "dawnwebgpucache", "user data"}
# Folders skipped wherever they are (matched as a path ending, lower case, "/" separators).
SKIP_SUFFIXES = ("/windows", "/program files", "/program files (x86)", "/programdata/microsoft",
                 "/programdata/package cache", "/appdata/local/microsoft", "/appdata/local/packages",
                 "/appdata/local/google", "/appdata/local/bravesoftware", "/appdata/roaming/mozilla",
                 "/appdata/local/mozilla", "/appdata/local/programs", "/appdata/local/docker",
                 "/appdata/local/temp/claude", "/appdata/roaming/code", "/appdata/roaming/cursor",
                 "/.claude/projects", "/.claude/file-history", "/.claude/plugins", "/.vscode/extensions",
                 "/.cursor/extensions", "/.mozilla", "/.config/google-chrome", "/.config/chromium",
                 "/.config/code", "/.config/cursor", "/.local/share/trash")
MAC_SKIP_PATHS = ("/system", "/applications", "/library", "/volumes", "/private/var", "/cores", "/dev")
LINUX_SKIP_PATHS = ("/proc", "/sys", "/dev", "/run", "/snap", "/usr", "/lib", "/lib64", "/bin", "/sbin", "/boot",
                    "/var/lib/docker", "/var/lib/containerd", "/var/cache", "/var/lib/flatpak")
# Logs, notes and data: text there cannot run, and chat logs / docs often quote malware.
TEXT_ONLY_EXT = (".log", ".jsonl", ".txt", ".md", ".rst", ".csv", ".tsv", ".har", ".map", ".lock", ".svg")
BINARY_EXT = (".exe", ".dll", ".so", ".dylib", ".pdb", ".zip", ".7z", ".rar", ".gz", ".tar", ".iso", ".msi",
              ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".mp3", ".mp4", ".mkv", ".avi", ".mov", ".wav",
              ".pdf", ".docx", ".xlsx", ".pptx", ".woff", ".woff2", ".ttf", ".otf", ".sqlite3", ".db", ".pyc",
              ".class", ".jar", ".bin", ".dat", ".vhdx", ".vmdk", ".pak", ".blob", ".node", ".wasm", ".lnk")


@dataclass
class FullScanResult:
    findings: list = field(default_factory=list)
    repos: list = field(default_factory=list)
    files: int = 0
    cancelled: bool = False
    errors: int = 0
    cloud: int = 0  # files kept only online, not downloaded for the scan


def default_roots() -> list[str]:
    if os.name == "nt":
        import ctypes
        roots = []
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        for i, letter in enumerate(string.ascii_uppercase):
            if mask & (1 << i):
                root = f"{letter}:\\"
                if ctypes.windll.kernel32.GetDriveTypeW(root) == 3:  # fixed disks only
                    roots.append(root)
        return roots
    return ["/"]


def _skip_dir(path: str, name: str, deep: bool) -> bool:
    if name in ALWAYS_SKIP or os.path.normcase(path) == os.path.normcase(str(_own_data())):
        return True
    if not deep and name in PACKAGE_DIRS:
        return True
    low = path.lower().replace("\\", "/").rstrip("/")
    if name.lower() in CACHE_DIRS or low.endswith(SKIP_SUFFIXES):
        return True
    if sys.platform == "darwin" and low in MAC_SKIP_PATHS:
        return True
    return os.name != "nt" and low in LINUX_SKIP_PATHS


def mac_login_items():
    """(file, command) of the programs macOS starts by itself."""
    import plistlib
    for d in (Path.home() / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")):
        try:
            files = sorted(d.glob("*.plist"))
        except OSError:
            continue
        for p in files:
            try:
                data = plistlib.loads(p.read_bytes())
                yield str(p), " ".join(map(str, data.get("ProgramArguments") or [data.get("Program", "")]))
            except Exception:  # unreadable or not a plist
                continue


def _own_data() -> Path:
    from . import config
    return config.data_dir()  # quarantine vault etc.: already isolated, never re-reported


# ---------------------------------------------------------------- startup persistence

SUSPICIOUS_START = re.compile(
    r"(?:\bnode(?:\.exe)?\b|\bpythonw?(?:\.exe)?\b|\bwscript\b|\bcscript\b|\bmshta\b|\bpowershell(?:\.exe)?\b.*"
    r"(?:-enc|-encodedcommand|-w(?:indowstyle)?\s+hidden|downloadstring|iex\b))", re.I)
RISKY_LOCATION = re.compile(r"\\appdata\\(?:local\\temp|roaming)\\|/tmp/|\\temp\\|\\\.vscode\\|/\.vscode/"
                            r"|\\users\\public\\|\.(?:js|vbs|jse|hta)\b", re.I)
SHELL_PROFILE_BAD = re.compile(r"(?:curl|wget)[^\n|]*\|\s*(?:ba)?sh\b|\bnode\s+(?:-e\b|\S*/\.\w)|base64\s+-d", re.I)


def _startup_finding(where: str, cmd: str) -> Finding | None:
    if not SUSPICIOUS_START.search(cmd):
        return None
    sev = "high" if RISKY_LOCATION.search(cmd) or re.search(r"-enc|hidden|downloadstring|\biex\b", cmd, re.I) \
        else "medium"
    return Finding("startup-item", sev, "Starts automatically and runs a script interpreter", where,
                   snippet=cmd[:200], location="startup")


# Asks the Task Scheduler directly and leaves out Windows' own tasks: schtasks.exe can need a minute for all of them.
TASK_QUERY = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
$service = New-Object -ComObject Schedule.Service
$service.Connect()
function Read-TaskFolder($folder) {
  foreach ($task in $folder.GetTasks(1)) {
    foreach ($action in $task.Definition.Actions) {
      if ($action.Type -eq 0) { ($task.Path + [char]9 + $action.Path + ' ' + $action.Arguments) -replace '[\r\n]+', ' ' }
    }
  }
  foreach ($sub in $folder.GetFolders(0)) { if ($sub.Path -ne '\Microsoft') { Read-TaskFolder $sub } }
}
Read-TaskFolder $service.GetFolder('\')
'END-OF-TASKS'
"""


def _run_windows(args, timeout) -> bytes:
    return subprocess.run(args, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout


def scheduled_tasks() -> list | None:
    """[(task, command)] without Windows' own tasks; None if Windows did not list them."""
    try:
        exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"System32\WindowsPowerShell\v1.0\powershell.exe")
        lines = _run_windows([exe, "-NoProfile", "-NonInteractive", "-Command", TASK_QUERY],
                             45).decode("utf-8", "replace").splitlines()
        if lines and lines[-1].strip() == "END-OF-TASKS":  # otherwise it broke off half-way
            return [tuple(ln.split("\t", 1)) for ln in lines[:-1] if "\t" in ln]
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        text = _run_windows(["schtasks", "/query", "/fo", "csv", "/v"], 120).decode("mbcs", "replace")
    except (OSError, subprocess.SubprocessError):
        return None
    rows = list(csv.reader(text.splitlines()))
    if len(rows) < 2:
        return None
    head = rows[0]
    i_name = head.index("TaskName") if "TaskName" in head else 1
    i_run = head.index("Task To Run") if "Task To Run" in head else 8
    return list(dict.fromkeys((r[i_name], r[i_run]) for r in rows[1:] if len(r) > max(i_name, i_run)
                              and r[i_name] != "TaskName" and not r[i_name].startswith("\\Microsoft\\")))


def check_startup() -> list[Finding]:
    out = []
    if os.name == "nt":
        import winreg
        keys = [(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce")]
        for hive, sub in keys:
            try:
                with winreg.OpenKey(hive, sub) as k:
                    i = 0
                    while True:
                        try:
                            name, value, _ = winreg.EnumValue(k, i)
                        except OSError:
                            break
                        i += 1
                        hive_name = "HKCU" if hive == winreg.HKEY_CURRENT_USER else "HKLM"
                        f = _startup_finding(f"Registry {hive_name}\\{sub}\\{name}", str(value))
                        if f:
                            out.append(f)
            except OSError:
                continue
        startup_dirs = [Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup",
                        Path(os.environ.get("PROGRAMDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\StartUp"]
        for d in startup_dirs:
            try:
                for p in d.iterdir():
                    if p.suffix.lower() in (".js", ".vbs", ".jse", ".bat", ".cmd", ".ps1", ".hta", ".py", ".pyw"):
                        try:
                            text = p.read_text(errors="replace")[:4000]
                        except OSError:
                            text = ""
                        f = _startup_finding(f"Startup folder: {p}", f"{p} {text}") or Finding(
                            "startup-item", "medium", "Script file in the Startup folder", str(p), location="startup")
                        out.append(f)
            except OSError:
                continue
        tasks = scheduled_tasks()
        if tasks is None:
            out.append(Finding("startup-unchecked", "medium", "Windows did not list the scheduled tasks: they were NOT "
                               "checked. Scan again later.", "Scheduled tasks", location="startup"))
        for name, command in tasks or ():
            f = _startup_finding(f"Scheduled task {name}", command)
            if f:
                out.append(f)
    else:
        home = Path.home()
        if sys.platform == "darwin":
            for where, command in mac_login_items():
                f = _startup_finding(where, command)
                if f:
                    out.append(f)
        for d in (home / ".config/autostart", Path("/etc/xdg/autostart"), home / ".config/systemd/user"):
            try:
                for p in d.iterdir():
                    try:
                        text = p.read_text(errors="replace")[:8000]
                    except OSError:
                        continue
                    for line in text.splitlines():
                        if line.startswith(("Exec=", "ExecStart=")):
                            f = _startup_finding(str(p), line.split("=", 1)[1])
                            if f:
                                out.append(f)
            except OSError:
                continue
        try:
            cron = subprocess.run(["crontab", "-l"], capture_output=True, text=True, timeout=10).stdout
            for line in cron.splitlines():
                if line.strip() and not line.startswith("#"):
                    f = _startup_finding("crontab", line)
                    if f:
                        out.append(f)
        except (OSError, subprocess.SubprocessError):
            pass
        for prof in (".bashrc", ".profile", ".bash_profile", ".zshrc", ".zprofile"):
            p = home / prof
            try:
                text = p.read_text(errors="replace")
            except OSError:
                continue
            m = SHELL_PROFILE_BAD.search(text)
            if m:
                out.append(Finding("startup-item", "high", "Shell start-up file downloads or runs hidden code",
                                   str(p), snippet=m.group(0)[:200], location="startup"))
    return out


def check_editor_settings() -> list[Finding]:
    out = []
    if os.name == "nt":
        base = Path(os.environ.get("APPDATA", ""))
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    for app in ("Code", "Code - Insiders", "Cursor", "VSCodium", "Windsurf"):
        p = base / app / "User" / "settings.json"
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if re.search(r'"task\.allowAutomaticTasks"\s*:\s*(true|"on")', text):
            out.append(Finding("vscode-allow-auto-tasks", "high",
                               f"{app}: automatic tasks are allowed for every folder you open", str(p)))
        if re.search(r'"security\.workspace\.trust\.enabled"\s*:\s*false', text):
            out.append(Finding("vscode-trust-off", "medium",
                               f"{app}: Workspace Trust is off, so untrusted folders can run tasks", str(p)))
    return out


# ---------------------------------------------------------------- the walk

STEPS = [("settings", "Editor settings", 1), ("startup", "Startup programs", 2), ("find", "Find files", 7),
         ("files", "Check files", 90)]
PROJECT_MARKS = {".git", "package.json", "manage.py", "pyproject.toml", "requirements.txt"}
BATCH = 250  # files handed to a worker at a time
CLOUD_ONLY = 0x400000 | 0x40000 | 0x1000  # opening such a file (OneDrive and others) would download it


@dataclass
class Found:
    """What the walk over the folders brings back."""
    folders: list = field(default_factory=list)  # (folder, only high-confidence rules, file names)
    repos: list = field(default_factory=list)
    files: int = 0
    cloud: int = 0
    errors: int = 0


def _never(path: str, name: str, parent: str) -> bool:
    """Skipped even when everything is scanned: our own quarantine, git's packed data (read through git
    instead), and Linux folders that are not files on a disk."""
    if os.path.normcase(path) == os.path.normcase(str(_own_data())):
        return True
    if name == "objects" and parent.endswith(".git"):
        return True
    return os.name != "nt" and path in ("/proc", "/sys", "/dev", "/run")


def _walk(roots, everything, progress, stop) -> Found:
    """List the files to read. ``everything``: every folder; otherwise projects and code only."""
    out, later = Found(), []  # later: installed programs, after the user's own files
    # (folder, inside a project, inside an installed program, package or cache)
    stack = [(str(r), False, False) for r in roots]
    while stack and not stop():
        current, project, installed = stack.pop()
        try:
            with os.scandir(current) as it:
                entries = list(it)
        except OSError:
            out.errors += 1
            continue
        names = {e.name for e in entries}
        if ".git" in names:
            out.repos.append(current)
        project = project or not names.isdisjoint(PROJECT_MARKS)
        installed = installed or bool(remediate.third_party_reason(os.path.join(current, "x")))
        files = []
        for e in entries:
            try:
                if e.is_dir(follow_symlinks=False):
                    if (e.is_junction() if hasattr(e, "is_junction") else False) or _never(e.path, e.name, current):
                        continue  # a junction leads to a folder that is scanned at its real place
                    skip = _skip_dir(e.path, e.name, False)
                    if everything or not skip:
                        stack.append((e.path, project, installed or (skip and e.name != ".git")))
                elif e.is_file(follow_symlinks=False):
                    low = e.name.lower()
                    if low.endswith(TEXT_ONLY_EXT) or (not everything and low.endswith(BINARY_EXT)):
                        continue
                    if os.name == "nt" and e.stat(follow_symlinks=False).st_file_attributes & CLOUD_ONLY:
                        out.cloud += 1
                        continue
                    files.append(e.name)
            except OSError:
                out.errors += 1
        if files:
            (later if installed else out.folders).append((current, installed or not project, files))
            out.files += len(files)
        progress.step("find", out.files, detail=current)
    out.folders += later
    return out


def _batches(folders):
    batch, size = [], 0
    for folder, strict, names in folders:
        for start in range(0, len(names), BATCH):
            part = names[start:start + BATCH]
            batch.append((folder, strict, part))
            size += len(part)
            if size >= BATCH:
                yield batch,
                batch, size = [], 0
    if batch:
        yield batch,


def _read(path: str):
    """The text of a file; only its beginning if it is not text; None if it is too large."""
    with open(path, "rb") as fh:
        head = fh.read(8000)
        if b"\0" in head:
            return head
        rest = fh.read(MAX_FILE + 1 - len(head))
    return None if len(head) + len(rest) > MAX_FILE else head + rest


def scan_batch(batch, extra_iocs=()):
    """Runs in a worker process: (files read, files that could not be opened, findings)."""
    read, errors, findings = 0, 0, []
    for folder, strict, names in batch:
        for name in names:
            path = os.path.join(folder, name)
            try:
                found = scanner.scan_content(path, _read(path), extra_iocs, known_only=strict)
                read += 1
            except OSError:
                errors += 1
                continue
            findings += [f for f in found if f.rule in HIGH_CONFIDENCE_RULES] if strict and found else found
    return read, errors, findings


def run(roots=None, deep=False, progress=QUIET, cancel: threading.Event | None = None, extra_iocs=()) -> FullScanResult:
    """``deep``: every file in every folder. Otherwise only projects and code."""
    res = FullScanResult()
    report = scanner.ScanReport()
    stop = cancel.is_set if cancel is not None else lambda: False
    iocs = tuple(extra_iocs)
    progress.step("settings")
    report.add(check_editor_settings())
    progress.step("startup")
    report.add(check_startup())
    progress.found(len(report.findings))
    progress.step("find")
    listed = _walk(roots or default_roots(), deep, progress, stop)
    res.errors, res.cloud = listed.errors, listed.cloud
    res.repos = listed.repos
    with workers.Pool() as pool:
        large = listed.files >= workers.MIN_FILES
        progress.step("files", 0, listed.files)
        tried = 0
        for (batch, *_), result, error in pool.run(scan_batch, ((*b, iocs) for b in _batches(listed.folders)), large, stop):
            size = sum(len(names) for _, _, names in batch)
            tried += size
            if error:
                res.errors += size
            else:
                res.files += result[0]
                res.errors += result[1]
                if result[2]:
                    report.add(result[2])
                    progress.found(len(report.findings))
            progress.step("files", tried, listed.files, batch[-1][0])
    res.cancelled = stop()
    res.findings = sorted(report.findings, key=lambda f: (-RANK.get(f.severity, 0), f.path))
    return res


def project_root(path: str) -> str:
    """Nearest parent git repository, else nearest project folder, else the file's own folder.
    Remediation runs inside that root so imports of a removed file get fixed across the project."""
    parents = list(Path(path).parents)
    for markers in ((".git",), ("package.json", "pyproject.toml", "manage.py", "requirements.txt")):
        for cand in parents:
            if cand == Path(cand.anchor):
                break
            if any((cand / m).exists() for m in markers):
                return str(cand)
    # No project markers: use the folder that holds any dot-folder (.vscode, .github/workflows, ...),
    # so the file keeps the relative path the rules recognise.
    parents = list(Path(path).parents)
    for i, cand in enumerate(parents[:3]):  # .vscode/x, .github/workflows/x
        if cand.name.startswith("."):
            return str(parents[i + 1])
    return str(parents[0])


def act_on(findings, action: str, progress=QUIET):
    """Run a remediation action on full-scan findings (absolute paths), grouped by project."""
    groups: dict[str, list[str]] = {}
    for f in findings:
        if f.location:  # remote-branch or startup items: nothing on disk to change
            continue
        root = project_root(f.path)
        groups.setdefault(root, []).append(os.path.relpath(f.path, root))
    results = []
    for i, (root, rels) in enumerate(groups.items()):
        progress.item(i, len(groups), root)
        results.append((root, remediate.act(root, rels, action, reason=f"full scan: {action}", progress=progress)))
    return results
