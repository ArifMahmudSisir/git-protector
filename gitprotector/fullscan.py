"""Full computer scan: every drive, every git repository, and the places malware uses to start itself.

Quick mode reads project and source files but skips installed-package folders (node_modules,
virtualenvs, site-packages), which hold huge amounts of minified third-party code. Deep mode reads
those too. Both modes:
  * check every git repository found, including remote branches (an infected GitHub branch is
    reported even when the files on disk are clean),
  * check VS Code / Cursor user settings for automatic tasks,
  * check startup persistence: Windows Run keys, Startup folders and scheduled tasks; Linux
    autostart entries, crontab, systemd user units and shell profiles.
Findings carry absolute paths. Startup items have location "startup" and are reported only.
"""

from __future__ import annotations

import os
import re
import string
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path

from . import gitutil, scanner
from . import remediate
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
        try:
            csv = subprocess.run(["schtasks", "/query", "/fo", "csv", "/v"], capture_output=True, timeout=60,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
            text = csv.decode("mbcs" if hasattr(sys, "getwindowsversion") else "utf-8", "replace")
            import csv as csvmod
            rows = list(csvmod.reader(text.splitlines()))
            if rows:
                head = rows[0]
                i_name = head.index("TaskName") if "TaskName" in head else 1
                i_run = head.index("Task To Run") if "Task To Run" in head else 8
                seen = set()
                for r in rows[1:]:
                    if len(r) > max(i_name, i_run) and r[i_name] != "TaskName" and r[i_name] not in seen:
                        seen.add(r[i_name])
                        if r[i_name].startswith("\\Microsoft\\"):
                            continue
                        f = _startup_finding(f"Scheduled task {r[i_name]}", r[i_run])
                        if f:
                            out.append(f)
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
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

def run(roots=None, deep=False, progress=None, cancel: threading.Event | None = None, extra_iocs=()) -> FullScanResult:
    """progress(files_scanned, current_dir, findings_so_far) is called now and then."""
    res = FullScanResult()
    report = scanner.ScanReport()
    report.add(check_editor_settings())
    report.add(check_startup())
    stack = [str(r) for r in (roots or default_roots())]
    projects: set[str] = set()
    last = 0
    while stack:
        if cancel is not None and cancel.is_set():
            res.cancelled = True
            break
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            res.errors += 1
            continue
        if any(e.name == ".git" for e in entries):
            res.repos.append(current)
        if any(e.name in (".git", "package.json", "manage.py", "pyproject.toml", "requirements.txt") for e in entries):
            projects.add(os.path.normcase(current))
        cur = Path(os.path.normcase(current))
        in_project = any(str(p) in projects for p in (cur, *cur.parents))
        in_package = bool(remediate.third_party_reason(os.path.join(current, "x")))
        for e in entries:
            try:
                if e.is_dir(follow_symlinks=False):
                    if not _skip_dir(e.path, e.name, deep):
                        stack.append(e.path)
                    continue
                if not e.is_file(follow_symlinks=False) or e.name.lower().endswith(BINARY_EXT + TEXT_ONLY_EXT):
                    continue
                size = e.stat(follow_symlinks=False).st_size
                data = None
                if size <= MAX_FILE:
                    with open(e.path, "rb") as fh:
                        data = fh.read()
                res.files += 1
                found = scanner.scan_content(e.path, data, extra_iocs)
                if found and (in_package or not in_project):
                    found = [f for f in found if f.rule in HIGH_CONFIDENCE_RULES]
                if found:
                    report.add(found)
            except OSError:
                res.errors += 1
        if progress and res.files - last >= 400:
            last = res.files
            progress(res.files, current, len(report.findings))
    # Infected remote branches (e.g. GitHub) in every repository found.
    for i, repo in enumerate(res.repos):
        if cancel is not None and cancel.is_set():
            res.cancelled = True
            break
        if progress:
            progress(res.files, f"checking git repository {i + 1}/{len(res.repos)}: {repo}", len(report.findings))
        try:
            rep = scanner.scan_repo(repo, extra_iocs)
        except Exception:
            res.errors += 1
            continue
        for f in rep.findings:
            if f.location or f.rule in scanner.PATH_ONLY_IN_GIT:  # disk files were already read above
                f.path = str(Path(repo) / f.path)
                report.add([f])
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


def act_on(findings, action: str):
    """Run a remediation action on full-scan findings (absolute paths), grouped by project."""
    from . import remediate
    groups: dict[str, list[str]] = {}
    for f in findings:
        if f.location:  # remote-branch or startup items: nothing on disk to change
            continue
        root = project_root(f.path)
        groups.setdefault(root, []).append(os.path.relpath(f.path, root))
    results = []
    for root, rels in groups.items():
        results.append((root, remediate.act(root, rels, action, reason=f"full scan: {action}")))
    return results
