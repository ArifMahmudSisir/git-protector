"""Global git hooks: install/remove them and handle what git sends them.

Installation points the user's global ``core.hooksPath`` at our hooks folder. Each hook
runs our scanner and then the hook that would have run without us (the previous global
hooks folder, or the repository's own ``.git/hooks``), so existing hooks keep working.

* ``pre-push``: scans the commits being pushed; a non-zero exit stops the push.
* ``reference-transaction``: in the "prepared" state of fetch/pull/clone it scans the
  commits that are about to land in ``refs/remotes`` (and in branches/tags when git says
  the update comes from pull/fetch/clone); a non-zero exit makes git refuse the update.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import time
from pathlib import Path

from . import __version__, config, gitutil, trust
from .rules import plain, plain_line
from .scanner import ScanReport, scan_new, scan_tree

HOOK_NAMES = ("pre-push", "reference-transaction")
MARKER = "# Managed by Git Protector"


# ---------------------------------------------------------------- install

def scanner_command() -> list[str]:
    """Command line that runs this program's CLI (console build, so hooks can print)."""
    if getattr(sys, "frozen", False):
        exe = Path(sys.executable)
        name = "gitprotector-cli.exe" if os.name == "nt" else "gitprotector-cli"
        for cli in (exe.parent / "scanner" / name, exe.with_name(name),
                    exe.parent.parent / "Resources" / "scanner" / name):
            if cli.exists():
                return [str(cli)]
        return [str(exe)]
    python = Path(sys.executable)
    if python.name.lower() == "pythonw.exe":
        python = python.with_name("python.exe")
    # "-I" and a full path: with "-m", Python would load modules from the repository the hook runs in.
    return [str(python), "-I", str(Path(__file__).resolve().with_name("__main__.py"))]


def _q(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


def _posix(path) -> str:
    return str(path).replace("\\", "/")


def _script(name: str, prev_hooks: str | None) -> str:
    cmd = scanner_command()
    exe = _posix(cmd[0])
    call = " ".join(_q(_posix(c)) for c in cmd)
    head = f"""#!/bin/sh
{MARKER}. Reinstall from the app to update this file.
gp_scan() {{ {call} "$@"; }}
gp_missing() {{
  echo "git-protector: scanner not found at {exe}; NOT scanned. Reopen Git Protector to repair." >&2
}}
# The hook that would run without Git Protector -> $gp_next (empty if none).
gp_find_next() {{
  gp_dir={_q(_posix(prev_hooks)) if prev_hooks else '""'}
  if [ -z "$gp_dir" ]; then
    if [ -n "$GIT_DIR" ] && [ -d "$GIT_DIR/hooks" ]; then gp_dir="$GIT_DIR/hooks"
    elif [ -d .git/hooks ]; then gp_dir=.git/hooks
    else gp_dir="$(git rev-parse --git-common-dir 2>/dev/null)/hooks"; fi
  fi
  gp_next=""
  if [ -f "$gp_dir/$1" ] && [ -x "$gp_dir/$1" ]; then gp_next="$gp_dir/$1"; fi
}}
gp_read() {{  # read stdin with shell builtins only (no extra process: fast on Windows)
  gp_input=""
  while IFS= read -r gp_l || [ -n "$gp_l" ]; do gp_input="$gp_input$gp_l
"; done
}}
gp_chain() {{
  [ -n "$gp_next" ] || exit 0
  printf '%s' "$gp_input" | "$gp_next" "$@"
  exit $?
}}
"""
    if name == "pre-push":
        body = f"""gp_find_next pre-push
gp_read
if [ -f {_q(exe)} ]; then
  printf '%s' "$gp_input" | gp_scan hook pre-push "$@" || exit 1
else
  gp_missing
fi
gp_chain "$@"
"""
    else:
        body = f"""gp_find_next reference-transaction
if [ "$1" != prepared ]; then
  [ -n "$gp_next" ] || exit 0
  exec "$gp_next" "$@"
fi
gp_read
gp_check=0
case "$gp_input" in *" refs/remotes/"*) gp_check=1 ;; esac
case "$GIT_REFLOG_ACTION" in
  pull*|fetch*|clone*) case "$gp_input" in *" refs/heads/"*|*" refs/tags/"*) gp_check=1 ;; esac ;;
esac
if [ "$gp_check" = 1 ]; then
  if [ -f {_q(exe)} ]; then
    printf '%s' "$gp_input" | gp_scan hook reference-transaction "$@" || exit 1
  else
    gp_missing
  fi
fi
gp_chain "$@"
"""
    return head + body


def unsafe_prev(path) -> bool:
    """A hooks folder inside Temp: any program could recreate it and run code on every push."""
    if not path:
        return False
    temp = os.path.normcase(os.path.realpath(tempfile.gettempdir()))
    return os.path.normcase(os.path.realpath(path)).startswith(temp + os.sep)


def _record() -> dict:
    """{hook name: sha256} of the scripts as we last wrote them."""
    try:
        data = json.loads((config.data_dir() / "hooks.json").read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _digest(name: str) -> str:
    try:
        return hashlib.sha256((config.hooks_dir() / name).read_bytes()).hexdigest()
    except OSError:
        return ""


def altered() -> list[str]:
    """Hook scripts that are no longer what we wrote."""
    return [name for name, digest in _record().items() if name in HOOK_NAMES and _digest(name) != digest]


def _other_scanner(text: str) -> bool:
    """True if the script uses a scanner that still exists and is not this program."""
    m = re.search(r"if \[ -f '([^']+)' \]", text)
    return bool(m) and Path(m.group(1)).exists() and m.group(1) != _posix(scanner_command()[0])


def write_scripts(prev_hooks: str | None = None, force=False) -> Path:
    folder = config.hooks_dir()
    folder.mkdir(parents=True, exist_ok=True)
    changed = altered()
    if changed:
        from . import selfcheck
        selfcheck.report([f"The git hook script '{n}' was changed by something else. It has been repaired."
                          for n in changed])
    if prev_hooks is None:
        prev_hooks = config.load().get("prev_hooks_path")
    if unsafe_prev(prev_hooks):
        prev_hooks = None
    record = {}
    for name in HOOK_NAMES:
        path = folder / name
        data = _script(name, prev_hooks).encode("utf-8")
        old = path.read_bytes() if path.exists() else b""
        # Running from source must not take over from the installed app.
        if not force and not changed and not getattr(sys, "frozen", False) and _other_scanner(old.decode("utf-8", "replace")):
            return folder
        if old != data:
            path.write_bytes(data)
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        record[name] = hashlib.sha256(data).hexdigest()
    if record != _record():
        (config.data_dir() / "hooks.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    return folder


def _same(a, b) -> bool:
    if not a or not b:
        return False
    return os.path.normcase(os.path.abspath(os.path.expanduser(a))) == os.path.normcase(os.path.abspath(b))


def install() -> str:
    cfg = config.load()
    ours = config.hooks_dir()
    current = gitutil.global_get("core.hooksPath")
    if current and not _same(current, ours):
        cfg["prev_hooks_path"] = os.path.expanduser(current)
    elif not current:
        cfg["prev_hooks_path"] = None
    if unsafe_prev(cfg["prev_hooks_path"]):
        cfg["prev_hooks_path"] = None
    cfg["protection_on"] = True
    config.save(cfg)
    write_scripts(cfg["prev_hooks_path"], force=True)
    gitutil.run(["config", "--global", "core.hooksPath", _posix(ours)])
    config.append_event({"type": "protection_on", "message": "Protection turned on"})
    return _posix(ours)


def uninstall() -> None:
    cfg = config.load()
    current = gitutil.global_get("core.hooksPath")
    if current and _same(current, config.hooks_dir()):
        prev = cfg.get("prev_hooks_path")
        if prev and not unsafe_prev(prev):
            gitutil.run(["config", "--global", "core.hooksPath", _posix(prev)])
        else:
            gitutil.run(["config", "--global", "--unset", "core.hooksPath"], check=False)
    cfg["prev_hooks_path"] = None
    cfg["protection_on"] = False
    config.save(cfg)
    config.append_event({"type": "protection_off", "message": "Protection turned off"})


def status() -> dict:
    ours = config.hooks_dir()
    current = gitutil.global_get("core.hooksPath")
    active = _same(current, ours)
    scripts = all((ours / n).exists() for n in HOOK_NAMES)
    exe_ok = Path(scanner_command()[0]).exists()
    # Repair scripts silently if the program moved (e.g. new install location).
    if active and scripts:
        text = (ours / "pre-push").read_text(encoding="utf-8", errors="replace")
        if _posix(scanner_command()[0]) not in text:
            write_scripts()
    return {"active": active and scripts and exe_ok, "hooks_path": current, "ours": _posix(ours),
            "scripts": scripts, "scanner": exe_ok}


def repo_override(repo) -> str | None:
    """A repo-level core.hooksPath (e.g. husky) makes git skip our global hooks there."""
    return gitutil.run(["config", "--local", "--get", "core.hooksPath"], cwd=repo, check=False).stdout.strip() or None


# ---------------------------------------------------------------- reporting

def _err(text: str = "") -> None:
    text = plain(text)
    try:
        sys.stderr.write(text + "\n")
    except UnicodeEncodeError:
        sys.stderr.write(text.encode("ascii", "replace").decode() + "\n")
    sys.stderr.flush()


def _print_findings(findings, limit=15) -> None:
    for f in findings[:limit]:
        where = plain_line(f.path) + (f":{f.line}" if f.line else "")
        commit = f" (commit {f.commit[:8]})" if f.commit else ""
        _err(f"  [{f.severity.upper()}] {where}{commit}")
        _err(f"      {plain_line(f.title)}")
        if f.snippet:
            _err(f"      > {plain_line(f.snippet[:140])}")
    if len(findings) > limit:
        _err(f"  ... and {len(findings) - limit} more (see Activity in Git Protector)")


def _warn_trusted(findings) -> None:
    """Files marked as false alarms do not block, but are named every time."""
    trusted = [f for f in findings if f.trusted]
    if trusted:
        files = len({f.path for f in trusted})
        _err(f"git-protector: WARNING, {files} file(s) you marked as a false alarm are in this update. "
             "Please check them again:")
        _print_findings(trusted, limit=50)
        _err("  To stop trusting one: gitprotector trust list, then gitprotector trust remove ID")


def _repo_root() -> str:
    top = gitutil.run(["rev-parse", "--show-toplevel"], check=False).stdout.strip()
    if top:
        return top
    return os.path.abspath(gitutil.run(["rev-parse", "--git-dir"], check=False).stdout.strip() or ".")


def _lines(stdin_text: str):
    for line in stdin_text.split("\n"):  # names may hold unusual spaces and line ends; git separates by these two only
        parts = line.rstrip("\r").split(" ")
        if len(parts) >= 3:
            yield parts


# ---------------------------------------------------------------- handlers

KNOWN = ["--branches", "--remotes", "--tags"]  # refs whose commits were checked when they arrived


def _peel(repo, shas) -> dict:
    """{id: (id of what a tag points to, its type)}"""
    out = gitutil.run(["cat-file", "--batch-check"], cwd=repo, input="".join(f"{s}^{{}}\n" for s in shas)).stdout
    kinds = {}
    for sha, line in zip(shas, out.splitlines()):
        parts = line.split()
        if len(parts) != 3:
            raise gitutil.GitError(f"object {sha[:12]} cannot be read")
        kinds[sha] = (parts[0], parts[1])
    if len(kinds) != len(shas):
        raise gitutil.GitError("git did not describe every object")
    return kinds


def _scan_objects(repo, shas, exclude, extra_iocs) -> ScanReport:
    """Commits, and tags that point straight to a folder. (A tag on a single file cannot be checked out.)"""
    kinds = list(dict.fromkeys(_peel(repo, shas).values()))
    commits = [s for s, kind in kinds if kind == "commit"]
    report = scan_new(repo, commits, exclude, extra_iocs)
    for tree in (s for s, kind in kinds if kind == "tree"):
        report.merge(scan_tree(repo, tree, extra_iocs=extra_iocs))
    if report.truncated:
        _err("git-protector: this is a very large update. The newest files were checked, but not all older commits.")
    return report


def _passed(repo, updates, cfg, remember=False) -> bool:
    """Git can announce the same update twice in a row (once more for its packed list of refs). True if exactly this
    one, under the same settings, passed in the last minutes. Ids stand for content, so nothing can have changed."""
    key = hashlib.sha256(json.dumps([__version__, repo, sorted(updates), cfg["block_severity"], cfg["extra_iocs"],
                                     cfg["block_forced_updates"], trust.digest()]).encode()).hexdigest()
    path = config.data_dir() / "last-passed"
    try:
        if remember:
            path.write_text(key, encoding="ascii")
            return True
        return time.time() - path.stat().st_mtime < 600 and path.read_text(encoding="ascii") == key
    except (OSError, ValueError):
        return False


def _unseen(repo, updates) -> list:
    """New ids that no branch or tag holds yet, the main branches first."""
    shas = list(dict.fromkeys(new for _, new, ref in sorted(
        updates, key=lambda u: not u[2].endswith(("/main", "/master", "/develop")))))
    if not gitutil.out(["for-each-ref", "--count=1", "refs/heads", "refs/remotes", "refs/tags"], cwd=repo):
        return shas  # a clone
    kinds = _peel(repo, shas)
    commits = [s for s, kind in kinds.values() if kind == "commit"]
    fresh = set(gitutil.run(["rev-list", "--stdin", "--not", *KNOWN], cwd=repo,
                            input="".join(f"{s}\n" for s in commits)).stdout.split()) if commits else set()
    return [s for s in shas if kinds[s][1] != "commit" or kinds[s][0] in fresh]

def handle_pre_push(args, stdin_text: str) -> int:
    cfg = config.load()
    remote = args[0] if args else ""
    url = args[1] if len(args) > 1 else remote
    repo = _repo_root()
    report = ScanReport()
    forced, pushed = [], []
    for parts in _lines(stdin_text):
        if len(parts) < 4:
            continue
        local_ref, local_sha, remote_ref, remote_sha = parts[:4]
        if gitutil.is_zero(local_sha):
            continue  # branch deletion
        pushed.append((remote_ref, local_sha))
        if not gitutil.is_zero(remote_sha) and gitutil.has_commit(remote_sha):
            exclude = [remote_sha]
            if not gitutil.is_ancestor(remote_sha, local_sha):
                forced.append(remote_ref)
        else:
            exclude = [f"--remotes={remote}"] if remote and remote != url else ["--remotes"]
        report.merge(_scan_objects(repo, [local_sha], exclude, cfg["extra_iocs"]))
    if not pushed:
        return 0
    blocking = [f for f in report.at_least(cfg["block_severity"]) if not f.trusted]
    _warn_trusted(report.findings)
    event = {"repo": repo, "remote": url, "refs": [r for r, _ in pushed],
             "sha": pushed[0][1][:12], "findings": [f.to_dict() for f in report.findings[:50]],
             "forced": forced}
    if blocking:
        if os.environ.get("GITPROTECTOR_ALLOW") == "1":
            _err(f"git-protector: WARNING, pushing {len(blocking)} flagged file(s) because GITPROTECTOR_ALLOW=1")
            _print_findings(blocking)
            config.append_event({"type": "push_allowed", "message": "Flagged push allowed by user override", **event})
            return 0
        _err("")
        _err(f"git-protector: PUSH BLOCKED. Possible malware in what you are pushing to {url}:")
        _print_findings(blocking)
        _err("")
        _err("  Nothing was sent. Remove these files from your commits, then push again.")
        _err("  Checked a file by hand and it is a false alarm? Mark it in the app, or: gitprotector trust add FILE")
        _err("  (it then only gives a warning, until the file changes).")
        _err("  To allow just this one push: set GITPROTECTOR_ALLOW=1.")
        _err("")
        config.append_event({"type": "push_blocked", "message": f"Blocked push to {url}", **event})
        return 1
    if report.findings:
        others = [f for f in report.findings if not f.trusted]
        if others:
            _err(f"git-protector: pushing with {len(others)} lower-severity warning(s):")
            _print_findings(others, limit=5)
        config.append_event({"type": "push_warning", "message": f"Push to {url} had warnings", **event})
    return 0


def _reflog_from_remote() -> bool:
    action = os.environ.get("GIT_REFLOG_ACTION", "")
    return action.startswith(("pull", "fetch", "clone"))


def handle_reference_transaction(args, stdin_text: str) -> int:
    if not args or args[0] != "prepared":
        return 0
    cfg = config.load()
    from_remote = _reflog_from_remote()
    updates = []
    for old, new, ref in (p[:3] for p in _lines(stdin_text)):
        # "ref:refs/..." (git 2.46+): the name becomes a pointer to another ref. It brings no commit itself; the ref
        # it points to has its own line if it changes.
        if gitutil.is_zero(new) or new.startswith("ref:"):
            continue
        if ref.startswith("refs/remotes/") or (from_remote and ref.startswith(("refs/heads/", "refs/tags/"))):
            updates.append((old, new, ref))
    if not updates:
        return 0
    repo = _repo_root()
    # Commits some ref already holds were checked when they arrived (or were made here),
    # e.g. the remote-tracking update right after a push.
    news = _unseen(repo, updates)
    if not news or _passed(repo, updates, cfg):
        return 0
    report = _scan_objects(repo, news, KNOWN, cfg["extra_iocs"])
    forced = [ref for old, new, ref in updates
              if ref.startswith("refs/remotes/") and not gitutil.is_zero(old)
              and gitutil.has_commit(old) and not gitutil.is_ancestor(old, new)]
    from .rules import WARN_ONLY_RULES
    blocking = [f for f in report.at_least(cfg["block_severity"]) if f.rule not in WARN_ONLY_RULES and not f.trusted]
    _warn_trusted(report.findings)
    block = bool(blocking) or (bool(forced) and cfg["block_forced_updates"])
    event = {"repo": repo, "refs": [u[2] for u in updates], "sha": news[0][:12],
             "findings": [f.to_dict() for f in report.findings[:50]], "forced": forced}
    if block:
        _err("")
        if blocking:
            _err("git-protector: INCOMING UPDATE BLOCKED. The remote contains possible malware:")
            _print_findings(blocking)
        else:
            _err("git-protector: INCOMING UPDATE BLOCKED. The remote history was rewritten (force-push).")
        if forced:
            _err("")
            _err(f"  History was rewritten on the remote ({', '.join(forced)}).")
            _err("  Someone may be pushing with your stolen GitHub login or token.")
        _err("")
        _err("  Your local branches were NOT changed. Do not open or deploy the remote version.")
        _err("  Secure the account (password, 2FA, revoke tokens/SSH keys), then restore the remote.")
        _err("")
        if not config.seen_recently("fetch_blocked", repo, event["sha"]):  # watcher retries: log once a day
            config.append_event({"type": "fetch_blocked", "message": "Blocked malicious incoming update", **event})
        return 1
    if forced:
        _err(f"git-protector: WARNING, remote history was rewritten (force-push): {', '.join(forced)}")
        config.append_event({"type": "forced_update", "message": "Remote history was rewritten", **event})
    if report.findings:
        others = [f for f in report.findings if not f.trusted]
        if others:
            _err(f"git-protector: incoming commits have {len(others)} lower-severity warning(s):")
            _print_findings(others, limit=5)
        config.append_event({"type": "fetch_warning", "message": "Incoming update had warnings", **event})
    _passed(repo, updates, cfg, remember=True)
    return 0


def run_hook(name: str, args, stdin_text: str) -> int:
    try:
        if name == "pre-push":
            return handle_pre_push(args, stdin_text)
        if name == "reference-transaction":
            return handle_reference_transaction(args, stdin_text)
    except Exception as exc:
        # Letting it through would mean that breaking the scan is all an attacker needs to do.
        allow = os.environ.get("GITPROTECTOR_ALLOW") == "1"
        _err(f"git-protector: {COULD_NOT_CHECK} ({type(exc).__name__}: {exc}).")
        _err("  Allowed because GITPROTECTOR_ALLOW=1." if allow else
             "  Stopped to be safe. If you trust it, set GITPROTECTOR_ALLOW=1 for this one command.")
        config.append_event({"type": "error", "message": f"{name}: {COULD_NOT_CHECK}: {exc}"
                             + (" (allowed by user override)" if allow else "")})
        return 0 if allow else 1
    return 0


COULD_NOT_CHECK = "this could not be checked"


def severity_label(sev: str) -> str:
    return {"critical": "Critical only", "high": "High and critical", "medium": "Medium and above"}.get(sev, sev)

