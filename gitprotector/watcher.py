"""Remote watch: fetch watched repositories so a malicious force-push is caught early.

The fetch runs with ``-c core.hooksPath=<our hooks>``, so the incoming-update check runs
even in repositories that set their own hooks folder, and even if global protection is off.
The hook itself records blocked updates in the activity log.
"""

from __future__ import annotations

import os
import time

from . import config, gitutil, hooks


def _env() -> dict:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"  # never hang on a password prompt
    env["GCM_INTERACTIVE"] = "never"
    if not env.get("GIT_SSH_COMMAND") and not env.get("GIT_SSH"):
        env["GIT_SSH_COMMAND"] = "ssh -o BatchMode=yes"
    return env


def describe(repo: str) -> dict:
    info = {"path": repo, "remote": "", "branch": "", "override": None, "ok": gitutil.is_repo(repo)}
    if info["ok"]:
        info["remote"] = gitutil.run(["config", "--get", "remote.origin.url"], cwd=repo, check=False).stdout.strip()
        info["branch"] = gitutil.run(["branch", "--show-current"], cwd=repo, check=False).stdout.strip()
        info["override"] = hooks.repo_override(repo)
    return info


def check_repo(repo: str) -> dict:
    """Fetch all remotes of ``repo``; returns {"status": ok|blocked|error|missing, "message": str}."""
    stamp = time.strftime("%H:%M:%S")
    if not os.path.isdir(repo) or not gitutil.is_repo(repo):
        return {"status": "missing", "message": "Folder is not a git repository", "time": stamp}
    hooks_dir = hooks.write_scripts().as_posix()
    try:
        proc = gitutil.run(["-c", f"core.hooksPath={hooks_dir}", "fetch", "--all", "--prune", "--quiet"],
                           cwd=repo, check=False, env=_env(), timeout=300)
    except Exception as exc:  # timeout, git missing
        return {"status": "error", "message": str(exc)[:200], "time": stamp}
    err = proc.stderr.strip()
    if proc.returncode == 0:
        msg = "History rewritten on remote (force-push)" if "force-push" in err else "Remote checked: nothing malicious incoming"
        return {"status": "warning" if "git-protector: WARNING" in err else "ok", "message": msg, "time": stamp}
    if hooks.COULD_NOT_CHECK in err:
        return {"status": "error", "message": "An update could not be checked, so it was not accepted", "time": stamp}
    if "git-protector" in err:
        return {"status": "blocked", "message": "Malicious update blocked", "time": stamp}
    last = err.splitlines()[-1] if err else f"git fetch exited {proc.returncode}"
    return {"status": "error", "message": last[:200], "time": stamp}


def watch_forever(interval_min=None, once=False, report=print) -> None:
    while True:
        cfg = config.load()
        for repo in cfg["watch_repos"]:
            result = check_repo(repo)
            report(f"[{result['time']}] {result['status']:8} {repo}: {result['message']}")
        if once:
            return
        time.sleep(max(1, int(interval_min or cfg["watch_interval_min"])) * 60)


def scan_local(repo: str) -> dict | None:
    """Deep-scan what is already on disk (checked-out commit and remote branches).

    Returns a status dict when something high or critical is found, else None.
    """
    from . import scanner
    try:
        report = scanner.scan_repo(repo, config.load()["extra_iocs"])
    except Exception as exc:
        return {"status": "error", "message": f"Your files could not be checked: {exc}"[:200],
                "time": time.strftime("%H:%M:%S")}
    from .rules import WARN_ONLY_RULES
    bad = [f for f in report.at_least("high") if f.rule not in WARN_ONLY_RULES]
    if not bad:
        return None
    local = [f for f in bad if not f.location]
    remote = sorted({f.location.split(":", 1)[1] for f in bad if f.location.startswith("remote:")})
    if not local and not remote:  # only in the last commit: already removed from disk
        return {"status": "warning", "message": "Files cleaned; commit the change to remove them from git",
                "time": time.strftime("%H:%M:%S")}
    findings = [f.to_dict() for f in report.findings[:60]]
    stamp = time.strftime("%H:%M:%S")
    if local:
        config.append_event({"type": "local_malware", "repo": repo, "message": "Malware in your project files",
                             "findings": findings, "remote_branches": remote})
        return {"status": "blocked", "message": f"Malware in your files ({len(local)} finding(s))", "time": stamp}
    config.append_event({"type": "remote_malware", "repo": repo, "remote_branches": remote, "findings": findings,
                         "message": f"Malware only on the remote ({', '.join(remote)}); your files are clean"})
    return {"status": "blocked", "message": f"Malware on {', '.join(remote)} only; your files are clean",
            "time": stamp}
