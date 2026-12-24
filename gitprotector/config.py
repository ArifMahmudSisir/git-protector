"""Settings, data folder and the activity log shared by the app, the hooks and the watcher."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

DEFAULTS = {
    # Lowest severity that blocks a push or an incoming update: "critical", "high" or "medium".
    "block_severity": "high",
    # Also refuse remote history rewrites (force-pushes) that contain no detected malware.
    "block_forced_updates": False,
    "watch_repos": [],
    "watch_interval_min": 10,
    "start_minimized": False,
    "autostart_offered": False,  # start-at-login is turned on once, on the first run
    # The global core.hooksPath that was set before we installed, so we can chain to and restore it.
    "prev_hooks_path": None,
    "update_check": True,  # look for a new version and ask
    "update_later": 0,  # "Later" was chosen: do not ask again before this time
    # True between "turn on" and "turn off": lets us notice when something else turned it off.
    "protection_on": False,
    # Extra strings (addresses, domains, file names) that always count as critical.
    "extra_iocs": [],
}


def data_dir() -> Path:
    override = os.environ.get("GITPROTECTOR_HOME")
    if override:
        base = Path(override)
    elif os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "GitProtector"
    else:
        xdg = os.environ.get("XDG_DATA_HOME")
        base = Path(xdg) / "gitprotector" if xdg else Path.home() / ".local" / "share" / "gitprotector"
    base.mkdir(parents=True, exist_ok=True)
    return base


def config_path() -> Path:
    return data_dir() / "config.json"


def events_path() -> Path:
    return data_dir() / "events.jsonl"


def hooks_dir() -> Path:
    return data_dir() / "hooks"


def load() -> dict:
    cfg = dict(DEFAULTS)
    try:
        with open(config_path(), encoding="utf-8") as fh:
            stored = json.load(fh)
        if isinstance(stored, dict):
            cfg.update({k: v for k, v in stored.items() if k in DEFAULTS})
    except (OSError, ValueError):
        pass
    return cfg


def save(cfg: dict) -> None:
    path = config_path()
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({k: cfg.get(k, v) for k, v in DEFAULTS.items()}, fh, indent=2)
    os.replace(tmp, path)


def append_event(event: dict) -> None:
    event = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), **event}
    line = json.dumps(event, ensure_ascii=False) + "\n"
    try:
        with open(events_path(), "a", encoding="utf-8", errors="replace") as fh:
            fh.write(line)
    except OSError as exc:  # never let logging break a git command
        print(f"git-protector: could not write activity log: {exc}", file=sys.stderr)


def read_events(offset: int = 0) -> tuple[list[dict], int]:
    """Return events written after byte ``offset`` and the new offset."""
    path = events_path()
    try:
        size = path.stat().st_size
    except OSError:
        return [], 0
    if size < offset:  # log was cleared
        offset = 0
    events = []
    with open(path, "rb") as fh:
        fh.seek(offset)
        data = fh.read()
    # Only consume complete lines; a hook may be mid-write.
    end = data.rfind(b"\n") + 1
    for raw in data[:end].splitlines():
        try:
            events.append(json.loads(raw.decode("utf-8")))
        except ValueError:
            continue
    return events, offset + end


def seen_recently(event_type: str, repo: str, sha: str, hours: float = 24) -> bool:
    """True if the same event (type, repo, commit) was logged in the last ``hours``."""
    path = events_path()
    try:
        with open(path, "rb") as fh:
            fh.seek(max(0, path.stat().st_size - 256 * 1024))
            tail = fh.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return False
    cutoff = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - hours * 3600))
    for raw in reversed(tail):
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        if ev.get("time", "") < cutoff:
            return False
        if ev.get("type") == event_type and ev.get("repo") == repo and ev.get("sha") == sha:
            return True
    return False


def clear_events() -> None:
    try:
        events_path().unlink()
    except OSError:
        pass
