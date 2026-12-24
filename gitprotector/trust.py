"""False alarms: files the user checked by hand and marked as safe.

A mark covers one rule on one exact content under one file name. If the file changes, or another rule matches it,
it is reported in full again. A marked file no longer blocks anything, but every scan still shows it as a warning.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import replace

from . import config
from .rules import norm_path

PREFIX = "Marked as a false alarm by you, please check again: "
# Known malware is never a false alarm; the others mean that nobody could look inside, or at the real file.
NEVER = {"known-malware", "could-not-check", "too-large-to-check", "autorun-link"}
HEAD = 8000  # scanner.read_file returns only this much of a binary file

_lock = threading.Lock()
_cache: tuple = (None, {})  # ((path, mtime, size), {id: entry})


def can_mark(rule: str) -> bool:
    return bool(rule) and rule not in NEVER


def _store():
    return config.data_dir() / "trusted.json"


def _content_id(data) -> str:
    """Same id for the copy on disk (CRLF on Windows) and the one in git (LF). "" if the content is not all there."""
    if data is None or (len(data) == HEAD and b"\0" in data):
        return ""
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def _id(rule: str, path: str, sha256: str) -> str:
    name = norm_path(path).rsplit("/", 1)[-1].lower()
    return hashlib.sha256(json.dumps([rule, name, sha256]).encode()).hexdigest()[:32]


def _load() -> dict:
    global _cache
    path = _store()
    try:
        st = path.stat()
        key = (str(path), st.st_mtime_ns, st.st_size)
        cached = _cache
        if cached[0] == key:
            return cached[1]
        marks = {}
        for e in json.loads(path.read_text(encoding="utf-8")):
            entry = {k: str(e[k]) for k in ("path", "rule", "sha256", "time")}
            if can_mark(entry["rule"]):  # computed again: the id in the file is not trusted
                entry["id"] = _id(entry["rule"], entry["path"], entry["sha256"])
                marks[entry["id"]] = entry
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return {}  # no readable list: nothing is trusted
    _cache = (key, marks)
    return marks


def _save(marks: dict) -> None:
    global _cache
    path = _store()
    tmp = path.with_name(f"trusted.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(list(marks.values()), indent=2), encoding="utf-8")
    os.replace(tmp, path)
    _cache = (None, {})


def mark(path: str, data: bytes, rules: list) -> list:
    """Remember these rules as false alarms for this content. Returns the rules that were marked."""
    sha = _content_id(data)
    done = [r for r in dict.fromkeys(rules) if can_mark(r)] if sha else []
    if not done:
        return []
    with _lock:
        marks = dict(_load())
        for rule in done:
            key = _id(rule, path, sha)
            marks.pop(key, None)  # marked again: now the newest
            marks[key] = {"id": key, "path": str(path), "rule": rule, "sha256": sha,
                          "time": time.strftime("%Y-%m-%d %H:%M:%S")}
        _save(marks)
    config.append_event({"type": "marked_safe", "message": f"Marked as a false alarm: {path} ({', '.join(done)})"})
    return done


def unmark(entry_id: str) -> bool:
    with _lock:
        marks = dict(_load())
        entry = marks.pop(entry_id, None)
        if entry is None:
            return False
        _save(marks)
    config.append_event({"type": "unmarked_safe",
                         "message": f"No longer marked as a false alarm: {entry['path']} ({entry['rule']})"})
    return True


def entries() -> list:
    """All marks, newest first."""
    return [dict(e) for e in reversed(list(_load().values()))]


def apply(path: str, data, findings) -> list:
    """The same findings; those the user marked become warnings."""
    marks = _load() if findings else {}
    sha = _content_id(data) if marks else ""
    if not sha:
        return findings
    return [replace(f, trusted=True, severity="info", title=PREFIX + f.title)
            if not f.trusted and can_mark(f.rule) and _id(f.rule, path, sha) in marks else f for f in findings]


def digest() -> str:
    return hashlib.sha256("\n".join(sorted(_load())).encode()).hexdigest()
