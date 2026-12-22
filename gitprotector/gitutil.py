"""Small wrapper around the git command line."""

from __future__ import annotations

import functools
import os
import re
import subprocess

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0


class GitError(RuntimeError):
    pass


@functools.lru_cache(maxsize=1)
def version() -> tuple:
    m = re.search(r"(\d+)\.(\d+)", run(["--version"]).stdout)
    return (int(m.group(1)), int(m.group(2))) if m else (0, 0)


def is_zero(sha: str) -> bool:
    return not sha or set(sha) == {"0"}


def run(args, cwd=None, input=None, check=True, env=None, timeout=None, binary=False):
    """Run git and return the CompletedProcess. ``input``/``stdout`` are str unless ``binary``."""
    if input is not None and not binary and isinstance(input, str):
        input = input.encode("utf-8")
    proc = subprocess.run(
        ["git", *args], cwd=cwd, input=input, env=env, timeout=timeout,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=_NO_WINDOW,
    )
    if not binary:
        proc.stdout = proc.stdout.decode("utf-8", "replace")
    proc.stderr = proc.stderr.decode("utf-8", "replace")
    if check and proc.returncode != 0:
        raise GitError(f"git {' '.join(args[:3])} failed: {proc.stderr.strip()[:500]}")
    return proc


def out(args, cwd=None, **kw) -> str:
    return run(args, cwd=cwd, **kw).stdout.strip()


def is_ancestor(old: str, new: str, cwd=None) -> bool:
    return run(["merge-base", "--is-ancestor", old, new], cwd=cwd, check=False).returncode == 0


def has_commit(sha: str, cwd=None) -> bool:
    return run(["cat-file", "-e", f"{sha}^{{commit}}"], cwd=cwd, check=False).returncode == 0


def is_repo(path) -> bool:
    return run(["rev-parse", "--git-dir"], cwd=path, check=False).returncode == 0


def global_get(key: str):
    proc = run(["config", "--global", "--get", key], check=False)
    return proc.stdout.strip() or None


def read_blobs(shas, cwd=None, max_size=2 * 1024 * 1024) -> dict:
    """Return {sha: bytes or None}; None for blobs over ``max_size`` or missing."""
    shas = list(dict.fromkeys(shas))
    if not shas:
        return {}
    result = {s: None for s in shas}
    check = run(["cat-file", "--batch-check"], cwd=cwd, input="\n".join(shas) + "\n").stdout
    wanted = []
    for line in check.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] == "blob" and int(parts[2]) <= max_size:
            wanted.append(parts[0])
    if not wanted:
        return result
    data = run(["cat-file", "--batch"], cwd=cwd, input=("\n".join(wanted) + "\n").encode(), binary=True).stdout
    pos = 0
    while pos < len(data):
        nl = data.index(b"\n", pos)
        header = data[pos:nl].decode().split()
        pos = nl + 1
        if len(header) < 3:  # "<sha> missing"
            continue
        size = int(header[2])
        result[header[0]] = data[pos:pos + size]
        pos += size + 1
    return result
