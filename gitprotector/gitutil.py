"""Small wrapper around the git command line."""

from __future__ import annotations

import functools
import os
import re
import subprocess

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0


class GitError(RuntimeError):
    pass


def program(name: str) -> str:
    """Full path of a program from PATH. Windows would look in the current folder first, which can be an
    untrusted repository with its own git.exe in it."""
    return _program(name, os.environ.get("PATH", ""))


@functools.lru_cache(maxsize=32)
def _program(name: str, path: str) -> str:
    for folder in path.split(os.pathsep):
        folder = folder.strip('"')
        full = os.path.join(folder, name + (".exe" if os.name == "nt" else ""))
        if os.path.isabs(folder) and os.path.isfile(full) and os.access(full, os.X_OK):
            return full
    raise FileNotFoundError(f"{name} was not found on this computer")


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
        [program("git"), *args], cwd=cwd, input=input, env=env, timeout=timeout,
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


def iter_blobs(shas, cwd=None, max_size=2 * 1024 * 1024):
    """Yield (sha, bytes or None), None for blobs that are missing or too large. ``max_size``: a number, or a
    {sha: number}. Reads about 64 MB at a time, so a repository cannot fill the memory."""
    shas = list(dict.fromkeys(shas))
    if not shas:
        return
    groups, size, wanted = [[]], 0, set()
    for line in run(["cat-file", "--batch-check"], cwd=cwd, input="\n".join(shas) + "\n").stdout.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] == "blob" and int(parts[2]) <= (
                max_size.get(parts[0], 0) if isinstance(max_size, dict) else max_size):
            if size + int(parts[2]) > 64 * 1024 * 1024 and groups[-1]:
                groups.append([])
                size = 0
            groups[-1].append(parts[0])
            wanted.add(parts[0])
            size += int(parts[2])
    for sha in shas:
        if sha not in wanted:
            yield sha, None
    for group in filter(None, groups):
        data = run(["cat-file", "--batch"], cwd=cwd, input=("\n".join(group) + "\n").encode(), binary=True).stdout
        pos = 0
        while pos < len(data):
            nl = data.index(b"\n", pos)
            header = data[pos:nl].decode().split()
            pos = nl + 1
            if len(header) < 3:  # "<sha> missing"
                yield header[0], None
                continue
            size = int(header[2])
            yield header[0], data[pos:pos + size]
            pos += size + 1


def read_blobs(shas, cwd=None, max_size=2 * 1024 * 1024) -> dict:
    return dict(iter_blobs(shas, cwd, max_size))
