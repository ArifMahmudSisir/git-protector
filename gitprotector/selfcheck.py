"""Has anything tampered with Git Protector itself?

Checks the global git setting, the hook scripts, the previous-hooks folder we chain to, and the
installed program files (against FILES.sha256, written when the app is built).

Limit: malware running as this user could change these records too. This catches ordinary
tampering and damage; it is not proof against an attacker who targets this program.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

from . import config, gitutil, hooks

MANIFEST = "FILES.sha256"


def file_hash(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def app_folder() -> Path | None:
    """Folder of the installed program; None when running from source or on macOS (the app is signed there)."""
    if not getattr(sys, "frozen", False) or sys.platform == "darwin":
        return None
    folder = Path(sys.executable).resolve().parent
    return folder.parent if folder.name == "scanner" else folder


def write_manifest(folder: Path) -> None:
    lines = [f"{file_hash(p)}  {p.relative_to(folder).as_posix()}\n" for p in sorted(folder.rglob("*"))
             if p.is_file() and (p.parent != folder or p.stem == "GitProtector")]
    (folder / MANIFEST).write_text("".join(lines), encoding="utf-8", newline="\n")


def check_files(folder: Path) -> list[str]:
    try:
        lines = (folder / MANIFEST).read_text(encoding="utf-8").splitlines()
    except OSError:
        return [f"The list of program files ({MANIFEST}) is missing. Reinstall Git Protector."]
    expected = {name: digest for digest, _, name in (ln.partition("  ") for ln in lines) if name}
    problems = []
    for name, digest in expected.items():
        try:
            if file_hash(folder / name) != digest:
                problems.append(f"Program file changed: {name}. Reinstall Git Protector.")
        except OSError:
            problems.append(f"Program file missing or unreadable: {name}. Reinstall Git Protector.")
    # A planted library in the scanner folder could be loaded by the scanner.
    for p in (folder / "scanner").rglob("*"):
        if p.is_file() and p.relative_to(folder).as_posix() not in expected:
            problems.append(f"Unexpected file in the program folder: {p.relative_to(folder).as_posix()}")
    return problems


def check(folder: Path | None = None) -> list[str]:
    """Problems found, as readable lines. Changes nothing."""
    cfg, problems = config.load(), []
    current = gitutil.global_get("core.hooksPath")
    if cfg["protection_on"] and not hooks._same(current, config.hooks_dir()):
        problems.append("Protection was turned off outside the app: git's global core.hooksPath is now "
                        f"{current or 'not set'}. Turn protection on again.")
    problems += [f"The git hook script '{name}' was changed by something else." for name in hooks.altered()]
    if hooks.unsafe_prev(cfg["prev_hooks_path"]):
        problems.append(f"An old hooks folder inside Temp is still configured ({cfg['prev_hooks_path']}). Any program "
                        "could put a script there. Git Protector no longer runs it.")
    folder = folder or app_folder()
    if folder:
        problems += check_files(folder)
    return problems


def report(problems: list[str]) -> None:
    """Log problems as one alert; the same alert at most once a day."""
    if not problems:
        return
    key = hashlib.sha256("\n".join(problems).encode()).hexdigest()[:12]
    if not config.seen_recently("self_tampered", "Git Protector", key):
        config.append_event({"type": "self_tampered", "repo": "Git Protector", "sha": key,
                             "message": " ".join(problems)})
