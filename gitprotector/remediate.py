"""Act on findings: neutralize, quarantine (isolate), restore or permanently delete.

Rules of the game:
* Nothing is changed without a backup in the quarantine vault, except "delete permanently".
* Config files that run things by themselves (.vscode/tasks.json, settings.json,
  package.json, devcontainer.json) are *neutralized*: only the dangerous entries are
  removed, so the rest of the project's settings keep working.
* Build configs (tailwind.config.js, vite.config.ts, ...) often get malware added to a good file.
  If it can be told apart for certain, only the added code is cut out, whatever the action
  (also "delete"); otherwise the whole file is handled as before.
* After a code file is removed, every Python line that imports it is replaced by a no-op
  (``pass  # [Git Protector] ...``, which is valid in any block), and each edited file is
  compiled. If it no longer compiles, that edit is undone and reported, so removing malware
  never leaves the project unable to start because of us.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import re
import shutil
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from . import config
from .progress import QUIET
from .rules import BUILD_CONFIG, NODE_ODD_FILE, NPM_LIFECYCLE, RISKY_CMD, load_jsonc, norm_path, offscreen

TAG = "[Git Protector]"
SUFFIX = ".quarantined"  # stored copies get this so they can't be run or imported
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "site-packages"}


@dataclass
class ActionResult:
    done: list = field(default_factory=list)     # human-readable lines
    warnings: list = field(default_factory=list)  # things the user must still do
    errors: list = field(default_factory=list)
    skipped: list = field(default_factory=list)   # on disk but clean: never touched
    vault_id: str = ""

    def summary(self) -> str:
        parts = []
        if self.done:
            parts.append("Done:\n" + "\n".join(f"  - {d}" for d in self.done))
        if self.warnings:
            parts.append("Please check:\n" + "\n".join(f"  - {w}" for w in self.warnings))
        if self.errors:
            parts.append("Failed:\n" + "\n".join(f"  - {e}" for e in self.errors))
        return "\n\n".join(parts) or "Nothing to do."


# ---------------------------------------------------------------- vault

def vault_dir() -> Path:
    d = config.data_dir() / "quarantine"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class Vault:
    """One quarantine entry: a folder with the stored files and a manifest."""

    def __init__(self, root: str, reason: str):
        self.id = time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
        self.dir = vault_dir() / self.id
        self.manifest = {"id": self.id, "time": time.strftime("%Y-%m-%d %H:%M:%S"), "root": str(root),
                         "reason": reason, "items": []}

    def store(self, root: Path, rel: str, kind: str, move: bool) -> None:
        src = root / rel
        dst = self.dir / "files" / (rel + SUFFIX)
        dst.parent.mkdir(parents=True, exist_ok=True)
        digest = _sha256(src)
        if move:
            shutil.move(str(src), str(dst))
        else:
            shutil.copy2(str(src), str(dst))
        try:
            os.chmod(dst, 0o400)  # read-only, never executable
        except OSError:
            pass
        self.manifest["items"].append({"path": rel, "kind": kind, "sha256": digest})
        self.save()

    def save(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        with open(self.dir / "manifest.json", "w", encoding="utf-8") as fh:
            json.dump(self.manifest, fh, indent=2)


def list_vault() -> list[dict]:
    entries = []
    for d in sorted(vault_dir().iterdir(), reverse=True):
        try:
            with open(d / "manifest.json", encoding="utf-8") as fh:
                m = json.load(fh)
            if m.get("items"):
                entries.append(m)
        except (OSError, ValueError):
            continue
    return entries


def restore(vault_id: str) -> ActionResult:
    """Put every file of a vault entry back where it was (overwrites neutralized versions)."""
    res = ActionResult(vault_id=vault_id)
    d = vault_dir() / vault_id
    try:
        with open(d / "manifest.json", encoding="utf-8") as fh:
            m = json.load(fh)
    except (OSError, ValueError) as exc:
        res.errors.append(f"Quarantine entry not found: {exc}")
        return res
    root = Path(m["root"])
    for item in m["items"]:
        stored = d / "files" / (item["path"] + SUFFIX)
        target = root / item["path"]
        try:
            if not _inside(root, target):
                res.errors.append(f"{item['path']}: a link now leads outside the project; not restored")
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(stored, 0o600)
            if target.exists():
                os.chmod(target, 0o600)
            shutil.copy2(str(stored), str(target))
            res.done.append(f"Restored {item['path']}")
        except OSError as exc:
            res.errors.append(f"{item['path']}: {exc}")
    if not res.errors:
        purge(vault_id)
    config.append_event({"type": "restored", "repo": str(root), "message": f"Restored {len(res.done)} file(s)"})
    return res


def purge(vault_id: str) -> None:
    """Permanently delete a vault entry."""
    d = vault_dir() / vault_id
    if not d.is_dir() or d.parent != vault_dir():
        return

    def unlock(func, path, _exc):
        os.chmod(path, 0o600)
        func(path)
    shutil.rmtree(d, onerror=unlock)


# ---------------------------------------------------------------- neutralizers

def _bad_task(t) -> bool:
    if not isinstance(t, dict):
        return False
    if str((t.get("runOptions") or {}).get("runOn") or "").lower() == "folderopen":
        return True
    return bool(re.search(r"\.vscode[/\\]+[\w.-]+", json.dumps([t.get("command"), t.get("args")])))


def _neutralize_tasks(data: dict) -> tuple[dict, list]:
    """Drop tasks that auto-run or run a file inside .vscode; leave every other task alone."""
    tasks = data.get("tasks") if isinstance(data, dict) else None
    if not isinstance(tasks, list):
        return data, []
    removed = [str(t.get("label") or "(unnamed)") for t in tasks if _bad_task(t)]
    data["tasks"] = [t for t in tasks if not _bad_task(t)]
    return data, removed


def neutralize_text(rel: str, text: str):
    """Return (new_text, description) or (None, reason) if the file should be quarantined whole."""
    try:
        return _neutralize(rel, text)
    except (AttributeError, TypeError, ValueError, RecursionError):  # made to break a clean-up
        return None, "unusual structure"


def _neutralize(rel: str, text: str):
    low = rel.lower()
    try:
        data = load_jsonc(text)
    except ValueError:
        return None, "not valid JSON"
    if re.search(r"(^|/)\.vscode/tasks\.json$", low) or low.endswith(".code-workspace"):
        target = data.get("tasks", data) if low.endswith(".code-workspace") and isinstance(data.get("tasks"), dict) else data
        target, removed = _neutralize_tasks(target)
        changes = [f"removed auto-run task(s): {', '.join(removed)}"] if removed else []
        if low.endswith(".code-workspace"):
            settings = data.get("settings") or {}
            if settings.pop("task.allowAutomaticTasks", None) is not None:
                changes.append("removed task.allowAutomaticTasks")
        elif not target.get("tasks"):
            return None, "no safe tasks left"
        if not changes:
            return None, "nothing recognisable to remove"
        return json.dumps(data, indent=2) + "\n", "; ".join(changes)
    if re.search(r"(^|/)\.vscode/settings\.json$", low):
        if isinstance(data, dict) and data.pop("task.allowAutomaticTasks", None) is not None:
            return json.dumps(data, indent=2) + "\n", "removed task.allowAutomaticTasks"
        return None, "nothing recognisable to remove"
    if low.endswith("package.json"):
        scripts = data.get("scripts") if isinstance(data, dict) else None
        removed = [k for k in NPM_LIFECYCLE if isinstance((scripts or {}).get(k), str)
                   and (RISKY_CMD.search(scripts[k]) or re.search(r"\bnode\s+(?:\./)?\.\w", scripts[k]))]
        for k in removed:
            del scripts[k]
        changes = [f"removed npm script(s): {', '.join(removed)}"] if removed else []
        # "node init && next dev" -> "next dev": drop only the injected side step.
        stripped = []
        for k, cmd in list((scripts or {}).items()):
            if not isinstance(cmd, str):
                continue
            m = NODE_ODD_FILE.search(cmd)
            if m and "." not in m.group(1).rsplit("/", 1)[-1].lstrip("."):
                new_cmd = re.sub(r"(?:^|(?<=&&)|(?<=;))\s*node\s+(?:\./)?" + re.escape(m.group(1)) + r"\s*(?:&&|;)\s*",
                                 "", cmd, count=1).strip()
                if new_cmd == cmd.strip():  # the side file was the whole command
                    del scripts[k]
                else:
                    scripts[k] = new_cmd
                stripped.append(f'"{k}" (node {m.group(1)})')
        if stripped:
            changes.append(f"removed the hidden node step from {', '.join(stripped)}")
        if changes:
            return json.dumps(data, indent=2) + "\n", "; ".join(changes)
        return None, "nothing recognisable to remove"
    if "devcontainer" in low:
        removed = [k for k in ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand",
                               "postStartCommand", "postAttachCommand")
                   if k in data and RISKY_CMD.search(json.dumps(data[k]))]
        for k in removed:
            del data[k]
        if removed:
            return json.dumps(data, indent=2) + "\n", f"removed command(s): {', '.join(removed)}"
    return None, "nothing recognisable to remove"


NEUTRALIZABLE = re.compile(r"(^|/)\.vscode/(tasks|settings)\.json$|\.code-workspace$|(^|/)package\.json$"
                           r"|(^|/)\.devcontainer(/[^/]+)?/devcontainer\.json$|(^|/)\.devcontainer\.json$", re.I)


# ---------------------------------------------------------------- build configs with malware added to them

EXPORT = re.compile(r"^(?:export\s+default\b|module\.exports\s*=(?!=))", re.M)
ANY_EXPORT = re.compile(r"\bmodule\.exports\b|\bexports\.|^\s*export\b", re.M)
DECLARED = re.compile(r"\b(?:function|const|let|var|class)\s+([A-Za-z_$][\w$]*)")


def _js_depths(text: str):
    """[(position, character, bracket depth after it)] of the code outside strings, comments and regular
    expressions; None if brackets or strings do not match up."""
    out, stack, i, n, last = [], [], 0, len(text), ""
    pairs = {")": "(", "]": "[", "}": "{"}
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            i = text.find("\n", i)
            if i < 0:
                break
            continue
        if text.startswith("/*", i):
            i = text.find("*/", i + 2) + 2
            if i < 2:
                return None
            continue
        if c in "'\"`" or (c == "/" and (not last or last in "(,=:[!&|?{};>")):
            in_set, i = False, i + 1
            while i < n and (text[i] != c or in_set):
                if text[i] == "\\":
                    i += 1
                elif text[i] == "\n" and c != "`":
                    return None
                elif c == "/" and text[i] in "[]":
                    in_set = text[i] == "["
                i += 1
            if i >= n:
                return None
            last = '"'
            out.append((i, '"', len(stack)))
        else:
            if c in "([{":
                stack.append(c)
            elif c in pairs and (not stack or stack.pop() != pairs[c]):
                return None
            out.append((i, c, len(stack)))
            if not c.isspace():
                last = c
        i += 1
    return None if stack else out


def _export_end(text: str) -> int:
    """Where the config's export statement ends, or -1."""
    m, code = EXPORT.search(text), _js_depths(text)
    if not m or code is None:
        return -1
    begun = False
    for i, c, depth in code:
        if i < m.end():
            continue
        if depth == 0 and c == ";":
            return i + 1
        if depth == 0 and c == "\n" and begun and text[i:].lstrip()[:1] not in (".", ",", "?", ":", "&", "|", "+"):
            return i
        begun = begun or not c.isspace()
    return len(text)


def _top_names(code: str) -> set:
    """Names that other code in the file could use: declared outside every block."""
    outside = {i for i, _c, depth in _js_depths(code) or () if depth == 0}
    return {m.group(1) for m in DECLARED.finditer(code) if m.start() in outside}


def strip_injected(rel: str, text: str, extra_iocs=()):
    """Cut malware out of a build config. Returns (new text, description), or (None, reason) when unsure."""
    from .scanner import scan_content
    if not BUILD_CONFIG.search(rel):
        return None, "not a build config"
    new, last = [], 0
    for start, end in offscreen(text):  # hidden far to the right of a normal line
        if _js_depths(text[start:end].rstrip("\r")) is None:
            return None, "the hidden code goes on in other lines"
        new.append(text[last:start])
        last = end - 1 if text[end - 1:end] == "\r" else end
    new = "".join([*new, text[last:]])
    if scan_content(rel, new.encode("utf-8"), extra_iocs):  # added below the config
        end = _export_end(new)
        if end < 0:
            return None, "unusual structure"
        head, tail = new[:end], new[end:]
        if ANY_EXPORT.search(tail) or not scan_content(rel, tail.encode("utf-8"), extra_iocs) or any(
                re.search(rf"(?<![\w$]){re.escape(name)}(?![\w$])", head) for name in _top_names(tail)):
            return None, "the added code cannot be told apart from the config"
        new = head.rstrip() + ("\r\n" if "\r\n" in text else "\n")
    if new == text or not EXPORT.search(new) or _js_depths(new) is None or scan_content(
            rel, new.encode("utf-8"), extra_iocs):
        return None, "the added code cannot be told apart from the config"
    return new, f"cut out the added malware ({len(text) - len(new):,} characters) and kept your config"


def _strip_file(target: Path, rel: str):
    """strip_injected for a file on disk, as bytes: line ends stay as they are."""
    if not BUILD_CONFIG.search(rel):
        return None, ""
    try:
        text = target.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        return None, "not text"
    new, how = strip_injected(rel, text)
    return (None if new is None else new.encode("utf-8")), how


# ---------------------------------------------------------------- references (keep the project starting)

def _py_modules(rel: str) -> list[str]:
    if not rel.endswith(".py"):
        return []
    parts = rel[:-3].split("/")
    if parts[-1] == "__init__":
        parts = parts[:-1]
    # utils/session.py -> "utils.session"; also allow a source root one level down (src/pkg/x.py)
    names = [".".join(parts[i:]) for i in range(len(parts)) if parts[i:]]
    return [n for n in names if n]


def _import_regex(module: str):
    m = re.escape(module)
    pkg, _, leaf = module.rpartition(".")
    pats = [rf"import\s+{m}\b", rf"from\s+{m}\s+import\b"]
    if pkg:
        pats.append(rf"from\s+{re.escape(pkg)}\s+import\s+(?:\(?[^#\n]*\b{re.escape(leaf)}\b)")
    return re.compile(r"^(?P<indent>[ \t]*)(?:" + "|".join(pats) + r")[^\n]*$", re.M)


def _compiles(text: str, name: str) -> bool:
    try:
        compile(text, name, "exec")
        return True
    except (SyntaxError, ValueError):
        return False


def import_patterns(removed) -> list:
    """[(regex, module)] matching imports of the removed Python files."""
    modules = [m for rel in removed for m in _py_modules(rel) if "." in m or len(_py_modules(rel)) == 1]
    return [(_import_regex(m), m) for m in modules]


def defuse_imports(text: str, patterns) -> tuple[str, list]:
    """Replace imports of removed modules with a no-op. Returns (new text, the replaced lines)."""
    hits = []
    for rx, mod in patterns:
        def repl(m, mod=mod):
            hits.append(m.group(0).strip())
            return f"{m.group('indent')}pass  # {TAG} removed import of quarantined {mod}: {m.group(0).strip()}"
        text = rx.sub(repl, text)
    return text, hits


def fix_references(root: Path, removed: list[str], vault: Vault | None, res: ActionResult) -> None:
    """Make Python imports of removed modules harmless; verify every edited file still compiles."""
    regexes = import_patterns(removed)
    if not regexes:
        return
    removed_set = set(removed)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if not fn.endswith(".py"):
                continue
            full = Path(dirpath) / fn
            rel = norm_path(os.path.relpath(full, root))
            if rel in removed_set or not _inside(root, full):
                continue
            try:
                text = full.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            new, hits = defuse_imports(text, regexes)
            if not hits:
                continue
            compiled_before = _compiles(text, rel)
            if compiled_before and not _compiles(new, rel):
                res.warnings.append(f"{rel} imports the removed code ({hits[0]}); edit it by hand: "
                                    "an automatic fix would have broken it.")
                continue
            try:
                if vault:
                    vault.store(root, rel, "reference-fix-backup", move=False)
                full.write_text(new, encoding="utf-8")
                res.done.append(f"{rel}: made {len(hits)} import(s) of removed code harmless")
            except OSError as exc:
                res.errors.append(f"{rel}: {exc}")
                continue
            if not compiled_before:
                res.warnings.append(
                    f"{rel} was already broken before cleaning (the malware edited it). Restore it from git, "
                    f"for example: git log --oneline -- {rel}  then  git checkout <clean commit> -- {rel}")


# ---------------------------------------------------------------- main entry

def _inside(root: Path, target: Path) -> bool:
    """False for links and for anything that a link leads out of the project."""
    real_root, real = os.path.realpath(root), os.path.realpath(target)
    try:
        return not os.path.islink(target) and os.path.commonpath([real_root, real]) == real_root
    except ValueError:  # another drive
        return False


def _safe_target(root: Path, rel: str) -> Path | None:
    rel = norm_path(rel)
    target = (root / rel)
    try:
        real_root = os.path.realpath(root)
        real = os.path.realpath(target)
    except OSError:
        return None
    if os.path.commonpath([real_root, real]) != real_root or os.path.islink(target):
        return None
    return target if target.is_file() else None


THIRD_PARTY_DIRS = {"node_modules", "site-packages", "dist-packages", ".venv", "venv", "bower_components",
                    ".tox", "vendor", "program files", "program files (x86)", "windowsapps"}
INSTALLED_APP_PARTS = ("/.vscode/extensions/", "/.cursor/extensions/", "/programdata/microsoft/", "/programdata/package cache/",
                       "/appdata/local/programs/", "/appdata/local/postman/", "/appdata/roaming/npm/",
                       "/appdata/local/microsoft/", "/appdata/local/google/", "/usr/", "/opt/", "/snap/")


def third_party_reason(path: str) -> str:
    """Why a file must not be changed by remediation ("" if it may be)."""
    low = os.path.abspath(path).replace("\\", "/").lower()
    parts = low.split("/")
    hit = next((p for p in parts[:-1] if p in THIRD_PARTY_DIRS), None)
    if hit:
        return f"it belongs to an installed package ({hit})"
    if re.match(r"[a-z]:/windows/", low + "/"):
        return "it belongs to Windows"
    if any(x in low + "/" for x in INSTALLED_APP_PARTS) or (sys.platform == "darwin" and "/applications/" in low):
        return "it belongs to an installed application"
    return ""


def vscode_folder(rel: str) -> str:
    """The .vscode folder a file is in ("" if none)."""
    m = re.match(r"((?:.*/)?\.vscode)/", norm_path(rel), re.I)
    return m.group(1) if m else ""


def remove_vscode(root: Path, removed: list[str], vault: Vault | None, res: ActionResult) -> None:
    """Take out the rest of every .vscode folder that malware was just removed from. Adds to ``removed``."""
    for rel in sorted({vscode_folder(r) for r in removed} - {""}):
        folder = root / rel
        if not folder.is_dir():
            continue
        # The .vscode in the user's own folder is VS Code itself: all its installed extensions.
        if (os.path.realpath(folder.parent) == os.path.realpath(Path.home()) or (folder / "extensions").is_dir()
                or os.path.realpath(folder) != os.path.join(os.path.realpath(folder.parent), folder.name)):
            res.warnings.append(f"{rel}/: only the malware was removed. This folder belongs to VS Code itself or is a "
                                "link, so the rest was kept.")
            continue
        for dirpath, _dirs, names in os.walk(folder, topdown=False):
            for name in names:
                target = Path(dirpath) / name
                item = norm_path(os.path.relpath(target, root))
                try:
                    if vault is None:
                        if not target.is_symlink():
                            os.chmod(target, 0o600)
                        target.unlink()
                    elif target.is_symlink():
                        res.warnings.append(f"{item}: is a link, so it was kept")
                        continue
                    else:
                        vault.store(root, item, "quarantined", move=True)
                except OSError as exc:
                    res.errors.append(f"{item}: {exc}")
                    continue
                removed.append(item)
                if item in res.skipped:
                    res.skipped.remove(item)
                res.done.append(f"{item}: {'moved to quarantine' if vault else 'permanently deleted'} "
                                "(rest of the infected .vscode folder)")
            if Path(dirpath) != folder:
                try:
                    os.rmdir(dirpath)
                except OSError:
                    pass


def remove_leftovers(root: Path, removed: list[str], res: ActionResult) -> None:
    """Remove compiled copies of removed Python files, then folders the removal left empty.
    os.rmdir refuses a folder that still holds anything, so user files can never be lost here."""
    if os.path.realpath(root) == os.path.realpath(Path.home()):
        return  # not a project: never tidy personal folders such as Downloads
    for rel in removed:
        target = root / rel
        cache = target.parent / "__pycache__"
        if target.suffix == ".py" and cache.is_dir() and not cache.is_symlink():
            for pyc in cache.glob(glob.escape(target.stem) + ".*.pyc"):
                try:
                    pyc.unlink()
                except OSError as exc:
                    res.warnings.append(f"{pyc}: compiled copy of removed code could not be deleted: {exc}")
            try:
                cache.rmdir()
            except OSError:
                pass
        folder = target.parent
        while folder != root and root in folder.parents:
            if not folder.exists():
                folder = folder.parent
                continue
            try:
                folder.rmdir()
            except OSError:  # not empty (or in use): keep it and everything above it
                break
            res.done.append(f"{norm_path(os.path.relpath(folder, root))}/: removed the empty folder")
            folder = folder.parent


STEPS = [("clean", "Clean files", 3), ("imports", "Fix imports", 1)]


def act(root, paths, action: str, reason: str = "", progress=QUIET) -> ActionResult:
    """action: "auto" (neutralize config, quarantine the rest), "quarantine" or "delete".

    With each of them, a build config keeps its own code if the malware in it can be cut out."""
    root = Path(root)
    res = ActionResult()
    paths = list(dict.fromkeys(norm_path(p) for p in paths))
    vault = Vault(root, reason or action) if action != "delete" else None
    removed, changed_configs = [], []
    for i, rel in enumerate(paths):
        progress.step("clean", i, len(paths), rel)
        why = third_party_reason(os.path.join(str(root), rel))
        if why:
            res.skipped.append(rel)
            res.warnings.append(f"{rel}: not touched: {why}. If it is really infected, reinstall that package or app.")
            continue
        target = _safe_target(root, rel)
        if os.path.islink(root / rel):
            res.warnings.append(f"{rel}: is a link, so it was not changed. Check where it leads, then delete it by hand.")
            continue
        if target is None:
            res.warnings.append(f"{rel}: not on disk here (it may exist only in git history); nothing changed")
            continue
        from .scanner import read_file, scan_content
        # Safety: judge the file as it is on disk NOW, never by an old or remote-branch finding.
        try:
            data = read_file(target)
        except OSError as exc:
            res.errors.append(f"{rel}: {exc}")
            continue
        found = scan_content(rel, data)
        if data is not None and not found:
            res.skipped.append(rel)
            continue
        if found and all(f.trusted for f in found):
            res.warnings.append(f"{rel}: not changed: you marked this file as a false alarm.")
            continue
        try:
            new, how = _strip_file(target, rel)
            if new is not None:
                if vault:
                    vault.store(root, rel, "neutralized-original", move=False)
                os.chmod(target, target.stat().st_mode | 0o200)
                target.write_bytes(new)
                res.done.append(f"{rel}: {how}" + (" (original kept in quarantine)" if vault else ""))
                changed_configs.append(rel)
                continue
            if action == "auto" and NEUTRALIZABLE.search(rel):
                text = target.read_text(encoding="utf-8", errors="replace")
                new, how = neutralize_text(rel, text)
                if new is not None:
                    vault.store(root, rel, "neutralized-original", move=False)
                    target.write_text(new, encoding="utf-8")
                    res.done.append(f"{rel}: {how} (original kept in quarantine)")
                    continue
            if action == "delete":
                os.chmod(target, 0o600)
                target.unlink()
                res.done.append(f"{rel}: permanently deleted")
            else:
                vault.store(root, rel, "quarantined", move=True)
                res.done.append(f"{rel}: moved to quarantine")
            removed.append(rel)
        except OSError as exc:
            res.errors.append(f"{rel}: {exc}")
    progress.step("clean", len(paths), len(paths))
    if action != "auto":
        remove_vscode(root, removed, vault, res)
    progress.step("imports")
    fix_references(root, removed, vault, res)
    remove_leftovers(root, removed, res)
    if vault and vault.manifest["items"]:
        res.vault_id = vault.id
    if res.skipped:
        res.warnings.insert(0, "Left alone because your copy on disk is clean (the problem is only in another "
                               "version, e.g. GitHub's branch): " + ", ".join(res.skipped))
    missing = [w for w in res.warnings if "not on disk here" in w]
    if missing and len(missing) + len(res.skipped) == len(paths) and not res.done:
        res.warnings = [
            "Nothing was changed: your files on this computer are clean. The flagged versions exist only in the "
            "remote's copy of the branch (for example GitHub's origin/main), which deleting files here cannot "
            "remove. The remote branch itself has to be restored to a clean commit; see the finding window."]
    config.append_event({"type": "remediated", "repo": str(root), "message": f"{action}: {len(res.done)} change(s)",
                         "actions": res.done, "warnings": res.warnings})
    if (removed or changed_configs) and (root / ".git").exists():
        res.warnings.append("These changes are only in your working folder. Commit them (git add -A && git commit) "
                            "so the malware is also removed from the repository.")
    return res
