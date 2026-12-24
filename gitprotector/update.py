"""Updates: is there a newer version, and is it really from the author?

Every release has a small ``update.json``: version, notes, and the size and SHA-256 of each file, signed with a key that
exists only on the author's computer. The app has the public half built in (update_key.py). A stolen GitHub login can
therefore replace files on GitHub, but not make this app install them. Nothing is installed without asking.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from . import __version__, config, ed25519
from .update_key import PUBLIC_KEY

REPO = "ArifMahmudSisir/git-protector"
RELEASES = f"https://github.com/{REPO}/releases"
CONTEXT = b"git-protector update v1\n"  # a signature made for something else is not valid here
MAX_INFO = 200_000
MAX_FILE = 500_000_000
WINDOWS, LINUX_DEB, LINUX_TAR = "GitProtector-Setup.exe", "gitprotector_amd64.deb", "GitProtector-linux-x86_64.tar.gz"


class UpdateError(Exception):
    pass


@dataclass
class Update:
    version: str
    notes: str = ""
    files: dict = field(default_factory=dict)  # name -> {"sha256", "size"}


def number(version: str) -> tuple:
    if not isinstance(version, str) or not re.fullmatch(r"\d{1,5}\.\d{1,5}\.\d{1,5}", version, re.ASCII):
        raise UpdateError("the version number is not valid")
    return tuple(map(int, version.split(".")))


def make(info: dict, seed: bytes) -> bytes:
    """The content of update.json (used by packaging/release.py)."""
    payload = json.dumps(info, ensure_ascii=False, sort_keys=True)
    return json.dumps({"payload": payload, "signature": ed25519.sign(seed, CONTEXT + payload.encode()).hex()},
                      indent=1).encode()


def read(data: bytes, key: str | None = None) -> Update:
    """Check the signature first; only then look at what it says."""
    try:
        outer = json.loads(data)
        payload, signature = outer["payload"].encode(), bytes.fromhex(outer["signature"])
        public = bytes.fromhex(PUBLIC_KEY if key is None else key)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise UpdateError("the update information cannot be read") from None
    if not ed25519.verify(public, CONTEXT + payload, signature):
        raise UpdateError("the update is NOT signed by the author of Git Protector, so it was refused")
    try:
        info = json.loads(payload)
        files = {str(n): {"sha256": str(f["sha256"]), "size": int(f["size"])} for n, f in info["files"].items()}
        found = Update(info["version"], str(info.get("notes") or ""), files)
    except (ValueError, KeyError, TypeError, AttributeError):
        raise UpdateError("the update information cannot be read") from None
    number(found.version)
    return found


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise UpdateError("the download was sent to an insecure address")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(url: str):
    from .github import _ssl_context
    opener = urllib.request.build_opener(_HttpsOnly, urllib.request.HTTPSHandler(context=_ssl_context()))
    return opener.open(urllib.request.Request(url, headers={"User-Agent": "GitProtector"}), timeout=30)


def check() -> Update | None:
    """The newer version, or None. Raises UpdateError."""
    if not PUBLIC_KEY:
        raise UpdateError("this copy was built without update support")
    try:
        with _open(f"{RELEASES}/latest/download/update.json") as resp:
            data = resp.read(MAX_INFO + 1)
    except UpdateError:
        raise
    except (OSError, ValueError) as exc:
        if getattr(exc, "code", 0) == 404:
            return None  # nothing published yet
        raise UpdateError(f"could not reach the update server ({exc})") from None
    if len(data) > MAX_INFO:
        raise UpdateError("the update information cannot be read")
    found = read(data)
    return found if number(found.version) > number(__version__) else None  # never back to an older version


def kind() -> str:
    """The file that updates this installation; "" if it has to be done by hand."""
    if not getattr(sys, "frozen", False):
        return ""
    folder = Path(sys.executable).resolve().parent
    folder = folder.parent if folder.name == "scanner" else folder
    if os.name == "nt":
        return WINDOWS if (folder / "Uninstall.exe").exists() else ""  # not the .zip version
    if sys.platform.startswith("linux"):
        return LINUX_DEB if folder == Path("/opt/gitprotector") else LINUX_TAR
    return ""


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(update: Update, name: str, report=lambda share: None) -> Path:
    """Download one file of the release and check it against the signed information."""
    want = update.files.get(name)
    if not want or not 0 < want["size"] <= MAX_FILE:
        raise UpdateError("this release has no file for this computer")
    folder = config.data_dir() / "updates"
    shutil.rmtree(folder, ignore_errors=True)  # earlier downloads
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / name
    part = folder / (name + ".part")
    done = 0
    try:
        with _open(f"{RELEASES}/download/v{update.version}/{name}") as resp, open(part, "wb") as fh:
            while chunk := resp.read(1 << 18):
                done += len(chunk)
                if done > want["size"]:
                    break
                fh.write(chunk)
                report(done / want["size"])
        if done != want["size"] or _sha256(part) != want["sha256"]:
            raise UpdateError("the downloaded file is not the one the author signed, so it was deleted")
        os.replace(part, target)
    except (OSError, ValueError) as exc:
        raise UpdateError(f"the download failed ({exc})") from None
    finally:
        part.unlink(missing_ok=True)
    return target


def install(path: Path) -> None:
    """Windows: start the installer. It closes this app, replaces it, keeps all settings and opens it again."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("_PYI", "_MEI"))}  # of this packaged program
    subprocess.Popen([str(path), "/S", "/UPDATE"], env=env, cwd=str(path.parent), close_fds=True)


def by_hand(path: Path) -> str:
    """The commands that install a downloaded Linux file."""
    import shlex
    file = shlex.quote(str(path))
    if path.name == LINUX_DEB:
        return f"sudo apt install {file}"
    folder = shlex.quote(str(path.parent))
    return f"tar -xzf {file} -C {folder} && sh {folder}/GitProtector/install.sh"
