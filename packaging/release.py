"""Publish a new version. Installed apps then ask their users to update.

    python packaging/release.py keygen                          once: make the key that signs updates
    python packaging/release.py 1.6.0 "What is new"             test, build, sign, ask, then publish
    python packaging/release.py 1.6.0 "What is new" --no-publish    everything except publishing

Run it on Windows with Docker Desktop started (it builds the Linux version and the installer).

The signing key stays on this computer, protected by your passphrase. GitHub never gets it, on purpose: whoever steals
your GitHub login can then still not send an update to your users. Keep a copy of the key file somewhere safe and
offline: without it, installed apps can never be updated again.
"""
import argparse
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "packaging")]
from gitprotector import ed25519, github, update, update_key  # noqa: E402
from github_api import api  # noqa: E402

KEY_FILE = Path.home() / ".gitprotector-release" / "signing-key.json"
KEY_MODULE = ROOT / "gitprotector" / "update_key.py"
VERSION_FILE = ROOT / "gitprotector" / "__init__.py"


# ---------------------------------------------------------------- signing key

def _derive(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=2 ** 16, r=8, p=1, maxmem=2 ** 27, dklen=64)


def lock(seed: bytes, passphrase: str) -> dict:
    salt = secrets.token_bytes(16)
    keys = _derive(passphrase, salt)
    hidden = bytes(a ^ b for a, b in zip(seed, keys[:32]))
    return {"salt": salt.hex(), "key": hidden.hex(), "check": hmac.new(keys[32:], hidden, "sha256").hexdigest()}


def unlock(stored: dict, passphrase: str) -> bytes:
    keys, hidden = _derive(passphrase, bytes.fromhex(stored["salt"])), bytes.fromhex(stored["key"])
    if not hmac.compare_digest(hmac.new(keys[32:], hidden, "sha256").hexdigest(), stored["check"]):
        sys.exit("Wrong passphrase.")
    return bytes(a ^ b for a, b in zip(hidden, keys[:32]))


def keygen() -> None:
    if KEY_FILE.exists() or update_key.PUBLIC_KEY:
        sys.exit(f"There already is a key ({KEY_FILE}). A new one would cut off every installed app from updates.")
    passphrase = getpass.getpass("New passphrase (at least 12 characters): ")
    if len(passphrase) < 12:
        sys.exit("Too short.")
    if passphrase != getpass.getpass("Again: "):
        sys.exit("Not the same.")
    seed = secrets.token_bytes(32)
    KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    KEY_FILE.write_text(json.dumps(lock(seed, passphrase), indent=1), encoding="utf-8")
    os.chmod(KEY_FILE, 0o600)
    text = KEY_MODULE.read_text(encoding="utf-8")
    KEY_MODULE.write_text(re.sub(r'PUBLIC_KEY = ".*"', f'PUBLIC_KEY = "{ed25519.public_key(seed).hex()}"', text),
                          encoding="utf-8", newline="\n")
    print(f"Key saved: {KEY_FILE}\nCopy that file to a USB stick now, and remember the passphrase.\n"
          "Then commit gitprotector/update_key.py (it holds only the public half).")


# ---------------------------------------------------------------- build

def git(*args) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True, encoding="utf-8").stdout.strip()


def ready(version: str) -> None:
    if update.number(version) < update.number(re.search(r'"(.+?)"', VERSION_FILE.read_text(encoding="utf-8").split("__version__")[1]).group(1)):
        sys.exit("That version is older than the current one.")
    if git("status", "--porcelain"):
        sys.exit("Commit or undo your changes first (git status).")
    if git("branch", "--show-current") != "main":
        sys.exit("Switch to the main branch first.")
    subprocess.run(["git", "fetch", "origin", "main"], cwd=ROOT, check=True)
    if subprocess.run(["git", "merge-base", "--is-ancestor", "origin/main", "HEAD"], cwd=ROOT).returncode:
        sys.exit("GitHub's main has commits you do not have. Check who made them before you release anything.")
    if subprocess.run(["docker", "info"], capture_output=True).returncode:
        sys.exit("Start Docker Desktop first.")


def shell() -> str:
    """Git's own sh: another one on PATH could be WSL's."""
    return str(Path(git("--exec-path")).parents[2] / "bin" / "sh.exe") if os.name == "nt" else "sh"


def run_tests(home: Path) -> None:
    def one(path):
        folder = home / path.stem
        folder.mkdir(parents=True)
        env = {**os.environ, "GITPROTECTOR_HOME": str(folder), "GIT_CONFIG_GLOBAL": str(folder / "gitconfig")}
        p = subprocess.run([sys.executable, "-m", "unittest", f"tests.{path.stem}"], cwd=ROOT, env=env,
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        return path.stem, p.returncode, p.stderr
    with ThreadPoolExecutor(6) as pool:
        failed = [r for r in pool.map(one, sorted((ROOT / "tests").glob("test_*.py"))) if r[1]]
    for name, _, text in failed:
        print(f"--- {name}\n{text[-3000:]}")
    if failed:
        sys.exit("Tests failed. Nothing was built.")


def build(version: str, work: Path) -> Path:
    """Everything for one release in dist/v<version>/release, under the names the app and the website use."""
    out = ROOT / "dist" / f"v{version}"
    if out.exists():
        sys.exit(f"{out} exists already. Rename or delete it first.")
    copy = work / "source"  # the Docker builds run in a copy, so they cannot change this folder
    for name in git("ls-files", "-z").split("\0"):
        if name:
            (copy / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, copy / name)
    env = {**os.environ, "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"]}
    log = open(work / "linux.log", "w", encoding="utf-8")
    linux = subprocess.Popen([shell(), "packaging/build-linux.sh"], cwd=copy, env=env, stdout=log, stderr=log)
    try:
        subprocess.run([sys.executable, str(ROOT / "packaging" / "build.py")], check=True,
                       env={**env, "GP_DIST": str(out), "GP_WORK": str(work / "build")})
        shutil.copytree(out / "GitProtector", copy / "dist" / "GitProtector")
        subprocess.run([shell(), "packaging/windows/build-installer.sh"], cwd=copy, env=env, check=True)
    except BaseException:
        linux.kill()
        shutil.rmtree(out, ignore_errors=True)  # so that the next try can start
        raise
    print("Waiting for the Linux build and its tests...", flush=True)
    if linux.wait():
        log.close()
        shutil.rmtree(out, ignore_errors=True)
        sys.exit((work / "linux.log").read_text(encoding="utf-8", errors="replace")[-3000:] + "\nThe Linux build failed.")
    log.close()
    files = out / "release"
    files.mkdir()
    for built, name in ((f"GitProtector-Setup-{version}.exe", update.WINDOWS), (f"gitprotector_{version}_amd64.deb", update.LINUX_DEB),
                        (update.LINUX_TAR, update.LINUX_TAR)):
        shutil.copy(copy / "dist" / built, files / name)
        shutil.copy(copy / "dist" / built, out / built)  # the names publish_site.py reads
    return files


def sign(files: Path, version: str, notes: str, seed: bytes) -> None:
    listed = {p.name: {"sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "size": p.stat().st_size}
              for p in sorted(files.iterdir()) if p.name not in ("update.json", "SHA256SUMS.txt")}
    (files / "SHA256SUMS.txt").write_text("".join(f"{f['sha256']}  {n}\n" for n, f in listed.items()), newline="\n")
    data = update.make({"version": version, "notes": notes, "files": listed}, seed)
    update.read(data, ed25519.public_key(seed).hex())  # exactly the check that the app makes
    (files / "update.json").write_bytes(data)


# ---------------------------------------------------------------- publish

def publish(files: Path, version: str, notes: str) -> None:
    token = os.environ.get("GITPROTECTOR_GITHUB_TOKEN") or github.saved_token()
    if not token:
        sys.exit("No GitHub login. Sign in with git, or set GITPROTECTOR_GITHUB_TOKEN.")
    if git("status", "--porcelain"):
        git("commit", "-m", f"Git Protector {version}", "--", str(VERSION_FILE))
    subprocess.run(["git", "push", "origin", "main"], cwd=ROOT, check=True)
    base = f"https://api.github.com/repos/{update.REPO}/releases"
    # A draft until every file is there: users never see half a release.
    release = api("POST", base, token, {"tag_name": f"v{version}", "target_commitish": git("rev-parse", "HEAD"),
                                        "name": f"Git Protector {version}", "body": notes, "draft": True})
    for p in sorted(files.iterdir()):
        print(f"  uploading {p.name}...", flush=True)
        api("POST", f"https://uploads.github.com/repos/{update.REPO}/releases/{release['id']}/assets?name={p.name}", token,
            p.read_bytes(), "application/octet-stream")
    done = api("PATCH", f"{base}/{release['id']}", token, {"draft": False, "make_latest": "true"})
    print(f"Published: {done['html_url']}\nInstalled apps will ask their users to update within a few hours.")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("version", help="for example 1.6.0, or: keygen")
    p.add_argument("notes", nargs="?", default="", help="what is new, shown to users")
    p.add_argument("--no-publish", action="store_true")
    args = p.parse_args()
    if args.version == "keygen":
        return keygen()
    if not args.notes.strip():
        p.error("say what is new: users see it when they are asked to update")
    if not update_key.PUBLIC_KEY or not KEY_FILE.exists():
        sys.exit("Make a signing key first: python packaging/release.py keygen")
    ready(args.version)
    seed = unlock(json.loads(KEY_FILE.read_text(encoding="utf-8")), getpass.getpass("Passphrase of the signing key: "))
    if ed25519.public_key(seed).hex() != update_key.PUBLIC_KEY:
        sys.exit("This key does not belong to the public key in update_key.py.")
    old = VERSION_FILE.read_text(encoding="utf-8")
    VERSION_FILE.write_text(re.sub(r'__version__ = ".*"', f'__version__ = "{args.version}"', old), encoding="utf-8", newline="\n")
    try:
        with tempfile.TemporaryDirectory(prefix="gp-release-", ignore_cleanup_errors=True) as work:
            print("Testing...", flush=True)
            run_tests(Path(work) / "tests")
            files = build(args.version, Path(work))
        sign(files, args.version, args.notes, seed)
        print(f"\nBuilt and signed in {files}:")
        for f in sorted(files.iterdir()):
            print(f"  {f.name:36} {f.stat().st_size / 1e6:6.1f} MB")
        if args.no_publish or input(f"\nPublish {args.version} to every user now? Type the version to confirm: ").strip() != args.version:
            print("Not published.")
            return
        old = ""  # from here on the new number stays
        publish(files, args.version, args.notes)
    finally:
        if old:  # not released: the version number goes back
            VERSION_FILE.write_text(old, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
