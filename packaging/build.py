"""Build the two executables into dist/GitProtector (run on the target OS).

    python packaging/build.py
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = Path(os.environ.get("GP_DIST") or ROOT / "dist") / "GitProtector"
WORK = Path(os.environ.get("GP_WORK") or ROOT / "build")


def pyinstaller(*args, dist=OUT):
    subprocess.check_call([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
                           "--distpath", str(dist), "--workpath", str(WORK), "--specpath", str(WORK),
                           "--paths", str(ROOT), *args])


sys.path.insert(0, str(ROOT))
from gitprotector import APP_NAME, AUTHOR, __version__, selfcheck  # noqa: E402


def version_file(description, filename):
    """Name, version and author shown in the Windows file properties. Code signing checks them."""
    if os.name != "nt":
        return ()
    numbers = tuple(map(int, __version__.split("."))) + (0,)
    values = {"CompanyName": AUTHOR, "FileDescription": description, "FileVersion": __version__,
              "InternalName": filename, "LegalCopyright": f"Copyright (c) 2026 {AUTHOR}", "OriginalFilename": filename,
              "ProductName": APP_NAME, "ProductVersion": __version__}
    strings = ", ".join(f"StringStruct({k!r}, {v!r})" for k, v in values.items())
    WORK.mkdir(parents=True, exist_ok=True)
    path = WORK / f"{filename}.version.txt"
    path.write_text(f"VSVersionInfo(ffi=FixedFileInfo(filevers={numbers}, prodvers={numbers}), kids=[StringFileInfo(["
                    f"StringTable('040904B0', [{strings}])]), VarFileInfo([VarStruct('Translation', [1033, 1200])])])",
                    encoding="utf-8")
    return "--version-file", str(path)


shutil.rmtree(OUT, ignore_errors=True)
# Console scanner used by the git hooks. A folder build (not --onefile) so it starts fast:
# git runs it on every push and fetch. Goes to dist/GitProtector/scanner/.
pyinstaller("--onedir", "--contents-directory", "lib", "--name", "scanner", "--console",
            *version_file("Git Protector scanner", "gitprotector-cli.exe"),
            "--exclude-module", "tkinter", "--exclude-module", "gitprotector.gui",
            "--exclude-module", "gitprotector.tray", "--exclude-module", "PIL", "--exclude-module", "pystray",
            "--icon", str(ROOT / "packaging" / "icon.ico"),
            str(ROOT / "packaging" / "entry_cli.py"))
exe = ".exe" if os.name == "nt" else ""
os.rename(OUT / "scanner" / f"scanner{exe}", OUT / "scanner" / f"gitprotector-cli{exe}")
MAC = sys.platform == "darwin"
# Desktop app: one file, or an .app bundle on a Mac.
bundle = ("--onedir", "--osx-bundle-identifier", "com.gitprotector.app") if MAC else ("--onefile",)
pyinstaller(*bundle, "--name", "GitProtector", "--windowed", *version_file(APP_NAME, "GitProtector.exe"),
            "--collect-submodules", "gitprotector",
            "--icon", str(ROOT / "gitprotector/assets/icon-256.png" if MAC else ROOT / "packaging" / "icon.ico"),
            "--add-data", f"{ROOT / 'gitprotector' / 'assets'}{os.pathsep}gitprotector/assets",
            str(ROOT / "packaging" / "entry_gui.py"))
for extra in ("README.md",):
    shutil.copy(ROOT / extra, OUT / extra)
if MAC:
    app = OUT / "GitProtector.app"
    shutil.rmtree(OUT / "GitProtector")  # the same files without the bundle
    shutil.move(str(OUT / "scanner"), str(app / "Contents" / "Resources" / "scanner"))
    subprocess.check_call(["codesign", "--force", "--deep", "--sign", "-", str(app)])  # local signature
elif os.name != "nt":
    shutil.copy(ROOT / "packaging" / "linux" / "install.sh", OUT / "install.sh")
    os.chmod(OUT / "install.sh", 0o755)
if not MAC:
    selfcheck.write_manifest(OUT)  # lets the app notice changed program files
print(f"Built: {OUT}")
for p in sorted(OUT.iterdir()):
    size = sum(f.stat().st_size for f in p.rglob("*")) if p.is_dir() else p.stat().st_size
    print(f"  {p.name + ('/' if p.is_dir() else ''):20} {size / 1e6:6.1f} MB")

if os.name == "nt":
    archive = shutil.make_archive(str(OUT.parent / "GitProtector-windows-x64"), "zip", OUT.parent, OUT.name)
    print(f"Archive: {archive}")
