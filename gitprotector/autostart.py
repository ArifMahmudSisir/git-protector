"""Start the app when the user logs in (Windows Run key, macOS LaunchAgent, or Linux XDG autostart entry)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
VALUE = "GitProtector"
WINDOWS = os.name == "nt"
MAC = sys.platform == "darwin"


def _launch_command() -> list[str]:
    if getattr(sys, "frozen", False):
        exe = Path(sys.executable)
        gui = exe.with_name("GitProtector.exe" if os.name == "nt" else "GitProtector")
        return [str(gui if gui.exists() else exe), "--background"]
    python = Path(sys.executable)
    if os.name == "nt":
        pyw = python.with_name("pythonw.exe")
        python = pyw if pyw.exists() else python
    return [str(python), str(Path(__file__).resolve().with_name("__main__.py")), "--background"]


def _entry_file() -> Path:
    if MAC:
        return Path.home() / "Library" / "LaunchAgents" / "com.gitprotector.app.plist"
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "autostart" / "gitprotector.desktop"


def is_enabled() -> bool:
    if WINDOWS:
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
                winreg.QueryValueEx(key, VALUE)
            return True
        except OSError:
            return False
    return _entry_file().exists()


def set_enabled(enabled: bool) -> None:
    cmd = _launch_command()
    if WINDOWS:
        import subprocess
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            if enabled:
                winreg.SetValueEx(key, VALUE, 0, winreg.REG_SZ, subprocess.list2cmdline(cmd))
            else:
                try:
                    winreg.DeleteValue(key, VALUE)
                except OSError:
                    pass
        return
    path = _entry_file()
    if not enabled:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    if MAC:
        import plistlib
        path.write_bytes(plistlib.dumps({"Label": "com.gitprotector.app", "ProgramArguments": cmd, "RunAtLoad": True}))
        return
    import shlex
    path.write_text(
        "[Desktop Entry]\nType=Application\nName=Git Protector\n"
        f"Exec={' '.join(shlex.quote(c) for c in cmd)}\n"
        "Comment=Blocks malware in git pushes and pulls\nX-GNOME-Autostart-enabled=true\nTerminal=false\n",
        encoding="utf-8")
