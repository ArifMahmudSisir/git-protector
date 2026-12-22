"""Icon in the Windows system tray, the macOS menu bar or the Linux panel.

Optional: needs the pystray and Pillow packages (included in the packaged app). Without them,
or on a Linux desktop with no tray, the app still runs in the background and opens from the menu.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from . import APP_NAME

ICON = Path(__file__).resolve().parent / "assets" / "icon-256.png"


def _images():
    """(protected, not protected): the second is grey with a red dot."""
    from PIL import Image, ImageDraw
    good = Image.open(ICON).convert("RGBA").resize((64, 64))
    bad = good.convert("LA").convert("RGBA")
    ImageDraw.Draw(bad).ellipse((38, 38, 63, 63), fill="#c2312c", outline="white", width=3)
    return good, bad


class Tray:
    """``call(fn)`` must run ``fn`` on the UI thread; tray clicks arrive on another thread."""

    def __init__(self, call, show, check_now, toggle_startup, startup_on, quit_app):
        import pystray
        self.good, self.bad = _images()
        self.status = "Starting..."
        self._startup = bool(startup_on())

        def on(fn):
            return lambda icon, item: call(fn)

        def startup():
            toggle_startup()
            self._startup = bool(startup_on())
            self.icon.update_menu()
        item = pystray.MenuItem
        menu = pystray.Menu(
            item(f"Open {APP_NAME}", on(show), default=True),
            item(lambda _: self.status, None, enabled=False),
            pystray.Menu.SEPARATOR,
            item("Check repositories now", on(check_now)),
            item("Start when the computer turns on", on(startup), checked=lambda _: self._startup),
            pystray.Menu.SEPARATOR,
            item("Quit", on(quit_app)))
        options = {}
        if sys.platform == "darwin":  # share the window's event loop
            import AppKit
            options["darwin_nsapplication"] = AppKit.NSApplication.sharedApplication()
        self.icon = pystray.Icon("gitprotector", self.good, APP_NAME, menu, **options)
        self.icon.run_detached()

    def update(self, protected: bool, startup: bool) -> None:
        text = "Protection is on" if protected else "Protection is OFF"
        if (text, startup) == (self.status, self._startup):
            return
        self.status, self._startup = text, startup
        self.icon.icon = self.good if protected else self.bad
        self.icon.title = f"{APP_NAME}: {text}"
        self.icon.update_menu()

    def stop(self) -> None:
        self.icon.stop()


def start(**callbacks) -> Tray | None:
    if os.environ.get("GITPROTECTOR_NO_TRAY"):
        return None
    try:
        return Tray(**callbacks)
    except Exception as exc:  # no pystray, no display, no tray support
        print(f"{APP_NAME}: no tray icon ({exc})", file=sys.stderr)
        return None
