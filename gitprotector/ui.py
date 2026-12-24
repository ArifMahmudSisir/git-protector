"""The look of the window: colors, rounded shapes, side menu, tables and the step-by-step progress panel.

Plain Tkinter. The rounded shapes are small pictures drawn here, so no picture files or extra packages are needed.
"""

from __future__ import annotations

import base64
import math
import os
import struct
import sys
import tkinter as tk
import zlib
from tkinter import font as tkfont
from tkinter import ttk

BG = "#f3f7f4"
CARD = "#ffffff"
TEXT = "#14251d"
MUTED = "#556a5f"
LINE = "#d3dfd7"
BAND = "#e4eee7"
SIDE = "#10231b"
SIDE_HOVER = "#1b3529"
SIDE_ON = "#25493a"
SIDE_TEXT = "#c3d6cb"
GREEN = "#0f6f50"
GREEN_DARK = "#0b5840"
RED = "#b92d27"
AMBER = "#96530a"
SEV_COLORS = {"critical": RED, "high": "#b8460f", "medium": AMBER, "info": MUTED}
STATE_COLORS = {"done": GREEN, "running": GREEN, "error": RED, "stopped": AMBER, "waiting": "#a9bab0"}

_scale = 1.0


def px(n: float) -> int:
    """Pixels on this screen for a size designed at 96 dpi."""
    return max(1, round(n * _scale))


# ---------------------------------------------------------------- small pictures

def _rrect(x0, y0, x1, y1, r):
    cx, cy, hw, hh = (x0 + x1) / 2, (y0 + y1) / 2, (x1 - x0) / 2 - r, (y1 - y0) / 2 - r

    def dist(x, y):
        dx, dy = abs(x - cx) - hw, abs(y - cy) - hh
        return math.hypot(max(dx, 0), max(dy, 0)) + min(max(dx, dy), 0) - r
    return dist


def _lines(width, *points):
    def dist(x, y):
        best = 1e9
        for (ax, ay), (bx, by) in zip(points, points[1:]):
            dx, dy = bx - ax, by - ay
            t = max(0, min(1, ((x - ax) * dx + (y - ay) * dy) / ((dx * dx + dy * dy) or 1)))
            best = min(best, math.hypot(x - ax - t * dx, y - ay - t * dy))
        return best - width / 2
    return dist


def _arc(c, r, width, start, sweep):
    def dist(x, y):
        angle = (math.atan2(y - c, x - c) - start) % math.tau
        return abs(math.hypot(x - c, y - c) - r) - width / 2 if angle <= sweep else 1e9
    return dist


def picture(w, h, *layers, grow=(0, 0)) -> tk.PhotoImage:
    """Layers are (distance function, color), drawn in order with smooth edges on a clear background.
    ``grow`` repeats the middle column and row that many extra times."""
    rows = []
    colors = [(fn, *(int(c[i:i + 2], 16) for i in (1, 3, 5))) for fn, c in layers]
    for y in range(h):
        row = bytearray()
        for x in range(w):
            r = g = b = a = 0.0
            for fn, lr, lg, lb in colors:
                k = max(0.0, min(1.0, 0.5 - fn(x + .5, y + .5)))
                if k:
                    out = k + a * (1 - k)
                    r, g, b = ((n * k + o * a * (1 - k)) / out for n, o in ((lr, r), (lg, g), (lb, b)))
                    a = out
            row += bytes((round(r), round(g), round(b), round(a * 255)))
        half = w // 2 * 4
        rows.append(b"\0" + bytes(row[:half] + row[half:half + 4] * grow[0] + row[half:]))
    rows[h // 2:h // 2] = [rows[h // 2]] * grow[1]

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w + grow[0], h + grow[1], 8, 6, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(b"".join(rows))) + chunk(b"IEND", b""))
    return tk.PhotoImage(data=base64.b64encode(png))


def _box(fill, edge=None, radius=6, width=1.0, size=None, grow=(300, 60)):
    """A rounded box that ttk stretches to any size. It does that by repeating the middle, one draw per
    copy, so a small middle makes large boxes extremely slow: hence ``grow``."""
    r = px(radius)
    n = size or 2 * r + 4
    if not edge:
        return picture(n, n, (_rrect(0, 0, n, n, r), fill), grow=grow)
    w = max(1, round(width * _scale))
    return picture(n, n, (_rrect(0, 0, n, n, r), edge), (_rrect(w, w, n - w, n - w, max(1, r - w)), fill), grow=grow)


def step_picture(state, turn=0.0) -> tk.PhotoImage:
    n, color = px(20), STATE_COLORS[state]
    c = n / 2
    circle = _rrect(1, 1, n - 1, n - 1, c - 1)
    if state == "waiting":
        return picture(n, n, (circle, color), (_rrect(1 + px(2), 1 + px(2), n - 1 - px(2), n - 1 - px(2), c - 1 - px(2)), CARD))
    if state == "running":
        w = 2.6 * _scale
        return picture(n, n, (_arc(c, c - 1 - w / 2, w, 0, math.tau), BAND),
                       (_arc(c, c - 1 - w / 2, w, turn, math.tau * .3), color))
    u, w = n / 20, 2.2 * _scale
    marks = {"done": [((5.8, 10.4), (8.8, 13.3), (14.2, 7.2))], "error": [((7, 7), (13, 13)), ((13, 7), (7, 13))],
             "stopped": [((7, 10), (13, 10))]}[state]
    return picture(n, n, (circle, color), *((_lines(w, *[(x * u, y * u) for x, y in m]), "#ffffff") for m in marks))


def warning_picture(size) -> tk.PhotoImage:
    n, c = size, size / 2
    return picture(n, n, (_rrect(0, 0, n, n, c), RED), (_lines(n * .1, (c, n * .26), (c, n * .56)), "#ffffff"),
                   (_lines(n * .12, (c, n * .74), (c, n * .741)), "#ffffff"))


# ---------------------------------------------------------------- style

def setup(root: tk.Tk) -> tuple:
    """Style every widget. Returns the base font."""
    global _scale
    _scale = max(1.0, float(root.tk.call("tk", "scaling")) * 72 / 96)
    s = ttk.Style(root)
    s.theme_use("clam")
    base = (("Segoe UI", 10) if os.name == "nt" else ("Helvetica Neue", 13) if sys.platform == "darwin"
            else ("DejaVu Sans", 10))
    if sys.platform == "darwin":  # points are pixels there
        _scale = 1.0
    name, size = base
    root.configure(bg=BG)
    keep = root._pictures = []  # Tk forgets pictures that Python lets go of

    def box(*args, **kw):
        keep.append(_box(*args, **kw))
        return keep[-1]

    s.configure(".", background=BG, foreground=TEXT, font=base, bordercolor=LINE, focuscolor=GREEN,
                lightcolor=CARD, darkcolor=CARD, troughcolor=BAND, selectbackground=GREEN, selectforeground="#ffffff")
    s.configure("TFrame", background=BG)
    s.configure("Inner.TFrame", background=CARD)
    s.element_create("Card.face", "image", box(CARD, LINE, 10, grow=(600, 300)), border=px(11),
                     width=px(22), height=px(22), sticky="nsew")
    s.layout("Card.TFrame", [("Card.face", {"sticky": "nsew"})])
    s.configure("Card.TLabel", background=CARD)
    s.configure("Muted.TLabel", foreground=MUTED, background=CARD)
    s.configure("Page.TLabel", foreground=MUTED, background=BG)
    s.configure("Title.TLabel", font=(name, size + 9, "bold"))
    s.configure("H.TLabel", font=(name, size + 2, "bold"), background=CARD)
    s.configure("Big.TLabel", font=(name, size + 6, "bold"), background=CARD)
    s.configure("Bold.TLabel", font=(name, size, "bold"), background=CARD)
    s.configure("Small.TLabel", font=(name, size - 1), foreground=MUTED, background=CARD)

    def button(style, normal, hover, down, off, ring):
        element = style.replace("TButton", "face")
        s.element_create(element, "image", box(*normal), ("disabled", box(*off)), ("pressed", box(*down)),
                         ("active", box(*hover)), ("focus", box(normal[0], ring, 6, 2)), border=px(7),
                         width=px(14), height=px(14), padding=0, sticky="nsew")
        s.layout(style, [(element, {"sticky": "nsew", "children": [
            ("Button.padding", {"sticky": "nsew", "children": [("Button.label", {"sticky": "nsew"})]})]})])
    button("TButton", (CARD, "#b9cbc0"), (BAND, "#93ac9d"), (LINE, "#93ac9d"), (BG, LINE), GREEN)
    s.configure("TButton", padding=(px(14), px(8)), foreground=TEXT, anchor="center")
    s.map("TButton", foreground=[("disabled", "#93a399")], background=[])
    button("Accent.TButton", (GREEN, GREEN), (GREEN_DARK, GREEN_DARK), ("#08412f", "#08412f"), (LINE, LINE), "#7fd0b1")
    s.configure("Accent.TButton", font=(name, size, "bold"), foreground="#ffffff", padding=(px(16), px(8)))
    s.map("Accent.TButton", foreground=[("disabled", "#75877c")])
    button("Danger.TButton", (CARD, "#dbaeab"), ("#fbeeed", RED), ("#f3d7d5", RED), (BG, LINE), RED)
    s.configure("Danger.TButton", foreground=RED)
    s.map("Danger.TButton", foreground=[("disabled", "#93a399")])
    for style in ("Card.TButton", "Card.Accent.TButton"):  # same buttons, on white
        s.configure(style, background=CARD)
    s.element_create("Nav.face", "image", box(SIDE), ("selected", box(SIDE_ON)), ("active", box(SIDE_HOVER)),
                     ("focus", box(SIDE, SIDE_TEXT)), border=px(7), width=px(14), height=px(14), padding=0, sticky="nsew")
    s.layout("Nav.TButton", [("Nav.face", {"sticky": "nsew", "children": [
        ("Button.padding", {"sticky": "nsew", "children": [("Button.label", {"sticky": "nsew"})]})]})])
    s.configure("Nav.TButton", background=SIDE, foreground=SIDE_TEXT, anchor="w", padding=(px(14), px(10)),
                font=(name, size + 1))
    s.map("Nav.TButton", foreground=[("selected", "#ffffff"), ("active", "#ffffff")])

    def mark(kind, on, edge):
        n = px(18)
        r = n / 2 if kind == "radio" else px(4)
        layers = [(_rrect(0, 0, n, n, r), edge)]
        w = px(1.5)
        if not on:
            layers.append((_rrect(w, w, n - w, n - w, r - w), CARD))
        elif kind == "radio":
            layers.append((_rrect(n * .3, n * .3, n * .7, n * .7, n * .2), CARD))
        else:
            layers.append((_lines(2 * _scale, (n * .25, n * .52), (n * .43, n * .7), (n * .76, n * .32)), CARD))
        keep.append(picture(n + px(8), n, *layers))  # the clear part on the right is the gap before the text
        return keep[-1]
    for kind, style in (("check", "TCheckbutton"), ("radio", "TRadiobutton")):
        s.element_create(f"{kind}.mark", "image", mark(kind, False, "#8aa295"), ("selected", mark(kind, True, GREEN)),
                         ("focus", mark(kind, False, GREEN)), ("active", mark(kind, False, GREEN)), sticky="w")
        s.layout(style, [("Checkbutton.padding", {"sticky": "nsew", "children": [
            (f"{kind}.mark", {"side": "left", "sticky": ""}), ("Checkbutton.label", {"side": "left", "sticky": "nsew"})]})])
        s.configure(style, background=CARD, padding=(0, px(3)))
        s.map(style, background=[], foreground=[("disabled", MUTED)])
        s.configure(f"Page.{style}", background=BG)

    s.element_create("Field.face", "image", box(CARD, "#b9cbc0"), ("focus", box(CARD, GREEN, 6, 2)), border=px(7),
                     width=px(14), height=px(14), padding=0, sticky="nsew")
    s.layout("TEntry", [("Field.face", {"sticky": "nsew", "children": [
        ("Entry.padding", {"sticky": "nsew", "children": [("Entry.textarea", {"sticky": "nsew"})]})]})])
    s.configure("TEntry", padding=(px(9), px(8)))
    s.configure("TSpinbox", padding=(px(6), px(4)), arrowsize=px(12), background=BAND, fieldbackground=CARD)

    s.element_create("Bar.trough", "image", box(BAND, None, 4, size=px(8) + 2, grow=(600, 0)), border=px(4),
                     width=px(8), sticky="ew")
    s.element_create("Bar.pbar", "image", box(GREEN, None, 4, size=px(8) + 2, grow=(600, 0)), border=px(4),
                     width=px(8), sticky="ew")
    s.layout("Horizontal.TProgressbar", [("Bar.trough", {"sticky": "ew", "children": [
        ("Bar.pbar", {"side": "left", "sticky": "ns"})]})])
    s.configure("Horizontal.TProgressbar", background=CARD)

    line = tkfont.Font(root, font=base).metrics("linespace")
    s.layout("Treeview", [("Treeview.treearea", {"sticky": "nsew"})])
    s.configure("Treeview", rowheight=line + px(12), fieldbackground=CARD, background=CARD, borderwidth=0)
    s.map("Treeview", background=[("selected", "#cfe5d9")], foreground=[])
    s.configure("Treeview.Heading", font=(name, size - 1, "bold"), background=BAND, foreground=MUTED, relief="flat",
                padding=(px(8), px(7)), borderwidth=0)
    s.configure("Treeview.Cell", padding=(px(4), 0))
    s.map("Treeview.Heading", background=[("active", LINE)])
    s.layout("Vertical.TScrollbar", [("Vertical.Scrollbar.trough", {"sticky": "ns", "children": [
        ("Vertical.Scrollbar.thumb", {"expand": "1", "sticky": "nsew"})]})])
    s.configure("Vertical.TScrollbar", troughcolor=CARD, background="#b9cbc0", bordercolor=CARD, lightcolor="#b9cbc0",
                darkcolor="#b9cbc0", arrowsize=px(11), gripcount=0)
    s.map("Vertical.TScrollbar", background=[("disabled", CARD), ("active", "#93ac9d")],
          lightcolor=[("disabled", CARD)], darkcolor=[("disabled", CARD)])
    return base


def card(parent, padding=16) -> ttk.Frame:
    return ttk.Frame(parent, style="Card.TFrame", padding=px(padding))


def wrap(label):
    """Keep a label's text wrapped to the width it gets."""
    label.bind("<Configure>", lambda e: label.configure(wraplength=max(px(120), e.width)))
    return label


def dialog(parent, title: str, heading: str, text="", details="", ok="OK", cancel="", danger=False) -> bool:
    """A message or question that always fits the screen: ``details`` scrolls, the buttons stay visible.
    Returns True only if the ``ok`` button was chosen."""
    top = parent.winfo_toplevel()
    win = tk.Toplevel(top, bg=BG)
    win.withdraw()
    win.title(title)
    screen_w, screen_h = win.winfo_screenwidth(), win.winfo_screenheight()
    w = min(px(680), screen_w - px(40))
    answer = []

    def close(value):
        answer.append(value)
        win.destroy()

    # Packed first, so a long message can never push the buttons out of the window.
    bar = ttk.Frame(win, padding=(px(20), px(12)))
    bar.pack(side="bottom", fill="x")
    yes = ttk.Button(bar, text=ok, style="Danger.TButton" if danger else "Accent.TButton", command=lambda: close(True))
    yes.pack(side="right")
    first = yes
    if cancel:
        no = ttk.Button(bar, text=cancel, command=lambda: close(False))
        no.pack(side="right", padx=px(8))
        first = no if danger else yes
    body = ttk.Frame(win, padding=(px(20), px(18), px(20), 0))
    body.pack(fill="both", expand=True)
    ttk.Label(body, text=heading, font=("TkDefaultFont", 12, "bold"), wraplength=w - px(44), justify="left"
              ).pack(anchor="w", pady=(0, px(8)))
    if text:
        ttk.Label(body, text=text, wraplength=w - px(44), justify="left").pack(anchor="w", pady=(0, px(10)))
    if details:
        lines = details.count("\n") + 1
        frame = ttk.Frame(body)
        frame.pack(fill="both", expand=True)
        box = tk.Text(frame, wrap="word", height=min(max(lines, 3), 14), width=20, relief="flat", bg=CARD, fg=TEXT,
                      font=ttk.Style(win).lookup(".", "font"), padx=px(10), pady=px(8))
        scroll = ttk.Scrollbar(frame, orient="vertical", command=box.yview)
        box.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        box.pack(side="left", fill="both", expand=True)
        box.insert("1.0", details)
        box.configure(state="disabled")
    win.update_idletasks()
    h = min(win.winfo_reqheight(), screen_h - px(110))  # room for the title bar and the taskbar
    if top.winfo_viewable():
        win.transient(top)
        x, y = top.winfo_rootx() + (top.winfo_width() - w) // 2, top.winfo_rooty() + (top.winfo_height() - h) // 2
        if 0 <= top.winfo_rootx() < screen_w:  # on a second monitor, stay with the main window
            x = max(0, min(x, screen_w - w))
        y = max(0, min(y, screen_h - h - px(90)))
    else:
        x, y = (screen_w - w) // 2, max(0, (screen_h - h) // 3)
    win.geometry(f"{w}x{h}{x:+d}{y:+d}")
    win.protocol("WM_DELETE_WINDOW", lambda: close(False))
    win.bind("<Escape>", lambda e: close(False))
    for b in bar.winfo_children():
        b.bind("<Return>", lambda e: e.widget.invoke())
    win.deiconify()
    win.lift()
    win.wait_visibility()
    win.grab_set()
    first.focus_force()
    top.wait_window(win)
    return bool(answer and answer[0])


def tail(path: str, room=46) -> str:
    """The end of a long path, where the file name is."""
    return path if len(path) <= room else "..." + path[3 - room:]


def count(n: int, one: str, many: str = "") -> str:
    return f"{n:,} {one if n == 1 else many or one + 's'}"


class Pages:
    """Side menu on the left, one page at a time on the right."""

    def __init__(self, root, brand: str, icon):
        side = self.side = tk.Frame(root, bg=SIDE, width=px(212))
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        top = tk.Frame(side, bg=SIDE)
        top.pack(fill="x", padx=px(18), pady=(px(20), px(12)))
        if icon:
            tk.Label(top, image=icon, bg=SIDE).pack(side="left", padx=(0, px(10)))
        big = tkfont.Font(root, font=ttk.Style(root).lookup("H.TLabel", "font"))
        tk.Label(top, text=brand, bg=SIDE, fg="#ffffff", font=big).pack(side="left")
        self.menu = tk.Frame(side, bg=SIDE)
        self.menu.pack(fill="x", padx=px(10), pady=(px(6), 0))
        self.foot = tk.Frame(side, bg=SIDE)
        self.foot.pack(side="bottom", fill="x", padx=px(10), pady=px(12))
        self.body = ttk.Frame(root, padding=(px(24), px(18), px(24), px(18)))
        self.body.pack(side="left", fill="both", expand=True)
        self.pages: list = []
        self.current = None

    def add(self, name: str, about: str) -> ttk.Frame:
        page = ttk.Frame(self.body)
        ttk.Label(page, text=name, style="Title.TLabel").pack(anchor="w")
        wrap(ttk.Label(page, text=about, style="Page.TLabel")).pack(fill="x", pady=(px(2), px(14)))
        i = len(self.pages)
        button = ttk.Button(self.menu, text=name, style="Nav.TButton", command=lambda: self.select(i))
        button.pack(fill="x", pady=px(1))
        self.pages.append((page, button, name))
        if i == 0:
            self.select(0)
        return page

    def select(self, i: int) -> None:
        if self.current is not None:
            page, button, _ = self.pages[self.current]
            page.pack_forget()
            button.state(["!selected"])
        self.current = i
        page, button, _ = self.pages[i]
        page.pack(fill="both", expand=True)
        button.state(["selected"])

    def badge(self, page, text: str) -> None:
        """Short note after a page's name in the menu, such as how far its scan is."""
        for frame, button, name in self.pages:
            if frame is page:
                button.configure(text=f"{name}   {text}" if text else name)


class Table(ttk.Treeview):
    """A table in a card, with a scroll bar and a line of text while it is empty."""

    def __init__(self, parent, columns, empty="", **kw):
        self.box = card(parent, 2)
        super().__init__(self.box, columns=[c for c, _, _ in columns], show="headings", **kw)
        bar = ttk.Scrollbar(self.box, orient="vertical", command=self.yview)
        self.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y", padx=(0, px(3)), pady=px(6))
        self.pack(side="left", fill="both", expand=True, padx=(px(4), 0), pady=px(4))
        for c, width, label in columns:
            self.heading(c, text=label, anchor="w")
            self.column(c, width=px(width), minwidth=px(60), anchor="w")
        self.note = ttk.Label(self, text=empty, style="Muted.TLabel", justify="center")
        self.bind("<Control-a>", lambda e: self.select_all())
        self.bind("<Command-a>" if sys.platform == "darwin" else "<Control-A>", lambda e: self.select_all())
        self.all_btn = None
        self.bind("<<TreeviewSelect>>", lambda e: self._label(), add=True)
        self._refresh()

    def insert(self, *args, **kw):
        self.after_idle(self._refresh)
        return super().insert(*args, **kw)

    def delete(self, *items):
        super().delete(*items)
        self.after_idle(self._refresh)

    def select_all(self):
        """Select every row; if all are selected already, select none."""
        rows = self.get_children()
        self.selection_set(() if len(self.selection()) == len(rows) else rows)
        return "break"

    def all_button(self, parent) -> ttk.Button:
        self.all_btn = ttk.Button(parent, command=self.select_all)
        self._label()
        return self.all_btn

    def _label(self):
        if self.all_btn and self.all_btn.winfo_exists():
            n, chosen = len(self.get_children()), len(self.selection())
            self.all_btn.configure(text=f"Select none ({n:,})" if n and chosen == n else f"Select all ({n:,})",
                                   state="normal" if n else "disabled")

    def _refresh(self):
        if not self.winfo_exists():
            return
        self._label()
        if self.get_children():
            self.note.place_forget()
        else:
            self.note.place(relx=.5, rely=.5, anchor="center")


# ---------------------------------------------------------------- progress

def clock(seconds: float) -> str:
    m, s = divmod(int(seconds), 60)
    return f"{m // 60}:{m % 60:02}:{s:02}" if m >= 60 else f"{m}:{s:02}"


def count_text(state, done, total) -> str:
    """The small line under a step's name."""
    if state == "waiting":
        return "Waiting"
    if state == "error":
        return "Failed"
    if state == "stopped":
        return "Stopped"
    if state == "done":
        return f"{int(done):,} done" if done else "Done"
    if total and done != int(done):  # several parts that are each worked through
        return f"{done / total:.0%}"
    if total:
        return f"{int(done):,} of {total:,}"
    return f"{int(done):,} so far" if done else "Working..."


class StepPanel(ttk.Frame):
    """Says what a page is doing: a bar, every step with its state, and the file or repository of this moment.

    When nothing runs it is one line of text (``message``). If two jobs overlap, the newest unfinished one shows.
    """

    def __init__(self, parent, on_badge=lambda text: None):
        super().__init__(parent, style="Card.TFrame", padding=(px(16), px(11)))
        self.on_badge = on_badge
        self.jobs: list = []
        self.shown = self.drawn_for = None
        self.ticking = False
        self.turn = 0
        root = self.winfo_toplevel().nametowidget(".")
        if not hasattr(root, "_step_pictures"):
            root._step_pictures = {s: step_picture(s) for s in ("waiting", "done", "error", "stopped")}
            root._spinner = [step_picture("running", math.tau * i / 12) for i in range(12)]
        self.pictures, self.spinner = root._step_pictures, root._spinner
        top = ttk.Frame(self, style="Inner.TFrame")
        top.pack(fill="x")
        self.clock = ttk.Label(top, style="Muted.TLabel")
        self.clock.pack(side="right", anchor="n", padx=(px(12), 0))
        self.head = wrap(ttk.Label(top, style="Card.TLabel", justify="left"))
        self.head.pack(side="left", fill="x", expand=True)
        self.bar = ttk.Progressbar(self, maximum=1000)
        self.row = ttk.Frame(self, style="Inner.TFrame")
        self.detail = ttk.Label(self, style="Small.TLabel", width=1, anchor="w")
        self.small = tkfont.Font(root, font=ttk.Style(root).lookup("Small.TLabel", "font"))
        self.text, self.color = "", MUTED

    def message(self, text, color=MUTED):
        """The line to show when nothing is running."""
        self.text, self.color = text, color
        if self.shown is None or self.shown.state != "running":
            self.head.configure(text=text, foreground=color, style="Card.TLabel")

    def start(self, job):
        self.jobs.append(job)
        if not self.ticking:
            self.ticking = True
            self._tick()

    def finish(self, job, text, color=GREEN, state="done"):
        job.finish(state)
        if not self.winfo_exists():
            return
        self.jobs = [j for j in self.jobs if j is not job]
        self.text, self.color = text, color
        if not self.jobs:
            self.shown = job
            self._draw(job)
            self.message(text, color)
            self.clock.configure(text=f"Took {clock(job.seconds)}")
            self.detail.pack_forget()
            if job.total or job.part_total:  # steps of the last repository only: would mislead now
                self.row.pack_forget()
            if state == "done":
                self.bar.pack_forget()
                if not (job.total or job.part_total):
                    self.row.pack_configure(pady=(px(10), 0))
            self.on_badge("")

    def _tick(self):
        if not self.winfo_exists() or not self.jobs:
            self.ticking = False
            return
        self.turn += 1
        self.shown = self.jobs[-1]
        self._draw(self.shown)
        self.after(100, self._tick)

    def _columns(self, job):
        self.drawn_for = job
        for w in self.row.winfo_children():
            w.destroy()
        self.cells = []
        for i, (_, label, _) in enumerate(job.steps):
            self.row.columnconfigure(i, weight=1, uniform="steps")
            cell = ttk.Frame(self.row, style="Inner.TFrame")
            cell.grid(row=0, column=i, sticky="w")
            icon = ttk.Label(cell, style="Card.TLabel")
            icon.pack(side="left", anchor="n", padx=(0, px(8)), pady=(px(2), 0))
            name = ttk.Label(cell, text=label, style="Bold.TLabel")
            name.pack(anchor="w")
            state = ttk.Label(cell, style="Small.TLabel")
            state.pack(anchor="w")
            self.cells.append((icon, name, state))
        for i in range(len(job.steps), 8):
            self.row.columnconfigure(i, weight=0, uniform="")

    def _draw(self, job):
        if self.drawn_for is not job:
            self._columns(job)
            for w in (self.bar, self.row, self.detail):  # keep their order
                w.pack_forget()
            self.bar.pack(fill="x", pady=(px(9), px(11)))
            self.row.pack(fill="x")
            self.detail.pack(fill="x", pady=(px(8), 0))
        share = job.fraction()
        self.head.configure(text=job.heading(), foreground=TEXT, style="Bold.TLabel")
        found = count(job.findings, "finding") + "   " if job.findings else ""
        self.clock.configure(text=f"{found}{share:.0%}   {clock(job.seconds)}")
        self.bar.configure(value=share * 1000)
        for i, (icon, name, small) in enumerate(self.cells):
            state = job.step_state(i)
            icon.configure(image=self.spinner[self.turn % 12] if state == "running" else self.pictures[state])
            name.configure(foreground=MUTED if state == "waiting" else TEXT)
            small.configure(text=count_text(state, *job.counts.get(job.keys[i], (0, 0))))
        self.detail.configure(text=self._fit(job.detail))
        self.on_badge(f"{share:.0%}")

    def _fit(self, text):
        """Keep the end of a long path: that is the part that changes."""
        room = self.detail.winfo_width() - px(4)
        if room < 50 or self.small.measure(text) <= room:
            return text
        low, high = 0, len(text)
        while low < high:
            mid = (low + high) // 2
            if self.small.measure("..." + text[mid:]) <= room:
                high = mid
            else:
                low = mid + 1
        return "..." + text[low:]
