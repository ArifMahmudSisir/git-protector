"""Desktop app (Tkinter: ships with Python on Windows and Linux)."""

from __future__ import annotations

import os
import queue
import shutil
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import APP_NAME, AUTHOR, __version__, autostart, config, fullscan, github, hooks, remediate, scanner, selfcheck, tray, watcher
from .rules import Finding

BG = "#f6f7f9"
CARD = "#ffffff"
TEXT = "#1d2433"
MUTED = "#667085"
GREEN = "#12805c"
RED = "#c2312c"
AMBER = "#b25e09"
SEV_COLORS = {"critical": RED, "high": "#d4561c", "medium": AMBER}

ALERT_TYPES = {"push_blocked", "fetch_blocked", "forced_update", "local_malware", "remote_malware", "self_tampered"}
EVENT_LABELS = {
    "push_blocked": "Push blocked", "fetch_blocked": "Incoming update blocked",
    "forced_update": "Remote history rewritten", "push_allowed": "Flagged push allowed",
    "push_warning": "Push warning", "fetch_warning": "Incoming warning", "protection_on": "Protection on",
    "protection_off": "Protection off", "error": "Error", "scan": "Scan",
    "local_malware": "Malware in your project files", "self_tampered": "Git Protector was tampered with",
    "remote_malware": "Malware on the remote (GitHub) only", "remediated": "Cleaned", "restored": "Restored from quarantine",
}
SEVERITY_CHOICES = [("critical", "Critical only"), ("high", "High and critical (recommended)"),
                    ("medium", "Medium and above (strict)")]


def _find_repos(root: str, max_depth=5) -> list[str]:
    found = []
    skip = {"node_modules", ".venv", "venv", "__pycache__", "AppData", "$RECYCLE.BIN"}

    def walk(path, depth):
        if os.path.exists(os.path.join(path, ".git")):
            found.append(os.path.abspath(path))
            return
        if depth >= max_depth:
            return
        try:
            for e in os.scandir(path):
                if e.is_dir(follow_symlinks=False) and e.name not in skip and not e.name.startswith("."):
                    walk(e.path, depth + 1)
        except OSError:
            pass

    walk(root, 0)
    return found


class App:
    def __init__(self, root: tk.Tk, minimized=False):
        self.root = root
        self.q: queue.Queue = queue.Queue()
        self.cfg = config.load()
        self.repo_state: dict[str, dict] = {}
        self.wake = threading.Event()
        self.last_watch = "never"
        self.alerted: set = set()

        root.title(f"{APP_NAME}")
        h = min(760, root.winfo_screenheight() - 80)
        root.geometry(f"1100x{h}")
        root.minsize(860, 540)
        root.configure(bg=BG)
        self._style()
        self._build()

        events, self.offset = config.read_events(0)
        for ev in events[-300:]:
            self._add_event_row(ev)
        self._first_run_autostart()
        self.tray = tray.start(call=lambda fn: self.q.put(("call", fn)), show=self.show_window,
                               check_now=self.check_now, toggle_startup=self._tray_autostart,
                               startup_on=autostart.is_enabled, quit_app=self.quit_app)
        if sys.platform == "darwin":  # Dock icon click and Cmd+Q
            root.createcommand("tk::mac::ReopenApplication", self.show_window)
            root.createcommand("tk::mac::Quit", self.quit_app)
        self.refresh_status()
        self.refresh_repos()

        threading.Thread(target=self._watch_loop, daemon=True).start()
        root.after(300, self._pump)
        root.after(2000, self._poll_events)
        # Closing the window keeps protection running in the background (watcher + alerts).
        root.protocol("WM_DELETE_WINDOW", self.hide_to_background)
        if minimized:
            root.withdraw()

    # ------------------------------------------------------------ look

    def _style(self):
        s = ttk.Style(self.root)
        s.theme_use("clam")
        base = (("Segoe UI", 10) if os.name == "nt" else ("Helvetica Neue", 13) if sys.platform == "darwin"
                else ("DejaVu Sans", 10))
        self.font = base
        s.configure(".", background=BG, foreground=TEXT, font=base)
        s.configure("TFrame", background=BG)
        s.configure("Card.TFrame", background=CARD, relief="solid", borderwidth=1)
        s.configure("Card.TLabel", background=CARD)
        s.configure("Muted.TLabel", foreground=MUTED, background=CARD)
        s.configure("Title.TLabel", font=(base[0], 18, "bold"), background=BG)
        s.configure("H.TLabel", font=(base[0], 12, "bold"), background=CARD)
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", padding=(16, 8), font=(base[0], 10, "bold"))
        s.configure("Treeview", rowheight=26, fieldbackground=CARD, background=CARD)
        s.configure("Treeview.Heading", font=(base[0], 10, "bold"))
        s.configure("Accent.TButton", font=(base[0], 10, "bold"), padding=(14, 6))
        s.configure("TButton", padding=(10, 5))
        s.configure("TCheckbutton", background=CARD)
        s.configure("TRadiobutton", background=CARD)

    def _card(self, parent, **pack):
        f = ttk.Frame(parent, style="Card.TFrame", padding=16)
        f.pack(fill="x", pady=(0, 12), **pack)
        return f

    # ------------------------------------------------------------ layout

    def _build(self):
        top = ttk.Frame(self.root, padding=(20, 16, 20, 8))
        top.pack(fill="x")
        ttk.Label(top, text=APP_NAME, style="Title.TLabel").pack(side="left")
        self.pill = tk.Label(top, text="", font=(self.font[0], 11, "bold"), fg="white", padx=14, pady=4)
        self.pill.pack(side="left", padx=14)
        ttk.Label(top, text=f"v{__version__} by {AUTHOR}", foreground=MUTED).pack(side="right")
        ttk.Button(top, text="Quit Git Protector", command=self.quit_app).pack(side="right", padx=12)

        nb = ttk.Notebook(self.root)
        nb.pack(fill="both", expand=True, padx=20, pady=(4, 16))
        self.nb = nb
        self._tab_overview(nb)
        self._tab_repos(nb)
        self._tab_scan(nb)
        self._tab_fullscan(nb)
        self._tab_github(nb)
        self._tab_quarantine(nb)
        self._tab_activity(nb)

    def _tab_overview(self, nb):
        tab = ttk.Frame(nb, padding=(0, 14, 0, 0))
        nb.add(tab, text="Protection")

        card = self._card(tab)
        row = ttk.Frame(card, style="Card.TFrame", borderwidth=0)
        row.pack(fill="x")
        left = ttk.Frame(row, style="Card.TFrame", borderwidth=0)
        left.pack(side="left", fill="x", expand=True)
        self.status_title = ttk.Label(left, text="", style="H.TLabel")
        self.status_title.pack(anchor="w")
        self.status_lines = ttk.Label(left, text="", style="Muted.TLabel", justify="left", wraplength=760)
        self.status_lines.pack(anchor="w", pady=(6, 0))
        self.toggle_btn = ttk.Button(row, text="", style="Accent.TButton", command=self.toggle_protection)
        self.toggle_btn.pack(side="right", padx=(12, 0))

        st = self._card(tab)
        ttk.Label(st, text="Settings", style="H.TLabel").grid(row=0, column=0, sticky="w", columnspan=3)
        ttk.Label(st, text="Block when a finding is:", style="Card.TLabel").grid(row=1, column=0, sticky="nw", pady=(10, 0))
        self.sev_var = tk.StringVar(value=self.cfg["block_severity"])
        for i, (val, label) in enumerate(SEVERITY_CHOICES):
            ttk.Radiobutton(st, text=label, value=val, variable=self.sev_var, command=self.save_settings).grid(
                row=1 + i, column=1, sticky="w", pady=(10 if i == 0 else 0, 0))
        self.forced_var = tk.BooleanVar(value=self.cfg["block_forced_updates"])
        ttk.Checkbutton(st, text="Also refuse remote force-pushes that contain no detected malware",
                        variable=self.forced_var, command=self.save_settings).grid(row=4, column=1, sticky="w", pady=(8, 0))
        ttk.Label(st, text="Check watched repos every:", style="Card.TLabel").grid(row=5, column=0, sticky="w", pady=(10, 0))
        iv = ttk.Frame(st, style="Card.TFrame", borderwidth=0)
        iv.grid(row=5, column=1, sticky="w", pady=(10, 0))
        self.interval_var = tk.StringVar(value=str(self.cfg["watch_interval_min"]))
        sp = ttk.Spinbox(iv, from_=1, to=1440, width=6, textvariable=self.interval_var, command=self.save_settings)
        sp.pack(side="left")
        sp.bind("<FocusOut>", lambda e: self.save_settings())
        ttk.Label(iv, text="minutes", style="Card.TLabel").pack(side="left", padx=6)
        self.autostart_var = tk.BooleanVar(value=autostart.is_enabled())
        ttk.Checkbutton(st, text="Start when the computer turns on (runs in the tray, no window)", variable=self.autostart_var,
                        command=self.toggle_autostart).grid(row=6, column=1, sticky="w", pady=(10, 0))

        info = self._card(tab)
        ttk.Label(info, text="Keep in mind", style="H.TLabel").pack(anchor="w")
        help_lbl = ttk.Label(info, style="Muted.TLabel", justify="left", wraplength=900, text=(
            "- Closing this window keeps it running in the background (watched repos are checked, alerts pop "
            "up). 'Quit Git Protector' stops it. Git's push/fetch/pull/clone checks work even when it is closed.\n"
            "- A stolen GitHub login lets someone push from their own computer; Git Protector stops those commits "
            "reaching you. On GitHub, turn on 2FA and block force pushes to main to stop the push itself.\n"
            "- It checks git traffic and files, not other network connections (that is a firewall's job). "
            "Repos with their own core.hooksPath (husky) are marked in Repositories and still watched."
        ))
        help_lbl.pack(anchor="w", pady=(6, 0), fill="x")
        info.bind("<Configure>", lambda e: help_lbl.configure(wraplength=max(400, e.width - 40)))

    def _tab_repos(self, nb):
        tab = ttk.Frame(nb, padding=(0, 14, 0, 0))
        nb.add(tab, text="Repositories")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, 8))
        ttk.Button(bar, text="Add repository...", command=self.add_repo).pack(side="left")
        ttk.Button(bar, text="Find repositories in folder...", command=self.find_repos).pack(side="left", padx=6)
        ttk.Button(bar, text="Remove", command=self.remove_repo).pack(side="left")
        ttk.Button(bar, text="Check remotes now", style="Accent.TButton", command=self.check_now).pack(side="right")
        ttk.Button(bar, text="Deep scan selected", command=self.scan_selected_repo).pack(side="right", padx=6)
        self.watch_label = ttk.Label(tab, text="", foreground=MUTED)
        self.watch_label.pack(anchor="w", pady=(0, 6))

        cols = ("path", "remote", "status", "checked")
        tv = ttk.Treeview(tab, columns=cols, show="headings", selectmode="extended")
        for c, w, label in (("path", 330, "Repository"), ("remote", 320, "Remote"), ("status", 260, "Status"),
                            ("checked", 80, "Checked")):
            tv.heading(c, text=label)
            tv.column(c, width=w, anchor="w")
        tv.tag_configure("blocked", foreground=RED)
        tv.tag_configure("warning", foreground=AMBER)
        tv.tag_configure("ok", foreground=GREEN)
        tv.pack(fill="both", expand=True)
        self.repo_tv = tv

    def _tab_scan(self, nb):
        tab = ttk.Frame(nb, padding=(0, 14, 0, 0))
        nb.add(tab, text="Scan folder")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, 8))
        ttk.Label(bar, text="Check a project before you open it (for example a downloaded repo or a test task).").pack(side="left")
        bar2 = ttk.Frame(tab)
        bar2.pack(fill="x", pady=(0, 8))
        self.scan_path = tk.StringVar()
        ttk.Entry(bar2, textvariable=self.scan_path).pack(side="left", fill="x", expand=True)
        ttk.Button(bar2, text="Browse...", command=lambda: self.scan_path.set(
            filedialog.askdirectory(title="Folder to scan") or self.scan_path.get())).pack(side="left", padx=6)
        self.nm_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar2, text="include node_modules", variable=self.nm_var).pack(side="left", padx=6)
        ttk.Button(bar2, text="Scan", style="Accent.TButton", command=self.scan_folder).pack(side="left")
        self.scan_label = ttk.Label(tab, text="", foreground=MUTED)
        self.scan_label.pack(anchor="w", pady=(0, 6))
        self.scan_tv = self._findings_tree(tab, actions=lambda: self.scan_path.get().strip(),
                                           after=self.scan_folder)

    def _tab_fullscan(self, nb):
        tab = ttk.Frame(nb, padding=(0, 14, 0, 0))
        nb.add(tab, text="Full scan")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, 6))
        ttk.Label(bar, text="Check the whole computer: every drive, every git repository (and its GitHub branches), "
                            "VS Code settings and programs that start automatically.").pack(side="left")
        bar2 = ttk.Frame(tab)
        bar2.pack(fill="x", pady=(0, 6))
        self.fs_deep = tk.BooleanVar(value=False)
        ttk.Radiobutton(bar2, text="Quick (skips node_modules / virtualenvs)", value=False,
                        variable=self.fs_deep).pack(side="left")
        ttk.Radiobutton(bar2, text="Deep (every file, slower)", value=True, variable=self.fs_deep).pack(side="left",
                                                                                                         padx=12)
        self.fs_stop_btn = ttk.Button(bar2, text="Stop", command=self.stop_fullscan, state="disabled")
        self.fs_stop_btn.pack(side="right")
        self.fs_start_btn = ttk.Button(bar2, text="Scan this computer", style="Accent.TButton",
                                       command=self.start_fullscan)
        self.fs_start_btn.pack(side="right", padx=6)
        self.fs_label = ttk.Label(tab, text=f"Drives: {', '.join(fullscan.default_roots())}", foreground=MUTED)
        self.fs_label.pack(anchor="w", pady=(0, 6))
        abar = ttk.Frame(tab)
        abar.pack(side="bottom", fill="x", pady=(8, 0))
        ttk.Label(abar, text="Select rows (no selection = only known-malware matches; delete needs a selection):",
                  foreground=MUTED).pack(side="left")
        self.fs_repos_btn = ttk.Button(abar, text="Watch all repositories found", command=self.watch_found_repos,
                                       state="disabled")
        self.fs_repos_btn.pack(side="left", padx=8)
        ttk.Button(abar, text="Delete permanently", command=lambda: self.fullscan_act("delete")).pack(side="right")
        ttk.Button(abar, text="Quarantine", command=lambda: self.fullscan_act("quarantine")).pack(side="right", padx=6)
        ttk.Button(abar, text="Clean automatically (recommended)", style="Accent.TButton",
                   command=lambda: self.fullscan_act("auto")).pack(side="right")
        self.fs_tv = self._findings_tree(tab)
        self.fs_cancel = threading.Event()
        self.fs_repos = []

    def start_fullscan(self):
        self.fs_cancel.clear()
        self.fs_start_btn.configure(state="disabled")
        self.fs_stop_btn.configure(state="normal")
        self._fill_findings(self.fs_tv, [])
        deep = bool(self.fs_deep.get())
        self.fs_started = time.time()

        def work():
            try:
                res = fullscan.run(deep=deep, cancel=self.fs_cancel, extra_iocs=config.load()["extra_iocs"],
                                   progress=lambda n, d, k: self.q.put(("fs_progress", n, d, k)))
                self.q.put(("fs_done", res, None))
            except Exception as exc:
                self.q.put(("fs_done", None, str(exc)))
        threading.Thread(target=work, daemon=True).start()

    def stop_fullscan(self):
        self.fs_cancel.set()
        self.fs_label.configure(text="Stopping...")

    def watch_found_repos(self):
        added = self._add_repos(self.fs_repos)
        messagebox.showinfo(APP_NAME, f"Added {len(added)} repositories to the watch list.")

    def fullscan_act(self, action):
        from .rules import HIGH_CONFIDENCE_RULES
        tv = self.fs_tv
        chosen = [tv._gp[i] for i in tv.selection() if i in tv._gp]
        if not chosen:
            if action == "delete":
                messagebox.showinfo(APP_NAME, "Select the rows to delete first. Permanent delete is never applied "
                                              "to all findings at once.")
                return
            # One click acts only on findings that match known malware; heuristics need a human look.
            chosen = [f for f in tv._gp.values() if f.rule in HIGH_CONFIDENCE_RULES]
        files = [f for f in chosen if not f.location and not remediate.third_party_reason(f.path)]
        if len(files) < len([f for f in chosen if not f.location]):
            messagebox.showinfo(APP_NAME, "Files inside installed packages (node_modules, .venv, site-packages) "
                                          "and installed apps are never changed. If one is really infected, "
                                          "reinstall that package or app.")
        if not files:
            messagebox.showinfo(APP_NAME, "Nothing here can be cleaned on this computer: these are remote-branch "
                                          "(GitHub) or startup findings. See the notes shown with them.")
            return
        title, explain = self.ACTION_TEXT[action]
        listing = "\n".join(f"  {p}" for p in sorted({f.path for f in files})[:15])
        ask = messagebox.askyesno if action != "delete" else messagebox.askokcancel
        if not ask(APP_NAME, f"{title}: {len(files)} finding(s)\n\n{listing}\n\n{explain}\n\n"
                             "Each file is checked again first; files that are clean now are left alone.",
                   icon="warning" if action == "delete" else "question"):
            return

        def work():
            try:
                results = fullscan.act_on(files, action)
                text = "\n\n".join(f"{root}\n{res.summary()}" for root, res in results)
                self.q.put(("fs_acted", text, None))
            except Exception as exc:
                self.q.put(("fs_acted", None, str(exc)))
        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------ GitHub

    def _tab_github(self, nb):
        tab = ttk.Frame(nb, padding=(0, 14, 0, 0))
        nb.add(tab, text="GitHub")
        self.gh_client = self.gh_user = None
        self.gh_repos: dict = {}
        self.gh_hits: dict = {}
        self.gh_cancel = threading.Event()
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, 6))
        self.gh_login_btn = ttk.Button(bar, text="Connect with git's saved login", style="Accent.TButton",
                                       command=lambda: self.gh_connect(None))
        self.gh_login_btn.pack(side="left")
        ttk.Label(bar, text="or paste a token:").pack(side="left", padx=(12, 6))
        self.gh_token = tk.StringVar()
        ttk.Entry(bar, textvariable=self.gh_token, show="*", width=28).pack(side="left")
        self.gh_token_btn = ttk.Button(bar, text="Connect", command=lambda: self.gh_connect(self.gh_token.get()))
        self.gh_token_btn.pack(side="left", padx=6)
        self.gh_stop_btn = ttk.Button(bar, text="Stop", command=self.gh_cancel.set, state="disabled")
        self.gh_stop_btn.pack(side="right")
        self.gh_scan_btn = ttk.Button(bar, text="Scan all repositories", style="Accent.TButton",
                                      command=self.gh_scan, state="disabled")
        self.gh_scan_btn.pack(side="right", padx=6)
        self.gh_label = ttk.Label(tab, foreground=MUTED, text="Not connected. The token is kept in memory only. A pasted "
                                  "token needs the 'repo' and 'workflow' permissions.")
        self.gh_label.pack(anchor="w", pady=(0, 6))
        low = ttk.Frame(tab)
        low.pack(side="bottom", fill="x", pady=(8, 0))
        ttk.Label(low, text="Select rows, or none for all known malware.", foreground=MUTED).pack(side="left")
        self.gh_clean_btn = ttk.Button(low, text="Remove from GitHub", style="Accent.TButton", command=self.gh_clean,
                                       state="disabled")
        self.gh_clean_btn.pack(side="right")
        self.gh_history = tk.BooleanVar(value=False)
        ttk.Checkbutton(low, text="Also remove from old commits (rewrites history)",
                        variable=self.gh_history).pack(side="right", padx=8)
        cols = ("repo", "branch", "where", "sev", "file", "what")
        tv = ttk.Treeview(tab, columns=cols, show="headings", selectmode="extended")
        for c, w, label in (("repo", 220, "Repository"), ("branch", 90, "Branch"), ("where", 110, "Where"),
                            ("sev", 80, "Severity"), ("file", 200, "File"), ("what", 360, "What")):
            tv.heading(c, text=label)
            tv.column(c, width=w, anchor="w")
        for sev, color in SEV_COLORS.items():
            tv.tag_configure(sev, foreground=color)
        tv.pack(fill="both", expand=True)
        self.gh_tv = tv

    def _gh_run(self, work, text):
        """Run ``work`` in a thread. It returns a function to call on the UI thread when done."""
        self.gh_label.configure(text=text, foreground=MUTED)
        self.gh_cancel.clear()
        self._gh_buttons(busy=True)

        def run():
            try:
                done = work()
            except Exception as exc:
                error = str(exc)
                def done():
                    self.gh_label.configure(text=error, foreground=RED)
            def finish():
                self._gh_buttons(busy=False)
                done()
            self.q.put(("call", finish))
        threading.Thread(target=run, daemon=True).start()

    def _gh_buttons(self, busy):
        def state(on):
            return "normal" if on and not busy else "disabled"
        for b in (self.gh_login_btn, self.gh_token_btn):
            b.configure(state=state(True))
        self.gh_scan_btn.configure(state=state(self.gh_client))
        self.gh_clean_btn.configure(state=state(self.gh_hits))
        self.gh_stop_btn.configure(state="normal" if busy else "disabled")

    def gh_connect(self, token):
        self.gh_token.set("")

        def work():
            client = github.Client(token if token is not None else github.saved_token())
            user, repos = client.user(), client.repos()

            def done():
                self.gh_client, self.gh_user = client, user
                self.gh_repos = {r["full_name"]: r for r in repos}
                self._gh_show([])
                self.gh_label.configure(text=f"Connected as {user['login']}: {len(repos)} repositories, including "
                                             "shared and organization ones.", foreground=GREEN)
            return done
        self._gh_run(work, "Connecting to GitHub...")

    def _gh_show(self, hits):
        tv = self.gh_tv
        tv.delete(*tv.get_children())
        self.gh_hits = {tv.insert("", "end", tags=(h.finding.severity,), values=(
            h.repo, h.branch, "old commits" if h.in_history else "newest version", h.finding.severity.upper(),
            h.finding.path, h.finding.title)): h for h in hits}
        self._gh_buttons(busy=False)

    def gh_scan(self, only=None):
        """Scan all repositories, or rescan ``only`` these names and keep the other results."""
        client, repos = self.gh_client, [r for n, r in self.gh_repos.items() if only is None or n in only]
        kept = [h for h in self.gh_hits.values() if only is not None and h.repo not in only]

        def progress(n, total, name, k):
            text = f"Scanning {n + 1} of {total}: {name}. {k} finding(s) so far."
            self.q.put(("call", lambda: self.gh_label.configure(text=text)))

        def work():
            res = github.scan_all(client, repos, config.load()["extra_iocs"], self.gh_cancel, progress)

            def done():
                hits = kept + res.hits
                self._gh_show(hits)
                known = len({(h.repo, h.finding.path) for h in hits if h.known})
                self.gh_label.configure(
                    text=f"{'Stopped early. ' if res.cancelled else ''}{res.repos} repositories scanned. {len(hits)} "
                         f"finding(s); {known} file(s) match known malware."
                         + (f" {len(res.errors)} could not be scanned." if res.errors else ""),
                    foreground=RED if known else AMBER if hits or res.errors or res.cancelled else GREEN)
                if res.errors or res.notes:
                    messagebox.showwarning(APP_NAME, "Not fully scanned:\n\n" + "\n".join((res.errors + res.notes)[:20]))
            return done
        self._gh_run(work, "Scanning...")

    def gh_clean(self):
        history = bool(self.gh_history.get())
        chosen = [self.gh_hits[i] for i in self.gh_tv.selection() if i in self.gh_hits] or None
        jobs = github.plan(self.gh_hits.values(), chosen, history)
        if not jobs:
            messagebox.showinfo(APP_NAME, "Nothing to remove with this choice. Findings in old commits need 'Also "
                                          "remove from old commits'. Other findings may be false alarms: select "
                                          "their rows to remove them. Files in package folders are never changed.")
            return
        client, user, me = self.gh_client, self.gh_user, self.gh_user["login"].lower()
        names = sorted({f"{r} ({b})" for r, b in jobs})
        others = sorted({r for r, _ in jobs if r.split("/")[0].lower() != me})
        text = (f"Remove malware from {len(jobs)} branch(es) on GitHub?\n\n"
                + "\n".join(f"  {n}" for n in names[:15])
                + (f"\n  ... and {len(names) - 15} more" if len(names) > 15 else "") + "\n\n")
        if chosen:
            files = sorted({h.finding.path for h in chosen})
            text += "Selected files: " + ", ".join(files[:10]) + (" ..." if len(files) > 10 else "") + "\n\n"
        if history:
            text += ("This REWRITES the history of these branches with a force-push. A backup of each one is saved on "
                     "this computer first. Everyone else with a copy must reset it afterwards.")
        else:
            text += "This adds a new commit without the malware. Old commits are not changed."
        text += " The push can start your GitHub Actions and deployments."
        if others:
            text += f"\n\nNot owned by you: {', '.join(others[:8])}{' ...' if len(others) > 8 else ''}"
        if not messagebox.askokcancel(APP_NAME, text, icon="warning"):
            return

        def work():
            lines, iocs = [], config.load()["extra_iocs"]
            for (repo, branch), (sha, paths) in jobs.items():
                if self.gh_cancel.is_set():
                    lines.append("Stopped. The remaining branches were not changed.")
                    break
                msg = f"Cleaning {repo} ({branch})..."
                self.q.put(("call", lambda m=msg: self.gh_label.configure(text=m)))
                res = github.clean_branch(client, self.gh_repos[repo], branch, sha, user, paths, history, iocs)
                lines.append(f"{repo} ({branch})\n{res.summary()}")

            def done():
                self._gh_result("\n\n".join(lines) + "\n\n" + github.AFTER_NOTE)
                self.gh_scan(only={r for r, _ in jobs})
            return done
        self._gh_run(work, "Cleaning...")

    def _gh_result(self, text):
        win = tk.Toplevel(self.root)
        win.title(f"{APP_NAME} - GitHub clean-up")
        win.geometry("820x460")
        ttk.Button(win, text="Close", command=win.destroy).pack(side="bottom", pady=8)
        box = tk.Text(win, wrap="word", font=self.font, padx=12, pady=12, relief="flat")
        box.insert("1.0", text)
        box.configure(state="disabled")
        box.pack(fill="both", expand=True)

    def _tab_quarantine(self, nb):
        tab = ttk.Frame(nb, padding=(0, 14, 0, 0))
        nb.add(tab, text="Quarantine")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, 8))
        ttk.Label(bar, text="Isolated files. They cannot run here. Restore puts them back exactly as they were.",
                  foreground=MUTED).pack(side="left")
        ttk.Button(bar, text="Delete permanently", command=self.purge_selected).pack(side="right")
        ttk.Button(bar, text="Restore", command=self.restore_selected).pack(side="right", padx=6)
        cols = ("time", "folder", "files", "reason")
        tv = ttk.Treeview(tab, columns=cols, show="headings")
        for c, w, label in (("time", 140, "Time"), ("folder", 330, "Folder"), ("files", 380, "Files"),
                            ("reason", 140, "Action")):
            tv.heading(c, text=label)
            tv.column(c, width=w, anchor="w")
        tv.pack(fill="both", expand=True)
        self.vault_tv = tv
        self.refresh_vault()

    def refresh_vault(self):
        tv = self.vault_tv
        tv.delete(*tv.get_children())
        try:
            entries = remediate.list_vault()
        except OSError:
            entries = []
        for m in entries:
            files = ", ".join(i["path"] for i in m["items"])
            tv.insert("", "end", iid=m["id"], values=(m["time"], m["root"], files[:300], m.get("reason", "")))

    def restore_selected(self):
        sel = self.vault_tv.selection()
        if not sel:
            return
        if not messagebox.askyesno(APP_NAME, "Put these files back? Flagged files become active again, and the "
                                             "imports that were made harmless are restored too."):
            return
        out = [remediate.restore(i).summary() for i in sel]
        messagebox.showinfo(APP_NAME, "\n\n".join(out))
        self.refresh_vault()

    def purge_selected(self):
        sel = self.vault_tv.selection()
        if not sel:
            return
        if not messagebox.askokcancel(APP_NAME, f"Permanently delete {len(sel)} quarantine entr"
                                                f"{'y' if len(sel) == 1 else 'ies'}? This cannot be undone.",
                                      icon="warning"):
            return
        for i in sel:
            remediate.purge(i)
        self.refresh_vault()

    def _tab_activity(self, nb):
        tab = ttk.Frame(nb, padding=(0, 14, 0, 0))
        nb.add(tab, text="Activity")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, 8))
        ttk.Label(bar, text="Every blocked push, blocked incoming update and warning. Double-click for details.",
                  foreground=MUTED).pack(side="left")
        ttk.Button(bar, text="Clear", command=self.clear_activity).pack(side="right")
        cols = ("time", "event", "repo", "detail")
        tv = ttk.Treeview(tab, columns=cols, show="headings")
        for c, w, label in (("time", 140, "Time"), ("event", 190, "Event"), ("repo", 330, "Repository"),
                            ("detail", 320, "Details")):
            tv.heading(c, text=label)
            tv.column(c, width=w, anchor="w")
        tv.tag_configure("alert", foreground=RED)
        tv.tag_configure("warn", foreground=AMBER)
        tv.pack(fill="both", expand=True)
        tv.bind("<Double-1>", self.show_event)
        self.event_tv = tv
        self.event_data: dict[str, dict] = {}

    def _findings_tree(self, parent, actions=None, after=None):
        """Findings table. ``actions``: callable returning the folder the paths are relative to
        (enables the Clean / Quarantine / Delete buttons); ``after`` runs when an action finished."""
        if actions:
            bar = ttk.Frame(parent)
            bar.pack(side="bottom", fill="x", pady=(8, 0))
            ttk.Label(bar, text="Select rows, or none for every high/critical finding:", foreground=MUTED).pack(side="left")
        cols = ("sev", "file", "what", "snippet")
        tv = ttk.Treeview(parent, columns=cols, show="headings")
        tv._gp = {}
        if actions:
            ttk.Button(bar, text="Delete permanently", command=lambda: self._act(tv, actions(), "delete", after)
                       ).pack(side="right")
            ttk.Button(bar, text="Quarantine", command=lambda: self._act(tv, actions(), "quarantine", after)
                       ).pack(side="right", padx=6)
            ttk.Button(bar, text="Clean automatically (recommended)", style="Accent.TButton",
                       command=lambda: self._act(tv, actions(), "auto", after)).pack(side="right")
        for c, w, label in (("sev", 80, "Severity"), ("file", 230, "File"), ("what", 400, "What"),
                            ("snippet", 290, "Code")):
            tv.heading(c, text=label)
            tv.column(c, width=w, anchor="w", stretch=c != "sev")
        for sev, color in SEV_COLORS.items():
            tv.tag_configure(sev, foreground=color)
        tv.pack(fill="both", expand=True)
        tv.bind("<Double-1>", lambda e: self._finding_detail(tv))
        return tv

    def _finding_detail(self, tv):
        sel = tv.selection()
        if sel:
            sev, where, what, code = tv.item(sel[0], "values")
            messagebox.showinfo(APP_NAME, f"{sev}: {what}\n\nFile: {where}\n\n{code}", parent=tv.winfo_toplevel())

    def _fill_findings(self, tv, findings):
        tv.delete(*tv.get_children())
        for f in findings:
            where = f.path + (f":{f.line}" if f.line else "") + (f" @{f.commit[:8]}" if f.commit else "")
            if f.location == "startup":
                where = "[startup] " + where
            elif f.location.startswith("commit:"):
                where = "[removed from disk; still in last commit] " + where
            elif f.location:
                where = f"[{f.location.split(':', 1)[1]} only] " + where
            iid = tv.insert("", "end", values=(f.severity.upper(), where, f.title, f.snippet[:200]), tags=(f.severity,))
            if hasattr(tv, "_gp"):
                tv._gp[iid] = f

    # ------------------------------------------------------------ clean / quarantine / delete

    ACTION_TEXT = {
        "auto": ("Clean automatically",
                 "Settings files (.vscode, package.json, devcontainer) keep their safe parts; only the auto-run "
                 "entries are removed. Other flagged files move to quarantine. Imports of removed Python code "
                 "are made harmless so the project still starts. Everything can be restored from the Quarantine tab."),
        "quarantine": ("Quarantine",
                       "The files move to the quarantine vault and can no longer run or be imported. Imports of "
                       "removed Python code are made harmless. You can restore them from the Quarantine tab."),
        "delete": ("Delete permanently",
                   "The files are deleted and CANNOT be restored. Imports of removed Python code are made "
                   "harmless so the project still starts."),
    }

    def _act(self, tv, root, action, after=None):
        if not root or not os.path.isdir(root):
            messagebox.showwarning(APP_NAME, "The folder these findings belong to is not available.", parent=tv)
            return
        chosen = [tv._gp[i] for i in tv.selection() if i in tv._gp]
        if not chosen and action == "delete":
            messagebox.showinfo(APP_NAME, "Select the rows to delete first. Permanent delete is never applied to "
                                          "all findings at once.", parent=tv)
            return
        if not chosen:
            chosen = [f for f in tv._gp.values() if f.severity in ("high", "critical")]
        elsewhere = [f for f in chosen if f.location]
        chosen = [f for f in chosen if not f.location]
        if elsewhere and not chosen:
            messagebox.showinfo(APP_NAME, "These findings are not in your files: they are only on the remote "
                                          "branch (for example GitHub) or in startup settings. Nothing on this "
                                          "computer can be cleaned for them; see the notes in this window.", parent=tv)
            return
        paths = sorted({f.path for f in chosen})
        if not paths:
            messagebox.showinfo(APP_NAME, "There is nothing to clean.", parent=tv)
            return
        title, explain = self.ACTION_TEXT[action]
        listing = "\n".join(f"  {p}" for p in paths[:15]) + (f"\n  ... and {len(paths) - 15} more" if len(paths) > 15 else "")
        ask = messagebox.askyesno if action != "delete" else messagebox.askokcancel
        icon = "warning" if action == "delete" else "question"
        if not ask(APP_NAME, f"{title}: {len(paths)} file(s) in\n{root}\n\n{listing}\n\n{explain}", icon=icon,
                   parent=tv):
            return

        def work():
            try:
                res = remediate.act(root, paths, action, reason=title)
                self.q.put(("acted", res, after))
            except Exception as exc:  # never take the app down
                self.q.put(("acted", None, str(exc)))
        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------ protection

    def refresh_status(self):
        try:
            st = hooks.status()
        except Exception as exc:  # git missing
            st = {"active": False, "hooks_path": None, "scanner": False, "error": str(exc)}
        on = st["active"]
        self.pill.configure(text="PROTECTED" if on else "NOT PROTECTED", bg=GREEN if on else RED)
        self.status_title.configure(text="Protection is on for every git repository on this account" if on
                                    else "Protection is off")
        lines = []
        if on:
            lines.append("Pushes are scanned before they leave this computer (pre-push).")
            lines.append("Fetch, pull and clone are scanned before commits reach your branches.")
        elif st.get("error"):
            lines.append(f"Git was not found: {st['error']}")
        elif st.get("hooks_path"):
            lines.append(f"Your global git hooks folder is {st['hooks_path']}. Turning protection on keeps it working.")
        else:
            lines.append("Turn it on to scan every push, fetch, pull and clone.")
        n = len(self.cfg["watch_repos"])
        lines.append(f"Watching {n} repositor{'y' if n == 1 else 'ies'} every {self.cfg['watch_interval_min']} min. "
                     f"Last check: {self.last_watch}.")
        self.status_lines.configure(text="\n".join(lines))
        self.toggle_btn.configure(text="Turn protection off" if on else "Turn protection on")
        self.protected = on
        if self.tray:
            self.tray.update(on, autostart.is_enabled())

    def hide_to_background(self):
        cfg = config.load()
        if not cfg.get("start_minimized"):  # first time: explain once
            messagebox.showinfo(APP_NAME, "Git Protector keeps running in the background and will pop up if it "
                                          "finds anything.\n\nOpen it again from its tray icon (menu bar on a Mac) "
                                          "or the app menu. "
                                          "To stop it completely, use 'Quit Git Protector'.")
            cfg["start_minimized"] = True  # reused as "user has seen the background notice"
            config.save(cfg)
        self.root.withdraw()

    def show_window(self):
        if os.environ.get("GITPROTECTOR_DEBUG"):
            import sys
            print("MAIN WINDOW SHOWN (asked by a second launch)", file=sys.stderr, flush=True)
        self.root.deiconify()
        self.root.lift()
        self.root.attributes("-topmost", True)
        self.root.after(800, lambda: self.root.attributes("-topmost", False))
        self.root.focus_force()

    def quit_app(self):
        if messagebox.askyesno(APP_NAME, "Quit Git Protector? Watched repositories will no longer be checked "
                                         "until you open it again. Git's push/pull checks keep working."):
            if self.tray:
                self.tray.stop()
            self.root.destroy()

    def _first_run_autostart(self):
        """The installed app starts at login by default. The Windows installer already asks."""
        if self.cfg["autostart_offered"] or not getattr(sys, "frozen", False):
            return
        self.cfg["autostart_offered"] = True
        config.save(self.cfg)
        if os.name != "nt" and not autostart.is_enabled():
            try:
                autostart.set_enabled(True)
            except OSError:
                return
            self.autostart_var.set(True)

    def _tray_autostart(self):
        self.autostart_var.set(not autostart.is_enabled())
        self.toggle_autostart()

    def toggle_protection(self):
        try:
            if self.protected:
                if not messagebox.askyesno(APP_NAME, "Turn protection off? Pushes and pulls will no longer be scanned."):
                    return
                hooks.uninstall()
            else:
                hooks.install()
        except Exception as exc:
            messagebox.showerror(APP_NAME, f"Could not change git settings:\n{exc}")
        self.refresh_status()

    def save_settings(self):
        self.cfg = config.load()
        self.cfg["block_severity"] = self.sev_var.get()
        self.cfg["block_forced_updates"] = bool(self.forced_var.get())
        try:
            self.cfg["watch_interval_min"] = max(1, min(1440, int(self.interval_var.get())))
        except ValueError:
            pass
        config.save(self.cfg)
        self.refresh_status()

    def toggle_autostart(self):
        try:
            autostart.set_enabled(bool(self.autostart_var.get()))
        except Exception as exc:
            messagebox.showerror(APP_NAME, f"Could not change startup setting:\n{exc}")
            self.autostart_var.set(autostart.is_enabled())
        self.refresh_status()

    # ------------------------------------------------------------ repositories

    def refresh_repos(self):
        tv = self.repo_tv
        tv.delete(*tv.get_children())
        for path in self.cfg["watch_repos"]:
            info = self.repo_state.get(path, {})
            desc = info.get("desc") or {}
            result = info.get("result") or {}
            status = result.get("message", "Not checked yet")
            if desc.get("override"):
                status = f"Own hooks folder ({desc['override']}); watcher only. " + status
            tag = {"blocked": "blocked", "warning": "warning", "error": "warning", "missing": "warning",
                   "ok": "ok"}.get(result.get("status"), "")
            tv.insert("", "end", iid=path, values=(path, desc.get("remote", ""), status, result.get("time", "")),
                      tags=(tag,))
        self.watch_label.configure(text=f"{len(self.cfg['watch_repos'])} watched. The watcher fetches each one every "
                                        f"{self.cfg['watch_interval_min']} min and refuses infected updates.")

    def _add_repos(self, paths):
        self.cfg = config.load()
        added = [p for p in paths if p not in self.cfg["watch_repos"]]
        self.cfg["watch_repos"].extend(added)
        config.save(self.cfg)
        def work(p):
            self.q.put(("desc", p, watcher.describe(p)))
            found = watcher.scan_local(p)
            if found:
                self.q.put(("result", p, found))
        for p in added:
            threading.Thread(target=work, args=(p,), daemon=True).start()
        self.refresh_repos()
        self.refresh_status()
        return added

    def add_repo(self):
        path = filedialog.askdirectory(title="Choose a git repository")
        if not path:
            return
        path = os.path.abspath(path)
        if not os.path.exists(os.path.join(path, ".git")):
            messagebox.showwarning(APP_NAME, "That folder is not a git repository (no .git folder).")
            return
        self._add_repos([path])
        self.check_now()

    def find_repos(self):
        root = filedialog.askdirectory(title="Folder that contains your projects")
        if not root:
            return

        def work():
            found = _find_repos(root)
            self.q.put(("found", found))
        threading.Thread(target=work, daemon=True).start()

    def remove_repo(self):
        sel = self.repo_tv.selection()
        if not sel:
            return
        self.cfg = config.load()
        self.cfg["watch_repos"] = [p for p in self.cfg["watch_repos"] if p not in sel]
        config.save(self.cfg)
        self.refresh_repos()
        self.refresh_status()

    def check_now(self):
        self.watch_label.configure(text="Checking remotes...")
        self.wake.set()

    def scan_selected_repo(self):
        sel = self.repo_tv.selection()
        if not sel:
            messagebox.showinfo(APP_NAME, "Select a repository first.")
            return
        path = sel[0]
        self.watch_label.configure(text=f"Deep scanning {path} ...")

        def work():
            try:
                report = scanner.scan_repo(path, config.load()["extra_iocs"])
                self.q.put(("repo_scan", path, report, None))
            except Exception as exc:
                self.q.put(("repo_scan", path, None, str(exc)))
        threading.Thread(target=work, daemon=True).start()

    def _watch_loop(self):
        for p in list(self.cfg["watch_repos"]):
            self.q.put(("desc", p, watcher.describe(p)))
        next_run = time.time() + 5
        while True:
            self.wake.wait(timeout=max(0.5, next_run - time.time()))
            if not self.wake.is_set() and time.time() < next_run:
                continue
            self.wake.clear()
            try:
                selfcheck.report(selfcheck.check())
            except Exception as exc:  # git missing: shown on the Protection tab
                config.append_event({"type": "error", "message": f"Self-check failed: {exc}"})
            cfg = config.load()
            for repo in list(cfg["watch_repos"]):
                self.q.put(("result", repo, watcher.check_repo(repo)))
            self.q.put(("watched", time.strftime("%H:%M")))
            next_run = time.time() + cfg["watch_interval_min"] * 60

    # ------------------------------------------------------------ scan folder

    def scan_folder(self):
        path = self.scan_path.get().strip()
        if not path or not os.path.isdir(path):
            messagebox.showwarning(APP_NAME, "Choose a folder to scan.")
            return
        self.scan_label.configure(text="Scanning...")
        nm = bool(self.nm_var.get())

        def work():
            report = scanner.scan_worktree(path, include_node_modules=nm, extra_iocs=config.load()["extra_iocs"],
                                           progress=lambda n: self.q.put(("scan_progress", n)))
            self.q.put(("scan_done", report))
        threading.Thread(target=work, daemon=True).start()

    # ------------------------------------------------------------ activity

    def _add_event_row(self, ev):
        typ = ev.get("type", "")
        findings = ev.get("findings") or []
        detail = ev.get("message", "")
        if findings:
            detail = f"{len(findings)} finding(s): " + ", ".join(sorted({f.get('path', '') for f in findings}))[:200]
        if ev.get("forced"):
            detail = "History rewritten on remote. " + detail
        tag = "alert" if typ in ALERT_TYPES else ("warn" if "warning" in typ or typ == "error" else "")
        iid = self.event_tv.insert("", 0, values=(ev.get("time", ""), EVENT_LABELS.get(typ, typ), ev.get("repo", ""),
                                                  detail), tags=(tag,))
        self.event_data[iid] = ev

    def show_event(self, _=None):
        sel = self.event_tv.selection()
        if sel:
            self._event_window(self.event_data.get(sel[0], {}))

    def _event_window(self, ev, alert=False):
        win = tk.Toplevel(self.root)
        win.title(f"{APP_NAME} - {EVENT_LABELS.get(ev.get('type'), 'Details')}")
        win.geometry("980x480")
        win.configure(bg=BG)
        frame = ttk.Frame(win, padding=16)
        frame.pack(fill="both", expand=True)
        head = EVENT_LABELS.get(ev.get("type"), ev.get("type", ""))
        color = RED if ev.get("type") in ALERT_TYPES else TEXT
        title_lbl = tk.Label(frame, text=head, font=(self.font[0], 14, "bold"), fg=color, bg=BG)
        title_lbl.pack(anchor="w")
        win._gp_title = title_lbl
        meta = [f"Time: {ev.get('time', '')}", f"Repository: {ev.get('repo', '')}"]
        if ev.get("remote"):
            meta.append(f"Remote: {ev['remote']}")
        if ev.get("remote_branches"):
            meta.append(f"Found on: {', '.join(ev['remote_branches'])} (remote branch)")
        if ev.get("refs"):
            meta.append(f"Refs: {', '.join(ev['refs'])}   Commit: {ev.get('sha', '')}")
        ttk.Label(frame, text="\n".join(meta), foreground=MUTED).pack(anchor="w", pady=(4, 8))
        if ev.get("type") in ("self_tampered", "remediated"):
            ttk.Label(frame, text=ev.get("message", ""), wraplength=920, justify="left").pack(anchor="w", pady=(0, 8))
        if ev.get("forced"):
            tk.Label(frame, bg=BG, fg=RED, justify="left", wraplength=850, text=(
                "History was rewritten on the remote (force-push). If you did not do this, someone may be pushing "
                "with your stolen login or token: change your GitHub password, turn on 2FA, revoke tokens and "
                "unknown SSH keys, then restore the branch from your clean local copy.")).pack(anchor="w", pady=(0, 8))
        ttk.Button(frame, text="Close", command=win.destroy).pack(side="bottom", anchor="e", pady=(10, 0))
        on_disk = ev.get("type") in ("scan", "local_malware", "push_blocked", "push_warning") and ev.get("repo")
        if ev.get("type") == "remote_malware":
            on_disk = False
            branches = ", ".join(ev.get("remote_branches") or ["the remote branch"])
            tk.Label(frame, bg=BG, fg=TEXT, justify="left", wraplength=920, text=(
                f"Your project files and your local commits are clean. The malware is only on {branches}, the "
                "remote's copy (for example GitHub). Deleting files on this computer cannot remove it, so there "
                "is nothing to clean here.\n"
                "To fix the remote: 1) secure the account (password, 2FA, revoke tokens and unknown SSH keys); "
                "2) restore the branch to your clean commit, e.g.  git push --force-with-lease origin main  "
                "(if the remote commit also has real work of yours, keep that work first); 3) rotate secrets in "
                "the repository, because the attacker could read it.")).pack(side="bottom", anchor="w", pady=(6, 0))
        if ev.get("type") == "fetch_blocked":
            ttk.Label(frame, foreground=GREEN, text="Nothing from this update reached your computer, so there is "
                                                    "nothing to clean here.").pack(side="bottom", anchor="w")
        live = None
        if ev.get("type") in ("scan", "local_malware", "remote_malware", "push_blocked") and ev.get("repo"):
            live_bar = ttk.Frame(frame)
            live_bar.pack(side="bottom", fill="x", pady=(6, 0))
            live = ttk.Label(live_bar, text=f"Showing results from {ev.get('time', '')}.", foreground=MUTED)
            live.pack(side="left")
            ttk.Button(live_bar, text="Scan again now", command=lambda: rescan()).pack(side="left", padx=8)
        tv = self._findings_tree(frame, actions=(lambda: ev["repo"]) if on_disk or live else None,
                                 after=lambda: rescan() if live else win.destroy())

        def rescan():
            live.configure(text="Scanning the repository as it is now...")

            def work():
                try:
                    rep = scanner.scan_repo(ev["repo"], config.load()["extra_iocs"])
                    self.q.put(("live", win, tv, live, ev["repo"], rep, None))
                except Exception as exc:
                    self.q.put(("live", win, tv, live, ev["repo"], None, str(exc)))
            threading.Thread(target=work, daemon=True).start()
        if live and not alert and ev.get("type") in ("local_malware", "remote_malware", "push_blocked"):
            win.after(200, rescan)  # history entries: show the current state, not a stale snapshot
        self._fill_findings(tv, [Finding.from_dict(f) for f in ev.get("findings") or []])
        if alert and os.environ.get("GITPROTECTOR_DEBUG"):
            import sys
            print(f"ALERT WINDOW SHOWN: {head} | {ev.get('repo')} | {len(ev.get('findings') or [])} findings",
                  file=sys.stderr, flush=True)
        if alert:
            ttk.Button(frame, text="Open Git Protector", command=lambda: (win.destroy(), self.show_window())
                       ).pack(side="bottom", anchor="e")
            win.deiconify()
            win.lift()
            win.attributes("-topmost", True)
            win.after(1500, lambda: win.attributes("-topmost", False))
            win.bell()

    def clear_activity(self):
        if messagebox.askyesno(APP_NAME, "Clear the activity log?"):
            config.clear_events()
            self.offset = 0
            self.event_tv.delete(*self.event_tv.get_children())
            self.event_data.clear()

    def _notify(self, title, body):
        if sys.platform == "darwin":
            subprocess.Popen(["osascript", "-e", "on run a", "-e", "display notification (item 2 of a) with title "
                              "(item 1 of a)", "-e", "end run", title, body])
        elif os.name != "nt" and shutil.which("notify-send"):
            subprocess.Popen(["notify-send", "-u", "critical", title, body])

    def _poll_events(self):
        try:
            events, self.offset = config.read_events(self.offset)
        except Exception:
            events = []
        for ev in events:
            self._add_event_row(ev)
            key = (ev.get("type"), ev.get("repo"), ev.get("sha"))
            if ev.get("type") in ALERT_TYPES and key not in self.alerted:
                self.alerted.add(key)
                self._event_window(ev, alert=True)
                self._notify(f"{APP_NAME}: {EVENT_LABELS.get(ev['type'])}", ev.get("repo", ""))
        self.root.after(2000, self._poll_events)

    # ------------------------------------------------------------ queue from threads

    def _pump(self):
        try:
            while True:
                msg = self.q.get_nowait()
                kind = msg[0]
                if kind == "desc":
                    self.repo_state.setdefault(msg[1], {})["desc"] = msg[2]
                    self.refresh_repos()
                elif kind == "result":
                    self.repo_state.setdefault(msg[1], {})["result"] = msg[2]
                    self.refresh_repos()
                elif kind == "watched":
                    self.last_watch = msg[1]
                    self.refresh_status()
                    self.refresh_repos()
                elif kind == "found":
                    added = self._add_repos(msg[1])
                    messagebox.showinfo(APP_NAME, f"Found {len(msg[1])} repositories, added {len(added)} to the watch list.")
                    if added:
                        self.check_now()
                elif kind == "repo_scan":
                    _, path, report, err = msg
                    self.refresh_repos()
                    if err:
                        messagebox.showerror(APP_NAME, f"Scan failed:\n{err}")
                    elif report.findings:
                        local, remote = scanner.split_by_location(report)
                        self._event_window({"type": "scan", "repo": path, "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                                            "findings": [f.to_dict() for f in report.findings],
                                            "remote_branches": sorted(remote)})
                    else:
                        messagebox.showinfo(APP_NAME, f"No malware found in {path}\n"
                                                          f"({report.scanned} files, checked-out code and remote branches).")
                elif kind == "live":
                    _, win, tv, label, repo, rep, err = msg
                    if not win.winfo_exists():
                        continue
                    if err:
                        label.configure(text=f"Scan failed: {err}")
                        continue
                    self._fill_findings(tv, rep.findings)
                    local, remote = scanner.split_by_location(rep)
                    bad_local = [f for f in local if f.severity in ("high", "critical")]
                    if bad_local:
                        text, status = f"Live result {time.strftime('%H:%M:%S')}: {len(bad_local)} problem(s) in your files.", "blocked"
                    elif remote:
                        text, status = (f"Live result {time.strftime('%H:%M:%S')}: your files are CLEAN. Still infected: "
                                        f"{', '.join(remote)} (remote branch, fix on GitHub)."), "warning"
                    elif any(f.location.startswith("commit:") for f in rep.findings):
                        text, status = (f"Live result {time.strftime('%H:%M:%S')}: your files are CLEAN. The removed "
                                        "files are still in your last commit: commit the change "
                                        "(git add -A, git commit) to finish."), "warning"
                    else:
                        text, status = f"Live result {time.strftime('%H:%M:%S')}: nothing found. All clean.", "ok"
                    label.configure(text=text, foreground={"ok": GREEN, "warning": AMBER}.get(status, RED))
                    win._gp_title.configure(fg={"ok": GREEN, "warning": AMBER}.get(status, RED), text={
                        "ok": "Now clean", "blocked": "Malware in your project files",
                        "warning": "Your files are clean now"}[status])
                    msg_ = {"blocked": "Malware in your files", "ok": "Clean",
                            "warning": (f"Your files clean; {', '.join(remote)} infected" if remote
                                        else "Files cleaned; commit the change")}[status]
                    self.repo_state.setdefault(repo, {})["result"] = {"status": status, "message": msg_,
                                                                       "time": time.strftime("%H:%M:%S")}
                    self.refresh_repos()
                elif kind == "fs_progress":
                    _, n, d, k = msg
                    mins = (time.time() - self.fs_started) / 60
                    self.fs_label.configure(text=f"{n:,} files checked, {k} finding(s), {mins:.1f} min. Now: {d[-90:]}",
                                            foreground=MUTED)
                elif kind == "fs_done":
                    _, res, err = msg
                    self.fs_start_btn.configure(state="normal")
                    self.fs_stop_btn.configure(state="disabled")
                    if err:
                        self.fs_label.configure(text=f"Scan failed: {err}", foreground=RED)
                        continue
                    self.fs_repos = res.repos
                    self.fs_repos_btn.configure(state="normal" if res.repos else "disabled")
                    self._fill_findings(self.fs_tv, res.findings)
                    bad = [f for f in res.findings if f.severity in ("high", "critical")]
                    state = "Stopped early. " if res.cancelled else ""
                    self.fs_label.configure(
                        text=f"{state}{res.files:,} files and {len(res.repos)} git repositories checked in "
                             f"{(time.time() - self.fs_started) / 60:.1f} min. {len(bad)} high/critical finding(s).",
                        foreground=RED if bad else GREEN)
                    config.append_event({"type": "scan", "message": f"Full computer scan: {len(bad)} high/critical",
                                         "findings": [f.to_dict() for f in res.findings[:60]]})
                elif kind == "fs_acted":
                    _, text, err = msg
                    if err:
                        messagebox.showerror(APP_NAME, f"Could not finish: {err}")
                    else:
                        messagebox.showinfo(APP_NAME, text)
                        self.refresh_vault()
                        if messagebox.askyesno(APP_NAME, "Scan the computer again to confirm?"):
                            self.start_fullscan()
                elif kind == "call":
                    msg[1]()
                elif kind == "show":
                    self.show_window()
                elif kind == "acted":
                    _, res, after = msg
                    if res is None:
                        messagebox.showerror(APP_NAME, f"Could not finish: {after}")
                    else:
                        messagebox.showinfo(APP_NAME, res.summary())
                        if callable(after):
                            after()
                    self.refresh_vault()
                elif kind == "scan_progress":
                    self.scan_label.configure(text=f"Scanning... {msg[1]} files")
                elif kind == "scan_done":
                    report = msg[1]
                    self._fill_findings(self.scan_tv, report.findings)
                    worst = report.worst.upper() or "nothing"
                    note = " (stopped at file limit)" if report.truncated else ""
                    self.scan_label.configure(
                        text=f"{report.scanned} files scanned{note}. {len(report.findings)} finding(s); worst: {worst}.",
                        foreground=SEV_COLORS.get(report.worst, GREEN))
        except queue.Empty:
            pass
        self.root.after(300, self._pump)


# localhost only: lets a second launch ask the running copy to show itself
INSTANCE_PORT = int(os.environ.get("GITPROTECTOR_INSTANCE_PORT") or 47821)


def _signal_running_instance() -> bool:
    import socket
    try:
        with socket.create_connection(("127.0.0.1", INSTANCE_PORT), timeout=1) as s:
            s.sendall(b"show\n")
            return s.recv(16).startswith(b"ok")
    except OSError:
        return False


def _listen_for_instances(app) -> bool:
    import socket
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        srv.bind(("127.0.0.1", INSTANCE_PORT))
    except OSError:
        srv.close()
        return False
    srv.listen(4)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
                with conn:
                    if conn.recv(16).startswith(b"show"):
                        app.q.put(("show",))
                        conn.sendall(b"ok\n")
            except OSError:
                return
    threading.Thread(target=loop, daemon=True).start()
    return True


def run_gui(minimized=False) -> int:
    if _signal_running_instance():
        return 0  # already running: it brings its window to the front
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        import sys
        print(f"{APP_NAME}: cannot open a window ({exc}). Use the command line instead: gitprotector --help",
              file=sys.stderr)
        return 1
    try:
        root.tk.call("tk", "scaling", root.winfo_fpixels("1i") / 72.0)
    except tk.TclError:
        pass
    try:
        from pathlib import Path
        icon = Path(__file__).resolve().parent / "assets" / "icon-256.png"
        root._icon = tk.PhotoImage(file=str(icon))
        root.iconphoto(True, root._icon)
    except (tk.TclError, OSError):
        pass
    app = App(root, minimized=minimized)
    _listen_for_instances(app)
    root.mainloop()
    return 0
