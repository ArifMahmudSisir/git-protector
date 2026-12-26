"""Desktop app (Tkinter: ships with Python on Windows and Linux)."""

from __future__ import annotations

import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import tkinter as tk
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from tkinter import filedialog, messagebox, ttk

from . import (APP_NAME, AUTHOR, __version__, autostart, config, fullscan, github, gitutil, hooks, progress, remediate,
               rules, scanner, selfcheck, tray, trust, ui, update, watcher)
from .rules import HIGH_CONFIDENCE_RULES, Finding
from .ui import AMBER, BG, GREEN, MUTED, RED, SEV_COLORS, TEXT

ALERT_TYPES = {"push_blocked", "fetch_blocked", "forced_update", "local_malware", "remote_malware", "self_tampered"}
EVENT_LABELS = {
    "push_blocked": "Push blocked", "fetch_blocked": "Incoming update blocked",
    "forced_update": "Remote history rewritten", "push_allowed": "Flagged push allowed",
    "push_warning": "Push warning", "fetch_warning": "Incoming warning", "protection_on": "Protection on",
    "protection_off": "Protection off", "error": "Error", "scan": "Scan",
    "local_malware": "Malware in your project files", "self_tampered": "Git Protector was tampered with",
    "remote_malware": "Malware on the remote (GitHub) only", "remediated": "Cleaned", "restored": "Restored from quarantine",
    "marked_safe": "Marked as false alarm", "unmarked_safe": "False alarm mark removed",
}
SEVERITY_CHOICES = [("critical", "Critical only"), ("high", "High and critical (recommended)"),
                    ("medium", "Medium and above (strict)")]


def flagged_content(finding: Finding, root: str = "") -> bytes:
    """The very version of the file that was flagged: from git if the finding names a commit, else from disk.
    Raises ValueError with a reason for the user."""
    path = finding.path
    if finding.location == "startup":
        raise ValueError("This is a startup setting, not a file, so it cannot be marked.")
    if root and not os.path.isdir(root):
        raise ValueError("The folder this finding belongs to is not available.")
    if finding.commit:
        if not root or not re.fullmatch(r"[0-9a-fA-F]{7,64}", finding.commit):
            raise ValueError("The commit of this finding is not known.")
        name = f"{finding.commit}:{path}"
        try:
            size = int(gitutil.out(["cat-file", "-s", name], cwd=root))
            # "cat-file blob", not "show": exactly the stored bytes, and never a program set as a text converter.
            data = gitutil.run(["cat-file", "blob", name], cwd=root, binary=True).stdout if (
                size <= scanner.size_limit(path)) else None
        except (gitutil.GitError, OSError, ValueError):
            raise ValueError("Git does not have this version of the file here (any more), so it cannot be read.") from None
    else:
        full = os.path.join(root, path)
        if not os.path.isabs(full):
            raise ValueError("The folder of this file is not known.")
        try:
            if os.path.islink(full):
                raise ValueError("This is a link. Check where it leads; it cannot be marked.")
            data = scanner.read_file(full)
        except OSError as exc:
            raise ValueError(f"The file could not be read: {exc.strerror or exc}") from None
    if data is None:
        raise ValueError("The file is too large to be checked, so it cannot be marked.")
    return data


def recheck(findings, root: str = "", extra_iocs=()) -> tuple:
    """(content, what the rules say about it now) for findings in one version of one file. ValueError if it
    cannot be read or no longer gives one of these findings."""
    first = findings[0]
    data = flagged_content(first, root)
    now = scanner.scan_content(first.path, data, extra_iocs, in_git=bool(first.commit))
    if {f.rule for f in findings} - {f.rule for f in now}:
        raise ValueError("The file has changed: this version no longer gives this finding. Scan again.")
    return data, now


MAX_SHOWN = 60_000  # characters of a file shown in a question


def readable(data: bytes) -> str:
    """A file's text to read before marking it, with what an editor hides made visible."""
    text = data.decode("utf-8", "replace").replace("\r\n", "\n")
    text = rules.plain(re.sub(r"[ \t]{100,}", lambda m: f"\n[!!! {len(m.group()):,} spaces, then:]\n", text))
    if len(text) > MAX_SHOWN:
        text = (f"{text[:MAX_SHOWN]}\n\n[!!! NOT SHOWN: {len(text) - MAX_SHOWN:,} more characters. "
                "Read the rest on GitHub before you mark this file.]")
    return text


def _untrusted(findings) -> list:
    return [f for f in findings if not f.trusted]


def _marked_note(findings) -> str:
    n = len(findings) - len(_untrusted(findings))
    return f" {n:,} marked as false alarm: please check again." if n else ""


def _find_repos(root: str, job=progress.QUIET, max_depth=5) -> list[str]:
    found = []
    skip = {"node_modules", ".venv", "venv", "__pycache__", "AppData", "$RECYCLE.BIN"}

    def walk(path, depth):
        job.step("find", len(found), detail=path)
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
        self.last_result = ("", MUTED)
        self.alerted: set = set()
        self.updating = False

        root.title(f"{APP_NAME}")
        self.font = ui.setup(root)
        w, h = min(ui.px(1180), root.winfo_screenwidth() - 40), min(ui.px(780), root.winfo_screenheight() - 80)
        root.geometry(f"{w}x{h}")
        root.minsize(min(ui.px(1060), w), min(ui.px(620), h))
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
        if self.protected and getattr(sys, "frozen", False):  # after an update the hook scripts may need to change too
            hooks.write_scripts()

        threading.Thread(target=self._watch_loop, daemon=True).start()
        threading.Thread(target=self._update_loop, daemon=True).start()
        root.after(100, self._pump)
        root.after(2000, self._poll_events)
        # Closing the window keeps protection running in the background (watcher + alerts).
        root.protocol("WM_DELETE_WINDOW", self.hide_to_background)
        if minimized:
            root.withdraw()

    def _icon(self, size):
        """The shield at about ``size`` pixels; None if the picture is missing."""
        try:
            big = tk.PhotoImage(file=os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "icon-256.png"))
            return big.subsample(max(1, round(256 / ui.px(size))))
        except tk.TclError:
            return None

    def _panel(self, page, badge=True):
        panel = ui.StepPanel(page, (lambda text: self.nb.badge(page, text)) if badge else lambda text: None)
        panel.pack(fill="x", pady=(0, ui.px(12)))
        return panel

    def _run(self, panel, title, steps, work, unit="", always=lambda: None):
        """Run ``work(job)`` in a thread while ``panel`` shows its steps. It returns a function that is called on
        the UI thread when done, and must call panel.finish. ``always`` runs before it, also after an error."""
        job = progress.Tracker(title, steps, unit)
        panel.start(job)

        def run():
            try:
                done = work(job)
            except Exception as exc:  # never take the app down
                error = str(exc)

                def done():
                    panel.finish(job, f"Could not finish: {error}", RED, "error")
            self.q.put(("call", lambda: (always(), done())))
        threading.Thread(target=run, daemon=True).start()
        return job

    # ------------------------------------------------------------ layout

    def _build(self):
        self.side_icon, self.hero_icon = self._icon(32), self._icon(64)
        self.warn_icon = ui.warning_picture(ui.px(60))
        nb = self.nb = ui.Pages(self.root, APP_NAME, self.side_icon)
        self._tab_overview(nb)
        self._tab_repos(nb)
        self._tab_scan(nb)
        self._tab_fullscan(nb)
        self._tab_github(nb)
        self._tab_quarantine(nb)
        self._tab_false_alarms(nb)
        self._tab_activity(nb)
        self.pill = tk.Label(nb.foot, font=(self.font[0], self.font[1], "bold"), fg="white", pady=ui.px(6))
        self.pill.pack(fill="x", pady=(0, ui.px(8)))
        self.update_btn = ttk.Button(nb.foot, text="Check for updates", style="Nav.TButton",
                                     command=lambda: self.check_update(asked=True))
        self.update_btn.pack(fill="x")
        ttk.Button(nb.foot, text="Quit Git Protector", style="Nav.TButton", command=self.quit_app).pack(fill="x")
        tk.Label(nb.foot, text=f"Version {__version__}\nby {AUTHOR}", bg=ui.SIDE, fg="#8fa99b", justify="left",
                 font=(self.font[0], self.font[1] - 1)).pack(anchor="w", padx=ui.px(14), pady=(ui.px(8), 0))

    def _tab_overview(self, nb):
        tab = nb.add("Protection", "Is this computer protected, and how strict should it be?")
        px = ui.px

        hero = ui.card(tab, 18)
        hero.pack(fill="x", pady=(0, px(12)))
        self.status_icon = ttk.Label(hero, style="Card.TLabel")
        self.status_icon.pack(side="left", padx=(0, px(16)))
        self.toggle_btn = ttk.Button(hero, text="", style="Card.TButton", command=self.toggle_protection)
        self.toggle_btn.pack(side="right", padx=(px(12), 0))
        left = ttk.Frame(hero, style="Inner.TFrame")
        left.pack(side="left", fill="x", expand=True)
        self.status_title = ttk.Label(left, text="", style="Big.TLabel")
        self.status_title.pack(anchor="w")
        self.status_lines = ui.wrap(ttk.Label(left, text="", style="Muted.TLabel", justify="left"))
        self.status_lines.pack(fill="x", pady=(px(4), 0))

        tiles = ttk.Frame(tab)
        tiles.pack(fill="x", pady=(0, px(12)))
        self.tiles = {}
        for i, (key, label) in enumerate((("watched", "Repositories watched"), ("last", "Last check"),
                                          ("blocked", "Times blocked (activity log)"), ("vault", "Items in quarantine"))):
            tiles.columnconfigure(i, weight=1, uniform="tiles")
            c = ui.card(tiles, 14)
            c.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else px(6), 0 if i == 3 else px(6)))
            self.tiles[key] = ttk.Label(c, text="0", style="Big.TLabel")
            self.tiles[key].pack(anchor="w")
            ttk.Label(c, text=label, style="Small.TLabel").pack(anchor="w")

        low = ttk.Frame(tab)
        low.pack(fill="both", expand=True)
        low.columnconfigure(0, weight=5, uniform="low")
        low.columnconfigure(1, weight=4, uniform="low")
        st = ui.card(low, 18)
        st.grid(row=0, column=0, sticky="new", padx=(0, px(6)))
        ttk.Label(st, text="Settings", style="H.TLabel").pack(anchor="w")
        ttk.Label(st, text="Block when a finding is", style="Muted.TLabel").pack(anchor="w", pady=(px(8), px(2)))
        self.sev_var = tk.StringVar(value=self.cfg["block_severity"])
        for val, label in SEVERITY_CHOICES:
            ttk.Radiobutton(st, text=label, value=val, variable=self.sev_var, command=self.save_settings).pack(anchor="w")
        ttk.Label(st, text="Also", style="Muted.TLabel").pack(anchor="w", pady=(px(8), px(2)))
        self.forced_var = tk.BooleanVar(value=self.cfg["block_forced_updates"])
        ttk.Checkbutton(st, text="Refuse remote force-pushes with no detected malware too",
                        variable=self.forced_var, command=self.save_settings).pack(anchor="w")
        self.autostart_var = tk.BooleanVar(value=autostart.is_enabled())
        ttk.Checkbutton(st, text="Start when the computer turns on (in the tray, no window)",
                        variable=self.autostart_var, command=self.toggle_autostart).pack(anchor="w")
        self.update_var = tk.BooleanVar(value=self.cfg["update_check"])
        ttk.Checkbutton(st, text="Tell me when a new version is available",
                        variable=self.update_var, command=self.save_settings).pack(anchor="w")
        iv = ttk.Frame(st, style="Inner.TFrame")
        iv.pack(anchor="w", pady=(px(8), 0))
        ttk.Label(iv, text="Check watched repositories every", style="Card.TLabel").pack(side="left")
        self.interval_var = tk.StringVar(value=str(self.cfg["watch_interval_min"]))
        sp = ttk.Spinbox(iv, from_=1, to=1440, width=5, textvariable=self.interval_var, command=self.save_settings)
        sp.pack(side="left", padx=px(8))
        sp.bind("<FocusOut>", lambda e: self.save_settings())
        ttk.Label(iv, text="minutes", style="Card.TLabel").pack(side="left")

        info = ui.card(low, 18)
        info.grid(row=0, column=1, sticky="new", padx=(px(6), 0))
        ttk.Label(info, text="Keep in mind", style="H.TLabel").pack(anchor="w")
        for text in ("Closing this window keeps it running in the tray. Git's push, fetch, pull and clone checks work "
                     "even after you quit.",
                     "A stolen GitHub login lets someone push from their own computer. Git Protector stops those "
                     "commits reaching you; 2FA and blocking force pushes on GitHub stop the push itself.",
                     "It checks git traffic and files, not other network connections. Repositories with their own "
                     "hooks folder (husky) are marked in Repositories and still watched."):
            ui.wrap(ttk.Label(info, text=text, style="Muted.TLabel", justify="left")).pack(fill="x", pady=(px(8), 0))

    def _tab_repos(self, nb):
        tab = nb.add("Repositories", "Watched repositories are fetched regularly. Infected updates are refused.")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, ui.px(12)))
        ttk.Button(bar, text="Add repository...", command=self.add_repo).pack(side="left")
        ttk.Button(bar, text="Find in folder...", command=self.find_repos).pack(side="left", padx=ui.px(6))
        ttk.Button(bar, text="Remove", command=self.remove_repo).pack(side="left")
        self.check_btn = ttk.Button(bar, text="Check remotes now", style="Accent.TButton", command=self.check_now)
        self.check_btn.pack(side="right")
        ttk.Button(bar, text="Deep scan selected", command=self.scan_selected_repo).pack(side="right", padx=ui.px(6))
        self.repo_panel = self._panel(tab)
        tv = ui.Table(tab, (("path", 280, "Repository"), ("remote", 250, "Remote"), ("status", 260, "Status"),
                            ("checked", 80, "Checked")), "No repositories yet.\nAdd one, or find all of them in a folder.",
                      selectmode="extended")
        tv.tag_configure("blocked", foreground=RED)
        tv.tag_configure("warning", foreground=AMBER)
        tv.tag_configure("ok", foreground=GREEN)
        tv.box.pack(fill="both", expand=True)
        self.repo_tv = tv

    def _tab_scan(self, nb):
        tab = nb.add("Scan folder", "Check a project before you open it, for example a downloaded repository or a test task.")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, ui.px(12)))
        self.scan_path = tk.StringVar()
        self.scan_btn = ttk.Button(bar, text="Scan", style="Accent.TButton", command=self.scan_folder)
        self.scan_btn.pack(side="right")
        self.nm_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar, text="Include node_modules", variable=self.nm_var, style="Page.TCheckbutton"
                        ).pack(side="right", padx=ui.px(12))
        ttk.Button(bar, text="Browse...", command=lambda: self.scan_path.set(
            filedialog.askdirectory(title="Folder to scan") or self.scan_path.get())).pack(side="right", padx=(ui.px(6), 0))
        ttk.Entry(bar, textvariable=self.scan_path).pack(side="left", fill="x", expand=True)
        self.scan_panel = self._panel(tab)
        self.scan_panel.message("Choose a folder, then click Scan.")
        self.scan_tv = self._findings_tree(tab, self.scan_panel, actions=lambda: self.scan_path.get().strip(),
                                           after=self.scan_folder)

    def _tab_fullscan(self, nb):
        tab = nb.add("Full scan", "Check the files in every folder on every drive, "
                                  "editor settings and programs that start by themselves.")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, ui.px(12)))
        self.fs_deep = tk.BooleanVar(value=True)
        ttk.Radiobutton(bar, text="Whole computer (every folder)", value=True, variable=self.fs_deep,
                        style="Page.TRadiobutton").pack(side="left")
        ttk.Radiobutton(bar, text="Quick (projects and code only)", value=False, variable=self.fs_deep,
                        style="Page.TRadiobutton").pack(side="left", padx=ui.px(14))
        self.fs_stop_btn = ttk.Button(bar, text="Stop", command=self.stop_fullscan, state="disabled")
        self.fs_stop_btn.pack(side="right")
        self.fs_start_btn = ttk.Button(bar, text="Scan this computer", style="Accent.TButton",
                                       command=self.start_fullscan)
        self.fs_start_btn.pack(side="right", padx=ui.px(6))
        self.fs_panel = self._panel(tab)
        self.fs_panel.message(f"Ready to scan {', '.join(fullscan.default_roots())}")
        abar = ttk.Frame(tab)
        abar.pack(side="bottom", fill="x", pady=(ui.px(10), 0))
        self.fs_repos_btn = ttk.Button(abar, text="Watch all repositories found", command=self.watch_found_repos,
                                       state="disabled")
        self.fs_repos_btn.pack(side="left")
        self._action_buttons(abar, self.fullscan_act)
        self.fs_tv = self._findings_tree(tab, self.fs_panel, root=lambda: "",
                                         hint="With nothing selected, Clean and Quarantine act on known malware only.")
        self.fs_cancel = threading.Event()
        self.fs_repos = []

    def _action_buttons(self, bar, act):
        ttk.Button(bar, text="Delete permanently", style="Danger.TButton", command=lambda: act("delete")).pack(side="right")
        ttk.Button(bar, text="Quarantine", command=lambda: act("quarantine")).pack(side="right", padx=ui.px(6))
        ttk.Button(bar, text="Clean automatically (recommended)", style="Accent.TButton",
                   command=lambda: act("auto")).pack(side="right")

    def start_fullscan(self):
        if str(self.fs_start_btn["state"]) == "disabled":
            return
        self.fs_cancel.clear()
        self.fs_start_btn.configure(state="disabled")
        self.fs_stop_btn.configure(state="normal")
        self._fill_findings(self.fs_tv, [])
        deep = bool(self.fs_deep.get())

        def always():
            self.fs_start_btn.configure(state="normal")
            self.fs_stop_btn.configure(state="disabled")

        def work(job):
            res = fullscan.run(deep=deep, cancel=self.fs_cancel, extra_iocs=config.load()["extra_iocs"], progress=job)

            def done():
                self.fs_repos = res.repos
                self.fs_repos_btn.configure(state="normal" if res.repos else "disabled")
                self._fill_findings(self.fs_tv, res.findings)
                bad = [f for f in res.findings if f.severity in ("high", "critical")]
                self.fs_panel.finish(
                    job, f"{'Stopped early. ' if res.cancelled else ''}{ui.count(res.files, 'file')} read. "
                         f"{ui.count(len(bad), 'high or critical finding')}."
                         + _marked_note(res.findings)
                         + (f" {res.errors:,} files or folders are locked by the system." if res.errors else "")
                         + (f" {res.cloud:,} online-only files were not downloaded." if res.cloud else ""),
                    RED if bad else AMBER if res.cancelled else GREEN, "stopped" if res.cancelled else "done")
                config.append_event({"type": "scan", "message": f"Full computer scan: {len(bad)} high/critical",
                                     "findings": [f.to_dict() for f in res.findings[:60]]})
            return done
        self.fs_job = self._run(self.fs_panel, "Scanning this computer", fullscan.STEPS, work, always=always)

    def stop_fullscan(self):
        self.fs_cancel.set()
        self.fs_job.title = "Stopping"

    def watch_found_repos(self):
        added = self._add_repos(self.fs_repos)
        messagebox.showinfo(APP_NAME, f"Added {len(added)} repositories to the watch list.")

    def fullscan_act(self, action):
        tv = self.fs_tv
        chosen = [tv._gp[i] for i in tv.selection() if i in tv._gp]
        if not chosen:
            if action == "delete":
                messagebox.showinfo(APP_NAME, "Select the rows to delete first, or click 'Select all'.")
                return
            # One click acts only on findings that match known malware; heuristics need a human look.
            chosen = [f for f in _untrusted(tv._gp.values()) if f.rule in HIGH_CONFIDENCE_RULES]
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
        paths = sorted({f.path for f in files})
        if not ui.dialog(self.root, APP_NAME, f"{title}: {ui.count(len(paths), 'file')}?",
                         f"{explain}{self._doubt(files)}\n\n"
                         "Each file is checked again first; files that are clean now are left alone.",
                         "\n".join(paths), ok=title, cancel="Cancel", danger=action == "delete"):
            return

        def work(job):
            results = fullscan.act_on(files, action, job)

            def done():
                changed = sum(len(res.done) for _, res in results)
                errors = sum(len(res.errors) for _, res in results)
                self.fs_panel.finish(job, f"{title}: {changed} change(s)." + (f" {errors} failed." if errors else ""),
                                     RED if errors else GREEN)
                self.refresh_vault()
                if ui.dialog(self.root, APP_NAME, f"{title}: finished", "Scan the computer again to confirm?",
                             "\n\n".join(f"{root}\n{res.summary()}" for root, res in results),
                             ok="Scan again", cancel="Close"):
                    self.start_fullscan()
            return done
        self._run(self.fs_panel, title, remediate.STEPS, work, "projects")

    # ------------------------------------------------------------ GitHub

    def _tab_github(self, nb):
        tab = nb.add("GitHub", "Find malware in every repository your account can reach, and remove it there.")
        px = ui.px
        self.gh_client = self.gh_user = None
        self.gh_repos: dict = {}
        self.gh_hits: dict = {}
        self.gh_cancel = threading.Event()
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, px(12)))
        self.gh_login_btn = ttk.Button(bar, text="Connect with saved login", style="Accent.TButton",
                                       command=lambda: self.gh_connect(None))
        self.gh_login_btn.pack(side="left")
        ttk.Label(bar, text="or paste a token", style="Page.TLabel").pack(side="left", padx=(px(12), px(6)))
        self.gh_token = tk.StringVar()
        ttk.Entry(bar, textvariable=self.gh_token, show="*", width=20).pack(side="left")
        self.gh_token_btn = ttk.Button(bar, text="Connect", command=lambda: self.gh_connect(self.gh_token.get()))
        self.gh_token_btn.pack(side="left", padx=px(6))
        self.gh_stop_btn = ttk.Button(bar, text="Stop", command=self.gh_cancel.set, state="disabled")
        self.gh_stop_btn.pack(side="right")
        self.gh_scan_btn = ttk.Button(bar, text="Scan all repositories", style="Accent.TButton",
                                      command=self.gh_scan, state="disabled")
        self.gh_scan_btn.pack(side="right", padx=px(6))
        self.gh_panel = self._panel(tab)
        self.gh_panel.message("Not connected. The token is kept in memory only. A pasted token needs the 'repo' and "
                              "'workflow' permissions.")
        low = ttk.Frame(tab)
        low.pack(side="bottom", fill="x", pady=(px(10), 0))
        self.gh_clean_btn = ttk.Button(low, text="Remove from GitHub", style="Accent.TButton", command=self.gh_clean,
                                       state="disabled")
        self.gh_clean_btn.pack(side="right")
        self.gh_history = tk.BooleanVar(value=False)
        ttk.Checkbutton(low, text="Also remove from old commits (rewrites history)", style="Page.TCheckbutton",
                        variable=self.gh_history).pack(side="right", padx=px(10))
        tv = ui.Table(tab, (("repo", 190, "Repository"), ("branch", 80, "Branch"), ("where", 110, "Where"),
                            ("sev", 80, "Severity"), ("file", 180, "File"), ("what", 260, "What")),
                      "No findings to show.", selectmode="extended")
        for sev, color in SEV_COLORS.items():
            tv.tag_configure(sev, foreground=color)
        tv.box.pack(fill="both", expand=True)
        tv.all_button(low).pack(side="left")
        ttk.Label(low, text="Nothing selected = all known malware.", style="Page.TLabel").pack(side="left", padx=px(10))
        note = ttk.Frame(tab)
        note.pack(side="bottom", fill="x", pady=(px(8), 0), before=tv.box)
        self.gh_mark_btn = ttk.Button(note, text="Mark as false alarm...", command=self.gh_mark, state="disabled")
        self.gh_mark_btn.pack(side="right")
        tv.bind("<Double-1>", self._gh_detail)
        self.gh_tv = tv

    def _gh_run(self, title, steps, work, unit=""):
        self.gh_cancel.clear()
        self._gh_buttons(busy=True)
        self._run(self.gh_panel, title, steps, work, unit, always=lambda: self._gh_buttons(busy=False))

    def _gh_buttons(self, busy):
        def state(on):
            return "normal" if on and not busy else "disabled"
        for b in (self.gh_login_btn, self.gh_token_btn):
            b.configure(state=state(True))
        self.gh_scan_btn.configure(state=state(self.gh_client))
        self.gh_clean_btn.configure(state=state(self.gh_hits))
        self.gh_mark_btn.configure(state=state(self.gh_hits))
        self.gh_stop_btn.configure(state="normal" if busy else "disabled")

    def gh_connect(self, token):
        self.gh_token.set("")

        def work(job):
            job.step("login")
            client = github.Client(token if token is not None else github.saved_token())
            user = client.user()
            job.step("list")
            repos = client.repos()
            job.step("list", len(repos), len(repos))

            def done():
                self.gh_client, self.gh_user = client, user
                self.gh_repos = {r["full_name"]: r for r in repos}
                self._gh_show([])
                self.gh_panel.finish(job, f"Connected as {user['login']}: {ui.count(len(repos), 'repository', 'repositories')}, "
                                          "including shared and organization ones.")
            return done
        self._gh_run("Connecting to GitHub", [("login", "Sign in", 1), ("list", "List repositories", 2)], work)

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

        def work(job):
            res = github.scan_all(client, repos, config.load()["extra_iocs"], self.gh_cancel, job)

            def done():
                hits = kept + res.hits
                self._gh_show(hits)
                known = len({(h.repo, h.finding.path) for h in hits if h.known and not h.finding.trusted})
                self.gh_panel.finish(
                    job, f"{'Stopped early. ' if res.cancelled else ''}"
                         f"{ui.count(res.repos, 'repository', 'repositories')} scanned. {ui.count(len(hits), 'finding')}; "
                         f"{ui.count(known, 'file')} with known malware." + _marked_note([h.finding for h in hits])
                         + (f" {len(res.errors)} could not be scanned." if res.errors else ""),
                    RED if known else AMBER if hits or res.errors or res.cancelled else GREEN,
                    "stopped" if res.cancelled else "done")
                if res.errors or res.notes:
                    ui.dialog(self.root, APP_NAME, "Not fully scanned", details="\n".join(res.errors + res.notes))
            return done
        self._gh_run("Scanning GitHub", github.SCAN_STEPS, work, "repositories")

    def _gh_detail(self, _=None):
        hit = self.gh_hits.get(next(iter(self.gh_tv.selection()), ""))
        if hit:
            f = hit.finding
            ui.dialog(self.root, APP_NAME, f"{f.severity.upper()}: {f.title}",
                      f"{hit.repo} ({hit.branch}, commit {f.commit})\n{f.path}" + (f", line {f.line}" if f.line else ""),
                      rules.plain(f.snippet))

    def gh_mark(self):
        """Mark the selected file version as a false alarm. It stays in the list, but is never removed."""
        def say(text):
            ui.dialog(self.root, APP_NAME, "Not marked", text)
        chosen = [self.gh_hits[i] for i in self.gh_tv.selection() if i in self.gh_hits]
        chosen = [h for h in chosen if not h.finding.trusted]
        why = self._cannot_mark([h.finding for h in chosen], {(h.blob, h.finding.path) for h in chosen})
        if why:
            return say(why)
        client, first, iocs = self.gh_client, chosen[0], config.load()["extra_iocs"]

        def work(job):
            job.step("file")
            data = github.flagged_file(client, chosen, iocs)

            def done():
                self.gh_panel.finish(job, "Read the code before you mark it.", AMBER)
                found = list({h.finding.rule: h.finding for h in chosen}.values())
                where = f"Repository: {first.repo} ({first.branch})\n"
                if not self._confirm_mark(self.root, found, where, "\n\nThe whole file:\n\n" + readable(data)):
                    return self.gh_panel.finish(job, "Nothing was marked.", AMBER)
                try:
                    if not trust.mark(first.finding.path, data, sorted(f.rule for f in found)):
                        return say("This file is not text or could not be read completely, so it cannot be marked.")
                except (OSError, ValueError) as exc:
                    return say(f"The mark could not be saved: {exc}")
                self._gh_show(github.apply_marks(self.gh_hits.values(), first, data))
                self.refresh_false_alarms()
                self.gh_panel.finish(job, "Marked as a false alarm. It stays in the list as INFO and will not be removed. "
                                          "Scan again to see if old commits have other versions of this file.", GREEN)
            return done
        self._gh_run("Getting the file from GitHub", [("file", "Download the file", 1)], work)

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
        details, text = "Branches:\n" + "\n".join(names), ""
        if chosen:
            details += "\n\nSelected files:\n" + "\n".join(sorted({h.finding.path for h in chosen}))
        if history:
            text += ("This REWRITES the history of these branches with a force-push. A backup of each one is saved on "
                     "this computer first. Everyone else with a copy must reset it afterwards.")
        else:
            text += "This adds a new commit without the malware. Old commits are not changed."
        text += " An infected .vscode folder is removed completely, including your own settings in it."
        text += " The push can start your GitHub Actions and deployments."
        if others:
            text += f"\n\nNot owned by you: {', '.join(others[:8])}{' ...' if len(others) > 8 else ''}"
        if not ui.dialog(self.root, APP_NAME, f"Remove malware from {len(jobs)} branch(es) on GitHub?", text, details,
                         ok="Remove malware", cancel="Cancel", danger=True):
            return

        def work(job):
            results = github.clean_all(client, self.gh_repos, jobs, user, history, config.load()["extra_iocs"],
                                       self.gh_cancel, job)
            lines = [f"{repo} ({branch})\n{res.summary()}" for (repo, branch), res in results]
            errors = sum(bool(res.errors) for _, res in results)

            def done():
                self.gh_panel.finish(job, "Clean-up finished." if not errors else f"{errors} branch(es) could not be "
                                     "cleaned.", RED if errors else GREEN)
                self._gh_result("\n\n".join(lines) + "\n\n" + github.AFTER_NOTE)
                self.gh_scan(only={r for r, _ in jobs})
            return done
        self._gh_run("Removing malware from GitHub", github.CLEAN_STEPS, work, "branches")

    def _gh_result(self, text):
        win = tk.Toplevel(self.root, bg=BG)
        win.title(f"{APP_NAME} - GitHub clean-up")
        win.geometry(f"{ui.px(820)}x{ui.px(460)}")
        ttk.Button(win, text="Close", command=win.destroy).pack(side="bottom", pady=ui.px(10))
        box = tk.Text(win, wrap="word", font=self.font, padx=ui.px(16), pady=ui.px(14), relief="flat", bg=ui.CARD, fg=TEXT)
        box.insert("1.0", text)
        box.configure(state="disabled")
        box.pack(fill="both", expand=True)

    def _tab_quarantine(self, nb):
        tab = nb.add("Quarantine", "Isolated files. They cannot run here. Restore puts them back exactly as they were.")
        bar = ttk.Frame(tab)
        bar.pack(side="bottom", fill="x", pady=(ui.px(10), 0))
        ttk.Button(bar, text="Delete permanently", style="Danger.TButton", command=self.purge_selected).pack(side="right")
        ttk.Button(bar, text="Restore", command=self.restore_selected).pack(side="right", padx=ui.px(6))
        tv = ui.Table(tab, (("time", 140, "Time"), ("folder", 280, "Folder"), ("files", 340, "Files"),
                            ("reason", 140, "Action")), "Nothing is in quarantine.")
        tv.box.pack(fill="both", expand=True)
        tv.all_button(bar).pack(side="left")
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
        self.tiles["vault"].configure(text=len(entries))

    def restore_selected(self):
        sel = self.vault_tv.selection()
        if not sel:
            return
        if not messagebox.askyesno(APP_NAME, "Put these files back? Flagged files become active again, and the "
                                             "imports that were made harmless are restored too."):
            return
        out = [remediate.restore(i).summary() for i in sel]
        ui.dialog(self.root, APP_NAME, "Restore finished", details="\n\n".join(out))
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
        tab = nb.add("Activity", "Every blocked push, blocked incoming update and warning. Double-click a row for details.")
        bar = ttk.Frame(tab)
        bar.pack(side="bottom", fill="x", pady=(ui.px(10), 0))
        ttk.Button(bar, text="Clear the list", command=self.clear_activity).pack(side="right")
        tv = ui.Table(tab, (("time", 140, "Time"), ("event", 190, "Event"), ("repo", 280, "Repository"),
                            ("detail", 300, "Details")), "Nothing has happened yet.")
        tv.tag_configure("alert", foreground=RED)
        tv.tag_configure("warn", foreground=AMBER)
        tv.box.pack(fill="both", expand=True)
        tv.bind("<Double-1>", self.show_event)
        self.event_tv = tv
        self.event_data: dict[str, dict] = {}

    def _count_blocked(self):
        n = sum(ev.get("type") in ("push_blocked", "fetch_blocked") for ev in self.event_data.values())
        self.tiles["blocked"].configure(text=n, foreground=RED if n else TEXT)

    def _findings_tree(self, parent, panel, actions=None, after=None, root=None, hint=""):
        """Findings table. ``actions``: callable returning the folder the paths are relative to
        (enables the Clean / Quarantine / Delete buttons); ``after`` runs when an action finished.
        ``root``: the same folder for a table without those buttons (only "Mark as false alarm")."""
        if actions:
            bar = ttk.Frame(parent)
            bar.pack(side="bottom", fill="x", pady=(ui.px(10), 0))
            self._action_buttons(bar, lambda action: self._act(tv, panel, actions(), action, after))
        root = actions or root
        if root:
            note = ttk.Frame(parent)
            note.pack(side="bottom", fill="x", pady=(ui.px(8), 0))
            ttk.Button(note, text="Mark as false alarm...", command=lambda: self.mark_false_alarm(tv, root())
                       ).pack(side="right")
        tv = ui.Table(parent, (("sev", 80, "Severity"), ("file", 310, "File"), ("what", 330, "What"),
                               ("snippet", 180, "Code")), "No findings to show.")
        tv._gp = {}
        if actions:
            hint = "Nothing selected = all high and critical."
        if root and hint:
            tv.all_button(note).pack(side="left")
            ttk.Label(note, text=hint, style="Page.TLabel").pack(side="left", padx=ui.px(10))
        tv.column("sev", stretch=False)
        for sev, color in SEV_COLORS.items():
            tv.tag_configure(sev, foreground=color)
        tv.box.pack(fill="both", expand=True)
        tv.bind("<Double-1>", lambda e: self._finding_detail(tv))
        return tv

    def _finding_detail(self, tv):
        sel = tv.selection()
        if sel:
            sev, where, what, code = tv.item(sel[0], "values")
            f = tv._gp[sel[0]]
            where = where.replace(ui.tail(f.path), f.path)
            ui.dialog(tv, APP_NAME, f"{sev}: {what}", f"File: {where}", str(code))

    def _fill_findings(self, tv, findings):
        tv.delete(*tv.get_children())
        for f in findings:
            where = ui.tail(f.path) + (f":{f.line}" if f.line else "") + (f" @{f.commit[:8]}" if f.commit else "")
            if f.location == "startup":
                where = "[startup] " + where
            elif f.location.startswith("commit:"):
                where = "[removed from disk; still in last commit] " + where
            elif f.location:
                where = f"[{f.location.split(':', 1)[1]} only] " + where
            iid = tv.insert("", "end", values=(f.severity.upper(), where, f.title, f.snippet[:200]), tags=(f.severity,))
            if hasattr(tv, "_gp"):
                tv._gp[iid] = f

    # ------------------------------------------------------------ false alarms

    @staticmethod
    def _cannot_mark(found, files) -> str:
        """Why these selected findings cannot be marked, or "". ``files``: the different file versions among them."""
        if not found:
            return "Select the finding you checked first. Findings that are marked already are listed as INFO."
        if len(files) > 1:
            return "Mark one file at a time: each one has to be read by you first."
        never = next((f for f in found if not trust.can_mark(f.rule)), None)
        if never:
            return (f"\"{never.title}\" can never be marked as a false alarm: "
                    + ("this file contains known malware. Clean or quarantine it instead."
                       if never.rule == "known-malware" else "the file could not be checked properly."))
        return ""

    @staticmethod
    def _confirm_mark(parent, found, where="", code="") -> bool:
        first = found[0]
        details = f"{where}File: {first.path}" + (f"\nCommit: {first.commit}" if first.commit else "")
        for f in found:
            details += (f"\n\n{f.severity.upper()}: {f.title}\nRule: {f.rule}" + (f", line {f.line}" if f.line else "")
                        + (f"\nCode: {f.snippet}" if f.snippet else ""))
        return ui.dialog(
            parent, APP_NAME, "Mark as false alarm?",
            "Only do this if you read the code yourself, to the far right end of every line. "
            "Malware is often hidden behind a long run of spaces in tailwind, postcss, vite and eslint config files.\n\n"
            "This version of the file will no longer be blocked. You still get a warning to check it again, and if "
            "the file changes in any way it is flagged in full again.",
            details + code, ok="I read it: mark as false alarm", cancel="Cancel", danger=True)

    def mark_false_alarm(self, tv, root):
        def say(text):
            ui.dialog(tv, APP_NAME, "Not marked", text)
        chosen = {i: tv._gp[i] for i in tv.selection() if i in tv._gp}
        chosen = {i: f for i, f in chosen.items() if not f.trusted}
        found = list(chosen.values())
        why = self._cannot_mark(found, {(f.path, f.commit) for f in found})
        if why:
            return say(why)
        iocs = config.load()["extra_iocs"]
        try:
            data, _ = recheck(found, root, iocs)
        except ValueError as exc:
            return say(str(exc))
        first = found[0]
        if not self._confirm_mark(tv, found):
            return
        try:
            # Exactly the content that was checked above, even if the file changed while the question was open.
            if not trust.mark(first.path, data, sorted({f.rule for f in found})):
                return say("This file is not text or could not be read completely, so it cannot be marked.")
            now = {f.rule: f for f in scanner.scan_content(first.path, data, iocs, in_git=bool(first.commit))}
        except (OSError, ValueError) as exc:
            return say(f"The mark could not be saved: {exc}")
        for iid, old in chosen.items():
            new = now.get(old.rule)
            if new and new.trusted and tv.exists(iid):
                new.commit, new.location = old.commit, old.location
                tv._gp[iid] = new
                tv.item(iid, values=(new.severity.upper(), tv.item(iid, "values")[1], new.title, new.snippet[:200]),
                        tags=(new.severity,))
        tv.selection_set(())
        self.refresh_false_alarms()

    def _tab_false_alarms(self, nb):
        tab = nb.add("False alarms", "Findings you marked as false alarms. They no longer block, but you still get a warning. "
                                     "If the file changes, it is flagged in full again.")
        bar = ttk.Frame(tab)
        bar.pack(side="bottom", fill="x", pady=(ui.px(10), 0))
        ttk.Button(bar, text="Remove mark", command=self.unmark_selected).pack(side="right")
        tv = ui.Table(tab, (("time", 140, "Time"), ("file", 420, "File"), ("rule", 180, "Rule"),
                            ("sha", 140, "Content (SHA-256)")), "Nothing is marked as a false alarm.")
        tv.box.pack(fill="both", expand=True)
        tv.all_button(bar).pack(side="left")
        self.trust_tv = tv
        self.refresh_false_alarms()

    def refresh_false_alarms(self):
        tv = self.trust_tv
        tv.delete(*tv.get_children())
        for e in trust.entries():
            tv.insert("", "end", iid=str(e["id"]), values=(e.get("time", ""), ui.tail(e.get("path", ""), 60), e.get("rule", ""),
                                                           e.get("sha256", "")[:16]))

    def unmark_selected(self):
        sel = self.trust_tv.selection()
        if not sel:
            return
        if not messagebox.askyesno(APP_NAME, f"Remove {ui.count(len(sel), 'mark')}? These findings block again from now on."):
            return
        for i in sel:
            trust.unmark(i)
        self.refresh_false_alarms()

    # ------------------------------------------------------------ clean / quarantine / delete

    ACTION_TEXT = {
        "auto": ("Clean automatically",
                 "Settings files (.vscode, package.json, devcontainer) keep their safe parts; only the auto-run "
                 "entries are removed. Other flagged files move to quarantine. Imports of removed Python code "
                 "are made harmless so the project still starts. Everything can be restored from the Quarantine tab."),
        "quarantine": ("Quarantine",
                       "The files move to the quarantine vault and can no longer run or be imported. If one is "
                       "in a project's .vscode folder, that whole folder moves too, including your own settings in it. Imports of "
                       "removed Python code are made harmless. You can restore them from the Quarantine tab."),
        "delete": ("Delete permanently",
                   "The files are deleted and CANNOT be restored. If one is in a project's .vscode folder, that "
                   "whole folder is deleted, including your own settings in it. Imports of removed Python code are made "
                   "harmless so the project still starts."),
    }

    @staticmethod
    def _doubt(findings) -> str:
        """Warn when the choice includes files that only look suspicious."""
        marked = {f.path for f in findings if f.trusted}
        if marked:
            findings = _untrusted(findings)
            return (f"\n\n{ui.count(len(marked), 'file here has', 'files here have')} a finding you marked as a false "
                    "alarm." + App._doubt(findings))
        known = {f.path for f in findings if f.rule in HIGH_CONFIDENCE_RULES}
        n = len({f.path for f in findings} - known)
        return (f"\n\nBe careful: {ui.count(n, 'file')} here only LOOKS suspicious and may be a false alarm."
                if n == 1 else f"\n\nBe careful: {n:,} files here only LOOK suspicious and may be false alarms." if n else "")

    def _act(self, tv, panel, root, action, after=None):
        if not root or not os.path.isdir(root):
            messagebox.showwarning(APP_NAME, "The folder these findings belong to is not available.", parent=tv)
            return
        chosen = [tv._gp[i] for i in tv.selection() if i in tv._gp]
        if not chosen and action == "delete":
            messagebox.showinfo(APP_NAME, "Select the rows to delete first, or click 'Select all'.", parent=tv)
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
        if not ui.dialog(tv, APP_NAME, f"{title}: {ui.count(len(paths), 'file')}?",
                         f"In {root}\n\n{explain}{self._doubt(chosen)}", "\n".join(paths),
                         ok=title, cancel="Cancel", danger=action == "delete"):
            return

        def work(job):
            res = remediate.act(root, paths, action, reason=title, progress=job)

            def done():
                panel.finish(job, f"{title}: {len(res.done)} change(s)."
                             + (f" {len(res.errors)} failed." if res.errors else ""), RED if res.errors else GREEN)
                self.refresh_vault()
                ui.dialog(self.root, APP_NAME, f"{title}: finished", details=res.summary())
                if after:
                    after()
            return done
        self._run(panel, title, remediate.STEPS, work)

    # ------------------------------------------------------------ protection

    def refresh_status(self):
        try:
            st = hooks.status()
        except Exception as exc:  # git missing
            st = {"active": False, "hooks_path": None, "scanner": False, "error": str(exc)}
        on = st["active"]
        self.pill.configure(text="Protected" if on else "Not protected", bg=GREEN if on else RED)
        self.status_icon.configure(image=(self.hero_icon or "") if on else self.warn_icon)
        self.status_title.configure(text="Protection is on" if on else "Protection is off")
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
        self.tiles["watched"].configure(text=len(self.cfg["watch_repos"]))
        self.tiles["last"].configure(text=self.last_watch.capitalize())
        self.status_lines.configure(text="\n".join(lines))
        self.toggle_btn.configure(text="Turn protection off" if on else "Turn protection on",
                                  style="Card.TButton" if on else "Card.Accent.TButton")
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
            self.fs_cancel.set()  # running scans would keep the program alive
            self.gh_cancel.set()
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
        self.cfg["update_check"] = bool(self.update_var.get())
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

    # ------------------------------------------------------------ updates

    def _update_loop(self):
        time.sleep(30)  # let the computer finish starting
        while True:
            cfg = config.load()
            if cfg["update_check"] and update.PUBLIC_KEY and time.time() >= cfg["update_later"]:
                self.q.put(("call", self.check_update))
            time.sleep(6 * 3600)

    def check_update(self, asked=False):
        """``asked``: the user pressed the button, so say it also when there is nothing new."""
        if self.updating:
            return
        self.updating = True
        self.update_btn.configure(state="disabled", text="Checking...")

        def work():
            try:
                found, error = update.check(), ""
            except Exception as exc:
                found, error = None, str(exc)
            # "after": a question may stay open for hours, and must not hold up the queue meanwhile
            self.q.put(("call", lambda: self.root.after(0, self._update_answer, found, error, asked)))
        threading.Thread(target=work, daemon=True).start()

    def _update_idle(self):
        self.updating = False
        self.update_btn.configure(state="normal", text="Check for updates")

    def _update_answer(self, found, error, asked):
        if not found:
            self._update_idle()
            if "NOT signed" in error:  # somebody may be tampering with the releases: always say so
                messagebox.showwarning(APP_NAME, f"Do not download Git Protector now: {error}.")
            elif asked and error:
                messagebox.showerror(APP_NAME, f"Could not check for updates: {error}.")
            elif asked:
                messagebox.showinfo(APP_NAME, f"You have the newest version ({__version__}).")
            return
        self.update_btn.configure(text=f"Version {found.version} is available")
        self._notify(f"{APP_NAME} {found.version} is available", "Open Git Protector to update.")
        name = update.kind()
        how = ("Git Protector closes for a moment and opens again by itself. Your settings are kept. A scan that is "
               "running stops." if name == update.WINDOWS else
               "The file is downloaded and checked. You then get the command that installs it." if name else
               "This copy cannot update itself. The download page will open.")
        if not ui.dialog(self.root, f"{APP_NAME} update", f"Version {found.version} is available. Update now?",
                         f"You have version {__version__}. {how}", rules.plain(found.notes),
                         ok="Update now" if name else "Open page", cancel="Later"):
            cfg = config.load()
            cfg["update_later"] = int(time.time()) + 24 * 3600
            config.save(cfg)
            self._update_idle()
            return
        if not name:
            webbrowser.open(update.RELEASES)
            self._update_idle()
            return
        self.update_btn.configure(text="Downloading...")
        shown = [-1]

        def report(share):
            percent = int(share * 100)
            if percent != shown[0]:
                shown[0] = percent
                self.q.put(("call", lambda: self.update_btn.configure(text=f"Downloading {percent}%")))

        def work():
            try:
                path = update.download(found, name, report)
                if name == update.WINDOWS:
                    update.install(path)
                self.q.put(("call", lambda: self.root.after(0, self._update_downloaded, path, name)))
            except Exception as exc:
                error = str(exc)
                self.q.put(("call", lambda: (self._update_idle(), messagebox.showerror(
                    APP_NAME, f"Could not update: {error}.\n\nNothing was changed."))))
        threading.Thread(target=work, daemon=True).start()

    def _update_downloaded(self, path, name):
        if name == update.WINDOWS:
            self.update_btn.configure(text="Installing...")
            self.root.after(120_000, self._update_idle)  # still here: the installer did not start
            return
        self._update_idle()
        ui.dialog(self.root, f"{APP_NAME} update", "Downloaded and checked",
                  "Quit Git Protector, run this command in a terminal, then open it again:", update.by_hand(path))

    # ------------------------------------------------------------ repositories

    def refresh_repos(self):
        tv = self.repo_tv
        selected = tv.selection()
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
            tv.insert("", "end", iid=path, values=(ui.tail(path, 38), desc.get("remote", ""), status, result.get("time", "")),
                      tags=(tag,))
        tv.selection_set([p for p in selected if tv.exists(p)])
        self._repo_line()

    def _add_repos(self, paths, then=lambda: None):
        """Watch these repositories and scan what is already in them; ``then`` runs after that."""
        self.cfg = config.load()
        added = [p for p in paths if p not in self.cfg["watch_repos"]]
        self.cfg["watch_repos"].extend(added)
        config.save(self.cfg)
        self.refresh_repos()
        self.refresh_status()
        if not added:
            return added

        def work(job):
            infected, count, lock = [], [0], threading.Lock()

            def one(p):
                self.q.put(("desc", p, watcher.describe(p)))
                found = watcher.scan_local(p)
                if found:
                    self.q.put(("result", p, found))
                with lock:
                    count[0] += 1
                    if found and found["status"] == "blocked":
                        infected.append(p)
                        job.found(len(infected))
                    job.step("scan", count[0], len(added), p)
            job.step("scan", 0, len(added))
            with ThreadPoolExecutor(4) as pool:
                list(pool.map(one, added))

            def done():
                self.last_result = (f"{len(added)} added, {len(infected)} with malware.", RED if infected else GREEN)
                self.repo_panel.finish(job, *self.last_result)
                self._repo_line()
                then()
            return done
        self._run(self.repo_panel, "Scanning the new repositories", [("scan", "Scan new repositories", 1)], work)
        return added

    def add_repo(self):
        path = filedialog.askdirectory(title="Choose a git repository")
        if not path:
            return
        path = os.path.abspath(path)
        if not os.path.exists(os.path.join(path, ".git")):
            messagebox.showwarning(APP_NAME, "That folder is not a git repository (no .git folder).")
            return
        self._add_repos([path], then=self.check_now)

    def find_repos(self):
        root = filedialog.askdirectory(title="Folder that contains your projects")
        if not root:
            return

        def work(job):
            found = _find_repos(root, job)

            def done():
                self.last_result = (f"{len(found)} repositories found.", MUTED)
                self.repo_panel.finish(job, *self.last_result)
                added = self._add_repos(found, then=self.check_now)
                messagebox.showinfo(APP_NAME, f"Found {len(found)} repositories, added {len(added)} to the watch list.")
            return done
        self._run(self.repo_panel, "Looking for repositories", [("find", "Look in folders", 1)], work)

    def remove_repo(self):
        sel = self.repo_tv.selection()
        if not sel:
            return
        self.cfg = config.load()
        self.cfg["watch_repos"] = [p for p in self.cfg["watch_repos"] if p not in sel]
        config.save(self.cfg)
        self.refresh_repos()
        self.refresh_status()

    def _repo_line(self):
        n = len(self.cfg["watch_repos"])
        text, color = self.last_result
        self.repo_panel.message((f"{n} watched, checked every {self.cfg['watch_interval_min']} minutes. {text}" if n
                                 else "Nothing is watched yet.").strip(), color if n else MUTED)

    def check_now(self):
        self.check_btn.configure(state="disabled")
        self.wake.set()

    def scan_selected_repo(self):
        sel = self.repo_tv.selection()
        if not sel:
            messagebox.showinfo(APP_NAME, "Select a repository first.")
            return
        path = sel[0]

        def work(job):
            report = scanner.scan_repo(path, config.load()["extra_iocs"], job)

            def done():
                real = _untrusted(report.findings)
                self.last_result = (f"Deep scan of {os.path.basename(path)}: {ui.count(len(real), 'finding')} in "
                                    f"{ui.count(report.scanned, 'file')}.{_marked_note(report.findings)}", RED if report.at_least("high") else
                                    AMBER if report.findings else GREEN)
                self.repo_panel.finish(job, *self.last_result)
                self._repo_line()
                if report.findings:
                    _, remote = scanner.split_by_location(report)
                    self._event_window({"type": "scan", "repo": path, "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                                        "findings": [f.to_dict() for f in report.findings],
                                        "remote_branches": sorted(remote)})
            return done
        self._run(self.repo_panel, f"Deep scan of {path}", scanner.REPO_STEPS, work)

    def _watch_loop(self):
        for p in list(self.cfg["watch_repos"]):
            self.q.put(("desc", p, watcher.describe(p)))
        next_run = time.time() + 5
        while True:
            self.wake.wait(timeout=max(0.5, next_run - time.time()))
            if not self.wake.is_set() and time.time() < next_run:
                continue
            self.wake.clear()
            job = progress.Tracker("Checking watched repositories", [("self", "Check this app", 1),
                                                                     ("repos", "Check remotes", 9)])
            self.q.put(("call", lambda job=job: (self.check_btn.configure(state="disabled"), self.repo_panel.start(job))))
            job.step("self")
            try:
                selfcheck.report(selfcheck.check())
            except Exception as exc:  # git missing: shown on the Protection tab
                config.append_event({"type": "error", "message": f"Self-check failed: {exc}"})
            cfg = config.load()
            repos, states = list(cfg["watch_repos"]), []
            for i, repo in enumerate(repos):
                job.step("repos", i, len(repos), repo)
                result = watcher.check_repo(repo)
                states.append(result["status"])
                job.found(states.count("blocked"))
                self.q.put(("result", repo, result))
            job.step("repos", len(repos), len(repos))
            self.q.put(("watched", time.strftime("%H:%M"), job, states))
            next_run = time.time() + cfg["watch_interval_min"] * 60

    # ------------------------------------------------------------ scan folder

    def scan_folder(self):
        path = self.scan_path.get().strip()
        if not path or not os.path.isdir(path):
            messagebox.showwarning(APP_NAME, "Choose a folder to scan.")
            return
        self.scan_btn.configure(state="disabled")
        nm = bool(self.nm_var.get())

        def work(job):
            report = scanner.scan_worktree(path, include_node_modules=nm, extra_iocs=config.load()["extra_iocs"],
                                           progress=job)

            def done():
                self._fill_findings(self.scan_tv, report.findings)
                note = " It stopped at the file limit." if report.truncated else ""
                real = _untrusted(report.findings)
                worst = f" The worst is {report.worst}." if real else ""
                self.scan_panel.finish(job, f"{ui.count(report.scanned, 'file')} scanned. "
                                            f"{ui.count(len(real), 'finding')}."
                                            f"{worst}{_marked_note(report.findings)}{note}",
                                       SEV_COLORS[report.worst] if real else
                                       AMBER if report.truncated or report.findings else GREEN)
            return done
        self._run(self.scan_panel, f"Scanning {path}", scanner.FOLDER_STEPS, work,
                  always=lambda: self.scan_btn.configure(state="normal"))

    def _live_result(self, win, tv, panel, job, repo, rep):
        """Show what a repository contains now, in the window of an older event."""
        real = scanner.ScanReport(_untrusted(rep.findings))
        _, remote = scanner.split_by_location(real)
        bad_local = [f for f in rep.findings if not f.location and f.severity in ("high", "critical")]
        stamp = time.strftime("%H:%M:%S")
        if bad_local:
            text, status = f"Now ({stamp}): {len(bad_local)} problem(s) in your files.", "blocked"
        elif remote:
            text, status = (f"Now ({stamp}): your files are clean. Still infected: {', '.join(remote)} (remote branch, "
                            "fix on GitHub)."), "warning"
        elif any(f.location.startswith("commit:") for f in real.findings):
            text, status = (f"Now ({stamp}): your files are clean. The removed files are still in your last commit: "
                            "commit the change (git add -A, git commit) to finish."), "warning"
        else:
            text, status = (f"Now ({stamp}): nothing" + (" else" if len(real.findings) < len(rep.findings) else "")
                            + f" found.{_marked_note(rep.findings) or ' All clean.'}"), "ok"
        message = {"blocked": "Malware in your files", "ok": "Clean",
                   "warning": (f"Your files clean; {', '.join(remote)} infected" if remote
                               else "Files cleaned; commit the change")}[status]
        self.repo_state.setdefault(repo, {})["result"] = {"status": status, "message": message, "time": stamp}
        self.refresh_repos()
        if not win.winfo_exists():
            return
        color = {"ok": GREEN, "warning": AMBER}.get(status, RED)
        self._fill_findings(tv, rep.findings)
        panel.finish(job, text, color)
        win._gp_title.configure(fg=color, text={"ok": "Now clean", "blocked": "Malware in your project files",
                                                "warning": "Your files are clean now"}[status])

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
        self._count_blocked()

    def show_event(self, _=None):
        sel = self.event_tv.selection()
        if sel:
            self._event_window(self.event_data.get(sel[0], {}))

    def _event_window(self, ev, alert=False):
        win = tk.Toplevel(self.root)
        win.title(f"{APP_NAME} - {EVENT_LABELS.get(ev.get('type'), 'Details')}")
        win.geometry(f"{ui.px(1020)}x{min(ui.px(640), self.root.winfo_screenheight() - 80)}")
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
        foot = ttk.Frame(frame)
        foot.pack(side="bottom", fill="x", pady=(ui.px(10), 0))
        ttk.Button(foot, text="Close", command=win.destroy).pack(side="right")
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
        if ev.get("type") in ("scan", "local_malware", "remote_malware", "push_blocked", "push_warning") and ev.get("repo"):
            live = self._panel(frame, badge=False)
            live.message(f"Showing results from {ev.get('time', '')}.")
            again = ttk.Button(foot, text="Scan again now", command=lambda: rescan())
            again.pack(side="left")
        tv = self._findings_tree(frame, live, actions=(lambda: ev["repo"]) if live else None,
                                 after=lambda: rescan() if live else win.destroy(),
                                 root=(lambda: ev["repo"]) if ev.get("findings") and ev.get("repo") else None)

        def rescan():
            if not win.winfo_exists():
                return
            again.configure(state="disabled")

            def work(job):
                rep = scanner.scan_repo(ev["repo"], config.load()["extra_iocs"], job)
                return lambda: self._live_result(win, tv, live, job, ev["repo"], rep)
            self._run(live, "Scanning the repository as it is now", scanner.REPO_STEPS, work,
                      always=lambda: again.winfo_exists() and again.configure(state="normal"))
        if live and not alert and ev.get("type") in ("local_malware", "remote_malware", "push_blocked"):
            win.after(200, rescan)  # history entries: show the current state, not a stale snapshot
        self._fill_findings(tv, [Finding.from_dict(f) for f in ev.get("findings") or []])
        if alert and os.environ.get("GITPROTECTOR_DEBUG"):
            import sys
            print(f"ALERT WINDOW SHOWN: {head} | {ev.get('repo')} | {len(ev.get('findings') or [])} findings",
                  file=sys.stderr, flush=True)
        if alert:
            ttk.Button(foot, text="Open Git Protector", command=lambda: (win.destroy(), self.show_window())
                       ).pack(side="right", padx=ui.px(6))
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
            self._count_blocked()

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
                    _, self.last_watch, job, states = msg
                    blocked, failed = states.count("blocked"), states.count("error") + states.count("missing")
                    text = f"Last check {self.last_watch}: " + (", ".join(
                        [f"{blocked} blocked"] * bool(blocked) + [f"{failed} could not be checked"] * bool(failed))
                        or "nothing malicious") + "."
                    self.last_result = (text, RED if blocked else AMBER if failed else GREEN)
                    self.repo_panel.finish(job, *self.last_result)
                    self.check_btn.configure(state="normal")
                    self.refresh_status()
                    self.refresh_repos()
                elif kind == "call":
                    msg[1]()
                elif kind == "show":
                    self.show_window()
        except queue.Empty:
            pass
        except Exception:  # one bad message must not stop the window from updating
            self.root.after(100, self._pump)
            raise
        self.root.after(100, self._pump)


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
