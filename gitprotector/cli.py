"""Command line. With no arguments (or --minimized) it opens the desktop app."""

from __future__ import annotations

import argparse
import builtins
import json
import sys

from . import APP_NAME, __version__, config, hooks, progress, remediate, rules, scanner, trust, watcher


def print(*args, **kw):  # noqa: A001 - names and code from repositories must not control the terminal
    builtins.print(*(rules.plain(a) for a in args), **kw)


def _tag(f) -> str:
    if f.location == "startup":
        return "[startup] "
    if f.location.startswith("commit:"):
        return "[removed from disk; still in last commit] "
    return f"[{f.location.split(':', 1)[1]} only] " if f.location else ""


def _print_report(report, as_json=False) -> None:
    if as_json:
        print(json.dumps({"scanned": report.scanned, "truncated": report.truncated,
                          "findings": [f.to_dict() for f in report.findings]}, indent=2))
        return
    for f in report.findings:
        where = rules.plain_line(f.path) + (f":{f.line}" if f.line else "")
        print(f"[{f.severity.upper():8}] {_tag(f)}{where}  {f.title}")
        if f.snippet:
            print(f"           > {f.snippet[:140]}")
    note = " (stopped early: limit reached)" if report.truncated else ""
    print(f"\n{len(report.findings)} finding(s) in {report.scanned} file(s){note}.")


def _github(args) -> int:
    import os
    from . import github
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    iocs = config.load()["extra_iocs"]
    try:
        client = github.Client(os.environ.get("GITPROTECTOR_GITHUB_TOKEN") or github.saved_token())
        user = client.user()
        repos = client.repos(args.owned)
    except github.GitHubError as exc:
        print(exc, file=sys.stderr)
        return 1
    if args.repo:
        wanted = {r.lower() for r in args.repo}
        repos = [r for r in repos if r["full_name"].lower() in wanted]
        missing = wanted - {r["full_name"].lower() for r in repos}
        if missing:
            print(f"Not found with this login: {', '.join(sorted(missing))}", file=sys.stderr)
            return 1
    if args.op == "list":
        for r in repos:
            print(r["full_name"])
        print(f"\n{len(repos)} repositories as {user['login']}.")
        return 0
    res = github.scan_all(client, repos, iocs, progress=progress.Printer())
    bad = [h for h in res.hits if h.finding.severity in ("high", "critical")]
    if args.op == "scan" and args.json:
        print(json.dumps({"repos": res.repos, "findings": [h.to_dict() for h in res.hits], "errors": res.errors,
                          "notes": res.notes}, indent=2))
        return 2 if bad else 1 if res.errors else 0
    for h in res.hits:
        print(f"[{h.finding.severity.upper():8}] {h.repo} ({h.branch}{', old commits' if h.in_history else ''})  "
              f"{h.finding.path}  {h.finding.title}")
    for line in res.notes + [f"NOT SCANNED {e}" for e in res.errors]:
        print(line)
    print(f"\n{len(res.hits)} finding(s) in {res.repos} repositories.")
    if args.op == "scan":
        return 2 if bad else 1 if res.errors else 0
    jobs = github.plan(res.hits, history=args.history)
    if not jobs:
        old = any(h.in_history and h.known for h in res.hits)
        print("Known malware is only in old commits. Add --history to remove it." if old
              else "No known malware to remove.")
        return 1 if res.errors else 0
    print(f"\nKnown malware will be removed from {len(jobs)} branch(es) on GitHub"
          + (" by REWRITING HISTORY (force-push; a backup is saved first):" if args.history else " with a new commit:"))
    for repo, branch in jobs:
        print(f"  {repo} ({branch})")
    if not args.dry_run and not args.yes and input("Continue? [y/N] ").strip().lower() != "y":
        return 1
    by_name, failed = {r["full_name"]: r for r in repos}, bool(res.errors)
    for (repo, branch), out in github.clean_all(client, by_name, jobs, user, args.history, iocs, dry_run=args.dry_run,
                                                progress=progress.Printer()):
        print(f"\n{repo} ({branch}){' [dry run, nothing pushed]' if args.dry_run else ''}\n{out.summary()}")
        failed = failed or bool(out.errors)
    print(f"\n{github.AFTER_NOTE}")
    return 1 if failed else 0


def _trust(args, error) -> int:
    import os
    if args.op == "list":
        for e in trust.entries():
            print(f"{e['id']}  {e['time']}  {e['rule']:22} {rules.plain_line(e['path'])}")
        if not trust.entries():
            print("No files are marked as false alarms.")
        return 0
    if not args.target:
        error("give the file to mark" if args.op == "add" else "give the id (see: gitprotector trust list)")
    if args.op == "remove":
        if not trust.unmark(args.target):
            print("No such id (see: gitprotector trust list)", file=sys.stderr)
            return 1
        print("Removed. The file is reported in full again.")
        return 0
    path = os.path.abspath(args.target)
    root = os.path.dirname(path)
    while not os.path.exists(os.path.join(root, ".git")) and os.path.dirname(root) != root:
        root = os.path.dirname(root)
    # The name inside the repository, as the hooks see it.
    name = os.path.relpath(path, root) if os.path.exists(os.path.join(root, ".git")) else path
    try:
        data = scanner.read_file(path)
    except OSError as exc:
        print(exc, file=sys.stderr)
        return 1
    found = [f for f in scanner.scan_content(name, data, config.load()["extra_iocs"], in_git=True) if not f.trusted]
    if args.rule:
        found = [f for f in found if f.rule in args.rule]
    if not found:
        print("Nothing to mark: no such finding in this file.")
        return 1
    for f in found:
        no = "" if trust.can_mark(f.rule) else "  (cannot be marked)"
        print(f"[{f.severity.upper():8}] {rules.plain_line(f.path)}{':' + str(f.line) if f.line else ''}  {f.title}"
              f"  [{f.rule}]{no}")
        if f.snippet:
            print(f"           > {rules.plain_line(f.snippet[:140])}")
    wanted = [f.rule for f in found if trust.can_mark(f.rule)]
    if not wanted:
        print("This cannot be marked as a false alarm.", file=sys.stderr)
        return 1
    print("\nMark this only if you read the whole file, also far to the right of long lines. It will no longer be "
          "blocked,\nonly shown as a warning, until the file changes.")
    if not args.yes and input("Mark as a false alarm? [y/N] ").strip().lower() != "y":
        return 1
    done = trust.mark(path, data, wanted)
    if not done:
        print("This file cannot be marked: it could not be read completely.", file=sys.stderr)
        return 1
    print(f"Marked as a false alarm: {', '.join(done)}")
    return 0


def _update(install: bool) -> int:
    from . import update
    try:
        found = update.check()
        if not found:
            print(f"You have the newest version ({__version__}).")
            return 0
        print(f"Version {found.version} is available (you have {__version__}).\n\n{found.notes}\n")
        name = update.kind()
        if not install or not name:
            print("Install it with: gitprotector update --install" if name else f"Get it from {update.RELEASES}")
            return 0
        path = update.download(found, name)
    except update.UpdateError as exc:
        print(f"Update: {exc}.", file=sys.stderr)
        return 1
    if name == update.WINDOWS:
        update.install(path)
        print("Installing. Git Protector opens again when it is done.")
    else:
        print(f"Downloaded and checked. Install it with:\n  {update.by_hand(path)}")
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("gui", "--minimized", "--background"):
        from .gui import run_gui
        return run_gui(minimized=bool({"--minimized", "--background"} & set(argv)))

    if argv[0] == "hook":  # called by the git hook scripts; keep it fast and quiet
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(errors="replace")
        name = argv[1] if len(argv) > 1 else ""
        return hooks.run_hook(name, argv[2:], sys.stdin.buffer.read().decode("utf-8", "replace") if sys.stdin else "")

    p = argparse.ArgumentParser(prog="gitprotector", description=f"{APP_NAME} {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("install", help="turn on protection for every git repository of this user")
    sub.add_parser("uninstall", help="turn protection off and restore the previous git hooks setting")
    sub.add_parser("status", help="show whether protection is on")
    s = sub.add_parser("scan", help="scan a folder on disk (e.g. a downloaded project)")
    s.add_argument("path")
    s.add_argument("--node-modules", action="store_true", help="also scan node_modules")
    s.add_argument("--json", action="store_true")
    r = sub.add_parser("scan-repo", help="scan a git repository: files on disk, last commit, remote branches")
    r.add_argument("path")
    r.add_argument("--json", action="store_true")
    w = sub.add_parser("watch", help="keep fetching watched repositories and block malicious updates")
    w.add_argument("--once", action="store_true")
    w.add_argument("--interval", type=int, help="minutes between checks")
    c = sub.add_parser("clean", help="scan a folder and remove what is high/critical (keeps the project working)")
    c.add_argument("path")
    mode = c.add_mutually_exclusive_group()
    mode.add_argument("--quarantine", action="store_true", help="quarantine whole files instead of neutralizing")
    mode.add_argument("--delete", action="store_true", help="delete permanently (no restore)")
    c.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    fs = sub.add_parser("fullscan", help="scan the whole computer (files on all drives, startup items)")
    fs.add_argument("--deep", action="store_true", help="every file in every folder, not only projects and code")
    fs.add_argument("--root", action="append", help="scan only this folder (repeatable)")
    fs.add_argument("--json", action="store_true")
    qa = sub.add_parser("quarantine", help="list, restore or permanently delete quarantined files")
    qa.add_argument("op", choices=["list", "restore", "purge"])
    qa.add_argument("id", nargs="?")
    tr = sub.add_parser("trust", help="mark a file you checked by hand as a false alarm (it then only gives a warning)")
    tr.add_argument("op", choices=["add", "list", "remove"])
    tr.add_argument("target", nargs="?", metavar="FILE or ID")
    tr.add_argument("--rule", action="append", help="add: mark only this rule (repeatable)")
    tr.add_argument("--yes", action="store_true", help="add: do not ask for confirmation")
    up = sub.add_parser("update", help="look for a new version")
    up.add_argument("--install", action="store_true", help="download, check and install it")
    sub.add_parser("selfcheck", help="check that nothing has tampered with Git Protector itself")
    gh = sub.add_parser("github", help="scan or clean every GitHub repository of your account",
                        description="Uses git's saved GitHub login, or the token in GITPROTECTOR_GITHUB_TOKEN.")
    gh.add_argument("op", choices=["list", "scan", "clean"])
    gh.add_argument("--repo", action="append", metavar="OWNER/NAME", help="only this repository (repeatable)")
    gh.add_argument("--owned", action="store_true", help="only repositories you own")
    gh.add_argument("--history", action="store_true",
                    help="clean: also remove it from old commits (rewrites the branch with a force-push)")
    gh.add_argument("--dry-run", action="store_true", help="clean: show the changes, push nothing")
    gh.add_argument("--yes", action="store_true", help="clean: do not ask for confirmation")
    gh.add_argument("--json", action="store_true", help="scan: print JSON")
    a = sub.add_parser("add", help="add a repository to the watch list")
    a.add_argument("path")
    args = p.parse_args(argv)

    if args.cmd == "install":
        print(f"Protection on. Global git hooks: {hooks.install()}")
    elif args.cmd == "uninstall":
        hooks.uninstall()
        print("Protection off.")
    elif args.cmd == "status":
        st = hooks.status()
        print(f"Protection: {'ON' if st['active'] else 'OFF'}")
        print(f"  core.hooksPath : {st['hooks_path'] or '(not set)'}")
        print(f"  our hooks      : {st['ours']}")
        print(f"  scanner found  : {st['scanner']}")
        print(f"  watched repos  : {len(config.load()['watch_repos'])}")
    elif args.cmd == "scan":
        report = scanner.scan_worktree(args.path, include_node_modules=args.node_modules,
                                       extra_iocs=config.load()["extra_iocs"])
        _print_report(report, args.json)
        return 2 if report.at_least("high") else 0
    elif args.cmd == "scan-repo":
        report = scanner.scan_repo(args.path, config.load()["extra_iocs"])
        _print_report(report, args.json)
        return 2 if report.at_least("high") else 0
    elif args.cmd == "watch":
        watcher.watch_forever(args.interval, once=args.once)
    elif args.cmd == "clean":
        report = scanner.scan_worktree(args.path, extra_iocs=config.load()["extra_iocs"])
        paths = sorted({f.path for f in report.at_least("high")})
        if not paths:
            print("Nothing high or critical found.")
            return 0
        action = "delete" if args.delete else "quarantine" if args.quarantine else "auto"
        print(f"{len(paths)} file(s) to {action}:")
        for p_ in paths:
            print(f"  {p_}")
        if not args.yes and input("Continue? [y/N] ").strip().lower() != "y":
            return 1
        res = remediate.act(args.path, paths, action, reason=f"cli {action}")
        print(res.summary())
        if res.vault_id:
            print(f"\nQuarantine id: {res.vault_id}  (undo: gitprotector quarantine restore {res.vault_id})")
        return 1 if res.errors else 0
    elif args.cmd == "fullscan":
        from . import fullscan
        import time as _t
        t0 = _t.time()
        res = fullscan.run(roots=args.root, deep=args.deep, extra_iocs=config.load()["extra_iocs"],
                           progress=progress.QUIET if args.json else progress.Printer(progress.labels(fullscan.STEPS)))
        if args.json:
            print(json.dumps({"files": res.files, "repos": res.repos, "findings": [f.to_dict() for f in res.findings]},
                             indent=2))
        else:
            for f in res.findings:
                tag = _tag(f)
                print(f"[{f.severity.upper():8}] {tag}{rules.plain_line(f.path)}{':' + str(f.line) if f.line else ''}  {f.title}")
            print(f"\n{res.files:,} files in {(_t.time() - t0) / 60:.1f} min; "
                  f"{len(res.findings)} finding(s).")
        return 2 if any(f.severity in ("high", "critical") for f in res.findings) else 0
    elif args.cmd == "quarantine":
        if args.op == "list":
            for m in remediate.list_vault():
                print(f"{m['id']}  {m['time']}  {m['root']}")
                for item in m["items"]:
                    print(f"    {item['kind']:22} {item['path']}")
        elif not args.id:
            p.error("give the quarantine id (see: gitprotector quarantine list)")
        elif args.op == "restore":
            print(remediate.restore(args.id).summary())
        else:
            remediate.purge(args.id)
            print(f"Permanently deleted {args.id}")
    elif args.cmd == "selfcheck":
        from . import selfcheck
        problems = selfcheck.check()
        print("\n".join(problems) or "Nothing has tampered with Git Protector.")
        return 2 if problems else 0
    elif args.cmd == "update":
        return _update(args.install)
    elif args.cmd == "trust":
        return _trust(args, p.error)
    elif args.cmd == "github":
        return _github(args)
    elif args.cmd == "add":
        import os
        cfg = config.load()
        path = os.path.abspath(args.path)
        if path not in cfg["watch_repos"]:
            cfg["watch_repos"].append(path)
            config.save(cfg)
        print(f"Watching {path}")
    return 0
