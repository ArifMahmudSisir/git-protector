# Git Protector

A desktop app for Windows, Linux and macOS (preview), by Arif Mahmud Sisir, that stops malware from travelling through git:

- **Blocks pushes** that contain malware (global `pre-push` hook).
- **Blocks fetch, pull and clone** of malware: infected commits never reach your branches,
  VS Code or your deploy (global `reference-transaction` hook).
- **Watches your repositories**: fetches them on a schedule, so a malicious force-push made
  with a stolen GitHub login is caught and reported even if you never pull.
- **Scans folders** (for example a downloaded project) before you open them.
- **Scans the whole computer** (Full scan tab): every folder on every fixed drive, including Windows, installed
  programs and AppData, plus VS Code / Cursor user settings,
  and programs that start automatically (Windows Run keys, Startup folder, scheduled tasks; Linux autostart,
  crontab, systemd user units, shell profiles). It uses all processor cores but one. Inside installed programs
  and packages only known malware is reported, and files there are never changed. Notes and logs (`.txt`, `.md`,
  `.log`, ...) and online-only cloud files are not read. Quick mode reads projects and code only.
- **Shows every step** of a scan or clean-up: a progress bar, the steps with their counts, the file or
  repository of this moment, findings so far and the time taken.
- **Cleans GitHub** (GitHub tab): scans every branch of every repository your account can reach, and
  removes the malware there. Eight repositories are scanned at the same time.
- **Checks itself**: alerts you if something changes its git hooks, its program files or git's hooks setting.
- **Runs in the background.** Closing the window keeps it running: watched repositories are still
  checked and any detection pops up an alert. It starts at login with no window. Opening it again
  brings the running copy forward. An icon in the Windows system tray, Mac menu bar or Linux panel shows whether
  protection is on, with **Open**, **Check now** and **Quit**. **Quit Git Protector** stops it. Git's own push, fetch, pull and
  clone checks work even when the app isn't running. It checks git traffic and files, not other
  network connections.
- **Cleans up** what it finds: neutralize, quarantine (restorable) or delete permanently, without
  breaking the project.

## Taking action on findings
In **Scan folder** results and in a repository's deep-scan results, select findings (or none, for
every high and critical one) and choose:

| Action | What happens |
|---|---|
| **Clean automatically** (recommended) | `.vscode/tasks.json`, `.vscode/settings.json`, `package.json` and devcontainer files keep their safe parts; only the auto-run task, the auto-tasks setting or the risky install script is removed. Other flagged files go to quarantine. |
| **Quarantine** | Whole files move to the quarantine vault, renamed `*.quarantined` and read-only, so they cannot run or be imported. An infected `.vscode` folder moves completely, with your own settings in it. They can be restored. |
| **Delete permanently** | Files are deleted, with no copy kept. An infected `.vscode` folder is deleted completely. |

**Keeping the project working:** in the incident, `manage.py` imported the malicious
`utils/session.py`, so deleting that file alone would stop the server starting with an
`ImportError`. After any removal, each Python import of the removed code is replaced with
`pass  # [Git Protector] removed import ...`, which is valid in any block, and the edited file is
compiled. If it would no longer compile, the edit is undone and you're told which file to fix. If a
file was already broken by the malware, you're told how to restore it from git. Every edited file is
backed up in the quarantine entry, so **Restore** puts back exactly what was there.

**Leftover folders:** a folder such as `.vscode` or `utils` is removed too if the cleanup leaves it
empty. A folder that still holds any other file is kept, because those files may be yours. The exception is a
project's infected `.vscode` folder: **Quarantine**, **Delete permanently** and the GitHub clean-up remove
all of it. The `.vscode` in your home folder (VS Code's own extensions) is never removed as a whole.

**Every action checks the file again first.** A file that is clean on disk now (for example, when the
finding came from GitHub's branch) is never touched.

**Where a finding is** is shown in front of the path:

| Label | Meaning | What to do |
|---|---|---|
| *(none)* | In your files on disk now | Clean it here |
| `[origin/main only]` | Only on the remote branch (GitHub); your files are clean | Restore the branch on GitHub; deleting files here can't help |
| `[removed from disk; still in last commit]` | You removed it, but the deletion isn't committed | `git add -A` then `git commit` |
| `[startup]` | Something starts automatically on this computer | Review it; reported only |

Re-opening an old alert from **Activity** rescans the repository, so it shows the current state,
not the old result.

The **Quarantine** tab lists isolated items, with **Restore** and **Delete permanently**.
Command line: `gitprotector clean <folder> [--quarantine | --delete] [--yes]`,
`gitprotector quarantine list | restore <id> | purge <id>`.

## Cleaning GitHub
1. Open the **GitHub** tab and connect with git's saved login, or paste a token (`repo` and `workflow`
   permissions). The token is kept in memory only and is sent only to github.com.
2. **Scan all repositories** checks your own, shared and organization repositories: the newest version of every
   branch, and known malware in older commits. Infected files are never written out or run on this computer.
3. **Remove from GitHub** cleans the selected rows. With nothing selected, it cleans everything that matches known
   malware. Findings that are only suspicious need to be selected.

| Mode | What happens |
|---|---|
| New commit (default) | Adds a commit without the malware. Old commits keep it, so protected computers still refuse to clone. |
| Also remove from old commits | Rebuilds the infected commits without the malware, with the same messages, authors and dates, and force-pushes. The original branch is saved first in the `github-backups` data folder. |

Repositories are never deleted. A branch that changed since the scan is left alone. Archived and read-only
repositories and rejected pushes (for example, protected branches) are reported. Tags, forks and pull requests are not
changed, and GitHub can keep old commits reachable by their id. Undo a rewrite with
`git clone <file>.bundle` and a push of the branch; the bundle contains the malware.

It was built after an incident in December 2026. Someone with stolen GitHub access
force-pushed a commit that reused the real commit's message, author and date. That commit added:

| File | What it did |
|---|---|
| `.vscode/tasks.json` | A hidden task with `"runOn": "folderOpen"` that runs `node .vscode/ino` |
| `.vscode/settings.json` | `"task.allowAutomaticTasks": true`, so the task runs without asking |
| `.vscode/ino` | 32 KB of obfuscated JavaScript |
| `utils/session.py` | Reads a script hidden in an Ethereum transaction and runs it with Node |
| `manage.py`, `config/asgi.py` | Edited to import that module on every server start |

## What it detects

| Severity | Rule |
|---|---|
| Critical | VS Code task that runs on folder open and is hidden or runs a file in `.vscode/` |
| Critical | Code that downloads a payload from a blockchain transaction and runs it |
| Critical | Known indicators (the incident's Ethereum address, plus your own list) |
| Critical | GitHub workflow that dumps all secrets (`toJSON(secrets)`) |
| High | Any other folder-open VS Code task; `task.allowAutomaticTasks` turned on |
| High | Scripts or other non-JSON files inside `.vscode/` |
| High | Obfuscated JavaScript (`_0x...` names), very long lines in Python |
| High | Invisible Unicode characters that can hide code |
| High | `exec`/`eval` of decoded or downloaded code; `curl ... \| sh`; `iwr ... \| iex` |
| High | npm `preinstall`/`postinstall`/`prepare` scripts and dev container commands that download or run hidden code |
| Medium | Code that downloads something, writes it to a temp file and runs a program |

By default **high and critical findings block**; medium findings only warn. You can change this
in the app.

## Install

### Windows
1. Copy the `GitProtector` folder somewhere permanent, for example
   `%LOCALAPPDATA%\Programs\GitProtector`. The git hooks point to this location.
2. Open `GitProtector.exe` and click **Turn protection on**.
3. On **Repositories**, click **Find repositories in folder...** and choose your projects folder.
4. Optional: tick **Start Git Protector when I log in**.

### Linux
```sh
cd GitProtector && ./install.sh
```
This copies the app to `~/.local/share/gitprotector/app`, adds `gitprotector` to `~/.local/bin`,
adds a menu entry and turns protection on. On a server without a desktop, use
`gitprotector watch` or the systemd unit in `packaging/linux/`.

GNOME shows tray icons only with the AppIndicator extension (included in Ubuntu). Without it, open the app from the menu.

### macOS (preview, not yet tested on a Mac)
macOS apps can only be built on a Mac. With Python 3.10+ from python.org, run `sh packaging/macos/build-mac.sh`, or run the
**macOS build** workflow on GitHub. Then open the `.dmg` in `dist/` and drag the app to Applications.

Git 2.28 or newer is required (for the `reference-transaction` hook).

## False alarms

If you checked a flagged file by hand and it is safe, mark it as a false alarm: in the app (also on the **GitHub** tab,
where it shows you the whole file first and the clean-up then leaves it alone), or with

```
gitprotector trust add FILE      (shows what was found and asks; --rule R marks only that rule)
gitprotector trust list
gitprotector trust remove ID
```

A marked file no longer blocks a push or an incoming update, but each time it is in one you get a warning to check it
again. The mark is only for that exact content: when the file changes, or something else is found in it, it is blocked
again. Known malware can never be marked. Marks are kept on this computer only.

## Updates
The app looks for a new version a few times a day and asks before it installs anything. Choose **Later** to be asked again
the next day, or turn it off in Settings. On Linux it downloads and checks the file and shows the command to install it.

Every update is signed with a key that is kept offline from GitHub, and the app refuses anything else, also an older version.
Someone who breaks into the GitHub account can therefore not send you an update.

## Command line
On Windows the command is `scanner\gitprotector-cli.exe` in the app folder; on Linux `install.sh` links it as `gitprotector`.
```
gitprotector install | uninstall | status
gitprotector scan <folder> [--node-modules] [--json]
gitprotector scan-repo <repo> [--json]
gitprotector fullscan [--deep] [--root FOLDER]... [--json]
gitprotector clean <folder> [--quarantine | --delete] [--yes]
gitprotector github list | scan | clean [--repo OWNER/NAME]... [--owned] [--history] [--dry-run] [--yes]
gitprotector selfcheck
gitprotector update [--install]
gitprotector add <repo>
gitprotector watch [--once] [--interval MIN]
```
To let one flagged push through without marking anything, push once with `GITPROTECTOR_ALLOW=1` set. The push is
allowed and logged. The same setting lets one git command through when it could not be checked. There is deliberately no allow-list file inside repositories, because
malware could add one.

## How it works
`gitprotector install` sets the global `core.hooksPath` to the app's hooks folder
(`%LOCALAPPDATA%\GitProtector\hooks` or `~/.local/share/gitprotector/hooks`). Each hook runs
the scanner, then the hook that would have run without Git Protector (your previous global
hooks folder, or the repository's own `.git/hooks`). **Turn protection off** restores the
previous setting.

## Limits
- It cannot stop a push made from **another computer** with your stolen token. It stops that
  push from reaching yours, and the watcher reports it. To stop the push itself, turn on 2FA
  and block force-pushes to `main` on GitHub (Settings > Rules or Branches).
- Repositories that set their own `core.hooksPath` (for example husky) skip global hooks. The
  app marks them, and the watcher still checks them.
- `git push --no-verify` skips the push check. Malware already running on your computer can
  also turn the hooks off. This tool keeps infected code out; it is not an antivirus.
- The self-check catches ordinary tampering. Malware running as your user could also change its records.
- If something cannot be checked, it is stopped. `GITPROTECTOR_ALLOW=1` lets that one git command through.
- In very large updates (over 500 commits or 8,000 changed files) the newest version of the files is checked, but not every
  older commit. Code files over 8 MB are only reported as too large to check.
- `git fetch <address>` without a named remote only fills `FETCH_HEAD`, which git does not announce to hooks. Use
  `git pull` or a named remote.
- The rules are heuristics. They can raise false alarms, and new malware variants can be missed.

## Development
```sh
python -m unittest discover -s tests -t .   # rule tests + real-git end-to-end tests
python -m gitprotector                       # run the app from source
pip install -r packaging/requirements.txt    # tray icon and build tools
python packaging/build.py                    # build executables
```
To build the Linux version from Windows, see `packaging/build-linux.sh` (uses Docker).

### Release a new version
```sh
python packaging/release.py keygen                   # once: makes the key that signs updates
python packaging/release.py 1.6.0 "What is new"      # tests, builds, signs, asks, publishes
```
It needs Windows, Docker Desktop and a clean `main` branch. Installed apps then ask their users to update. Keep an offline copy
of `~/.gitprotector-release/signing-key.json`: without it, installed apps can never be updated again.

## Code signing policy
See [CODE_SIGNING.md](CODE_SIGNING.md) for signing, team roles and privacy.

## License
[MIT](LICENSE). The packaged app also contains Python (PSF license), Tcl/Tk, Pillow (MIT-CMU) and
[pystray](https://github.com/moses-palmer/pystray) (LGPL-3.0), which keep their own licenses.
