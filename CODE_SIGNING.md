# Code signing policy

**Status:** Windows releases are not signed yet. We are preparing an application to SignPath Foundation.

Once the application is accepted: Free code signing provided by [SignPath.io](https://about.signpath.io),
certificate by [SignPath Foundation](https://signpath.org).

## What is signed
`GitProtector.exe`, `gitprotector-cli.exe` and the Windows installer. They are built by GitHub Actions from the public
source code (`.github/workflows/release.yml`). Every release is approved by hand before it is signed.

## Team
- Author, committer and reviewer: [Arif Mahmud Sisir](https://github.com/ArifMahmudSisir)
- Approver: [Arif Mahmud Sisir](https://github.com/ArifMahmudSisir)

Changes from other people are reviewed before they are merged. Team members use multi-factor authentication for GitHub
and SignPath.

## Privacy policy
Git Protector has no telemetry and sends nothing to its author. All scanning happens on your computer. It connects to:
- the git servers of the repositories you add to the watch list, on a schedule, to check for malicious updates. Remove a
  repository from the list to stop this;
- GitHub, a few times a day, to see whether there is a new version. It sends nothing about you or your files. Turn it off
  with "Tell me when a new version is available";
- GitHub, when you use the GitHub tab or the `github` command. See the
  [GitHub privacy statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement).

The website asks for a name, email address and profession before a download, to know who uses Git Protector. They are saved
with the date and the chosen file on the website's own server, and are not shared. The app itself never sends them.

## Changes to your system
Turning protection on sets git's global `core.hooksPath`. Turning it off, or uninstalling on Windows, restores the previous
setting. The app can also start at login; you can switch that off in the app.
