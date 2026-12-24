"""One call to GitHub's API, for release.py."""
import json
import sys
import urllib.error
import urllib.request


def api(method: str, url: str, token: str, body=None, kind="application/json"):
    data = json.dumps(body).encode() if isinstance(body, dict) else body
    req = urllib.request.Request(url, data, {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                                             "Content-Type": kind, "User-Agent": "GitProtector-release"}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=900) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:
        sys.exit(f"GitHub refused ({exc.code}): {exc.read().decode('utf-8', 'replace')[:500]}")
