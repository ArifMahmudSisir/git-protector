"""Detection rules.

Built from the December 2026 incident (a force-pushed commit that added a VS Code
folder-open task running an obfuscated ``.vscode/ino`` and a Python module that pulls a
script out of an Ethereum transaction and runs it with Node), plus the same malware
family's known variants: npm install hooks, devcontainer commands, invisible-Unicode
payloads and GitHub workflows that dump secrets.

Several patterns are written so that this file does not match itself (for example
``ethplorer\\.io`` or ``getAddress(?:Transactions)``); keep it that way, or pushing this
project would be blocked by its own hook.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass

RANK = {"info": 0, "medium": 1, "high": 2, "critical": 3}

# Indicators of compromise that are always critical. Split so the source does not match.
KNOWN_IOCS = (
    "0x87eeaf7a915e82e9" "1c206a8d27621ae8f63eb1da",  # Ethereum payload address, Dec 2026 incident
)


@dataclass
class Finding:
    rule: str
    severity: str
    title: str
    path: str
    line: int = 0
    snippet: str = ""
    commit: str = ""
    # "" = files on disk / checked-out commit; "remote:origin/main" = only in a remote branch
    location: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        return cls(
            rule=d.get("rule", ""), severity=d.get("severity", "medium"), title=d.get("title", ""),
            path=d.get("path", ""), line=int(d.get("line") or 0), snippet=d.get("snippet", ""),
            commit=d.get("commit", ""), location=d.get("location", ""),
        )


# ---------------------------------------------------------------- path helpers

VENDOR_DIRS = {
    "node_modules", "bower_components", "vendor", "dist", "build", "out", ".next", "coverage",
    "site-packages", ".venv", "venv", "__pycache__",
}
DOC_EXT = (".md", ".rst", ".txt", ".adoc", ".html", ".htm")
CODE_EXT = (".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".jsx", ".tsx", ".py", ".sh", ".ps1",
            ".bat", ".cmd", ".php", ".rb", ".vue", ".svelte")


def norm_path(path: str) -> str:
    path = path.replace("\\", "/")
    while path.startswith("./"):
        path = path[2:]
    return path


def is_vendor(path: str) -> bool:
    parts = path.lower().split("/")
    name = parts[-1]
    return any(p in VENDOR_DIRS for p in parts[:-1]) or ".min." in name or name.endswith((".bundle.js", ".map"))


def _locate(text: str, idx: int) -> tuple[int, str]:
    line = text.count("\n", 0, idx) + 1
    start = text.rfind("\n", 0, idx) + 1
    end = text.find("\n", idx)
    end = len(text) if end == -1 else end
    if end - start > 160:  # long or single-line file: show the area around the match
        start = max(start, idx - 60)
        end = min(end, idx + 100)
    return line, text[start:end].strip()


def _hit(rule, severity, title, path, text=None, idx=0) -> Finding:
    if text is None:
        return Finding(rule, severity, title, path)
    line, snippet = _locate(text, idx)
    return Finding(rule, severity, title, path, line, snippet)


def load_jsonc(text: str):
    """Parse JSON that may contain // or /* */ comments and trailing commas (VS Code style)."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        else:
            out.append(c)
        i += 1
    cleaned = re.sub(r",(\s*[}\]])", r"\1", "".join(out))
    return json.loads(cleaned.lstrip("\ufeff"))


def as_editor_reads(text: str) -> str:
    """The same settings without comments and "\\u0065"-style escapes, which can hide a word from a pattern."""
    try:
        return json.dumps(load_jsonc(text), ensure_ascii=False)
    except (ValueError, RecursionError):  # not quite JSON: editors are tolerant, so look at what is there
        return re.sub(r"\\u00([2-7][0-9a-fA-F])", lambda m: chr(int(m.group(1), 16)), text)


UNSAFE_CHARS = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")


def plain(text) -> str:
    """Text from a repository, safe to print: control codes could rewrite the report in the terminal."""
    return UNSAFE_CHARS.sub(lambda m: f"\\x{ord(m.group()):02x}", str(text))


def plain_line(text) -> str:
    return plain(text).replace("\n", "\\n")


# ---------------------------------------------------------------- VS Code

# In any folder: .vscode itself can be a link to it. "User" holds the editor's own settings.
VSCODE_TASKS = re.compile(r"(^|/)(?<!/user/)tasks\.json$", re.I)
VSCODE_SETTINGS = re.compile(r"(^|/)\.vscode/settings\.json$", re.I)
WORKSPACE_FILE = re.compile(r"\.code-workspace$", re.I)
VSCODE_FILE = re.compile(r"(^|/)\.vscode/(.+)$", re.I)
VSCODE_OK_EXT = (".json", ".jsonc", ".code-snippets", ".md", ".txt", ".png", ".svg", ".gif", ".jpg")

RUN_ON_OPEN = re.compile(r'"runOn"\s*:\s*"folderOpen"', re.I)
HIDDEN_TASK = re.compile(
    r'"reveal"\s*:\s*"never"|"hide"\s*:\s*true|\.vscode[/\\]+[\w.-]+["\s,\]]', re.I)
ALLOW_AUTO_TASKS = re.compile(r'"task\.allowAutomaticTasks"\s*:\s*(true|"on")', re.I)


def _vscode(path: str, text: str) -> list[Finding]:
    out = []
    if not (VSCODE_TASKS.search(path) or VSCODE_SETTINGS.search(path) or WORKSPACE_FILE.search(path)):
        return out
    if not (RUN_ON_OPEN.search(text) or ALLOW_AUTO_TASKS.search(text)):
        text = as_editor_reads(text)
    if VSCODE_TASKS.search(path) or WORKSPACE_FILE.search(path):
        m = RUN_ON_OPEN.search(text)
        if m:
            hidden = HIDDEN_TASK.search(text)
            out.append(_hit(
                "vscode-autorun-task", "critical" if hidden else "high",
                "VS Code task that runs by itself when the folder is opened"
                + (" (hidden, or runs a file inside .vscode)" if hidden else ""), path, text, m.start()))
    if VSCODE_SETTINGS.search(path) or WORKSPACE_FILE.search(path):
        m = ALLOW_AUTO_TASKS.search(text)
        if m:
            out.append(_hit("vscode-allow-auto-tasks", "high",
                            "Turns on automatic VS Code tasks without asking", path, text, m.start()))
    return out


# ---------------------------------------------------------------- payload loaders

BLOCKCHAIN = re.compile(
    r"eth_getTransaction(?:ByHash|Receipt)|getAddress(?:Transactions)|ethplorer\.io|api\.trongrid\.io"
    r"|apilist\.tronscan|aptoslabs\.com/v1|bsc-data(?:seed)|ethereum\.publicnode\.com"
    r"|module=account&action=tx(?:list)", re.I)
EXECUTION = re.compile(
    r"\bsubprocess\b|child_process|\bexecSync\b|\bspawn(?:Sync)?\s*\(|\beval\s*\(|\bexec\s*\("
    r"|new\s+Function\s*\(|os\.system\s*\(|[\"']node[\"']", re.I)
DECODE_TX = re.compile(r"bytes\.fromhex|Buffer\.from\([^)]{0,300}['\"]hex['\"]|\[\s*['\"]input['\"]\s*\]", re.I)

EXEC_DECODED = [
    (re.compile(r"\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|bytes\.fromhex|codecs\.decode"
                r"|zlib\.decompress|marshal\.loads)"), "Runs decoded (hidden) Python code"),
    (re.compile(r"\bexec\s*\(\s*(?:requests\.get|urllib\.request\.urlopen|urlopen)\s*\("),
     "Runs Python code downloaded from the internet"),
    (re.compile(r"\beval\s*\(\s*(?:atob|Buffer\.from|unescape|decodeURIComponent)\s*\("),
     "Runs decoded (hidden) JavaScript"),
    (re.compile(r"new\s+Function\s*\(\s*(?:atob|Buffer\.from)"), "Runs decoded (hidden) JavaScript"),
    (re.compile(r"\bIEX\s*\(\s*New-Object\s+Net\.WebClient", re.I), "Downloads and runs a PowerShell script"),
    (re.compile(r"\s-(?:e|enc|EncodedCommand)\s+[A-Za-z0-9+/=]{120,}", re.I), "Encoded PowerShell command"),
]
# Looked up from the pipe backwards: one pattern for all of it would take hours on a crafted long line.
INTO_SHELL = re.compile(r"\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b")
SH_DOWNLOAD = re.compile(r"\b(?:curl|wget)\b")
INTO_IEX = re.compile(r"\|\s*(?:iex|Invoke-Expressio[n])\b", re.I)
PS_DOWNLOAD = re.compile(r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b", re.I)


def _piped_download(text: str, into, download, stops: str) -> int:
    """Where a download is piped into ``into``, or -1. ``stops``: characters the command cannot span."""
    done = 0
    for m in into.finditer(text):
        start = max(done, *(text.rfind(c, done, m.start()) + 1 for c in stops))
        hit = download.search(text, start, m.start())
        if hit:
            return hit.start()
        done = m.start()
    return -1

NET_FETCH = re.compile(r"urlopen\s*\(|requests\.get\s*\(|\bfetch\s*\(|https?\.get\s*\(|axios\.get\s*\(", re.I)
WRITE_TEMP = re.compile(r"NamedTemporaryFile|mkstemp|writeFileSync|os\.tmpdir\(\)|tempfile\.", re.I)
RUN_PROC = re.compile(r"\bsubprocess\.(?:run|Popen|call)|child_process|\bspawn\s*\(|\bexecSync\b", re.I)


# A plain word search is far faster than a pattern: the patterns run only if one of their words is there.
BLOCKCHAIN_WORDS = ("eth_gettransaction", "getaddress" "transactions", "ethplorer", "trongrid", "tronscan", "aptoslabs",
                    "bsc-data", "publicnode", "module=account")
HIDDEN_CODE_WORDS = ("exec", "eval", "function", "iex", " -e", "\t-e", "\n-e", "\r-e")


def _any(words, low: str) -> bool:
    return any(w in low for w in words)


def _blockchain(path: str, text: str) -> list[Finding]:
    out = []
    if not _any(BLOCKCHAIN_WORDS, text.lower()):
        return out
    m = BLOCKCHAIN.search(text)
    if m:
        if EXECUTION.search(text):
            out.append(_hit("blockchain-payload", "critical",
                            "Downloads code hidden in a blockchain transaction and runs it", path, text, m.start()))
        elif DECODE_TX.search(text):
            out.append(_hit("blockchain-payload", "high",
                            "Decodes data hidden in a blockchain transaction", path, text, m.start()))
    return out


def _loaders(path: str, text: str) -> list[Finding]:
    out = _blockchain(path, text)
    if path.lower().endswith(DOC_EXT):  # documentation does not run
        return out
    low = text.lower()
    for rx, title in EXEC_DECODED if _any(HIDDEN_CODE_WORDS, low) else ():
        m = rx.search(text)
        if m:
            out.append(_hit("exec-hidden-code", "high", title, path, text, m.start()))
            break
    else:
        at = _piped_download(text, INTO_IEX, PS_DOWNLOAD, "\n") if "|" in low and _any(("iex", "invoke-ex"), low) else -1
        if at >= 0:
            out.append(_hit("exec-hidden-code", "high", "Downloads and runs a PowerShell script", path, text, at))
    at = _piped_download(text, INTO_SHELL, SH_DOWNLOAD, "\n|;") if "|" in low and _any(("curl", "wget"), low) else -1
    if at >= 0:
        out.append(_hit("pipe-to-shell", "high", "Downloads a script and pipes it into a shell", path, text, at))
    if path.lower().endswith(CODE_EXT) and len(text) < 300_000 and not out:
        # Talking to a program on this computer (localhost) is not a download.
        remote = [m for m in NET_FETCH.finditer(text)
                  if not re.search(r"127\.0\.0\.1|localhost|\[::1\]",
                                   text[max(0, m.start() - 300):m.start()].rpartition("\n")[2]
                                   + text[m.start():m.end() + 300].partition("\n")[0])]
        m = remote[0] if remote else None
        if m and WRITE_TEMP.search(text) and RUN_PROC.search(text):
            out.append(_hit("download-write-run", "medium",
                            "Downloads something, saves it to a temp file and runs a program", path, text, m.start()))
    return out


# Rules that match the incident's malware itself (few false alarms anywhere). Everything else is a
# heuristic: shown for review, but never acted on in bulk and not reported inside installed packages.
HIGH_CONFIDENCE_RULES = {"known-malware", "blockchain-payload", "vscode-autorun-task", "vscode-allow-auto-tasks",
                         "vscode-hidden-script", "npm-script-side-file", "devcontainer-command",
                         "workflow-secrets-dump", "workflow-exfiltration"}

# A leak, not an attack: reported everywhere, but never a reason to refuse a fetch/pull/clone.
WARN_ONLY_RULES = {"secrets-file-committed"}


# ---------------------------------------------------------------- obfuscation

OBF_ID = re.compile(r"\b_0x[0-9a-f]{4,6}\b", re.I)
HEX_LIT = re.compile(r"\b0x[0-9a-f]{1,6}\b", re.I)
JS_HINT = re.compile(r"\brequire\s*\(|\bfunction\b|=>|\bconst\b|\bvar\b", re.I)
# Files that normally have long lines; never treated as hidden payloads.
DATA_EXT = (".json", ".lock", ".svg", ".csv", ".tsv", ".map", ".xml", ".snap", ".pem", ".crt", ".txt", ".log",
            ".ipynb", ".geojson", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".sql", ".po", ".pot")
# Variation selectors, zero-width and tag characters (used to hide code, e.g. GlassWorm).
# U+FE0F and U+200D are left out: emoji use them.
INVISIBLE = re.compile("[\ufe00-\ufe0e\u200b\u200c\u2060\u2062-\u2064"
                       "\U000e0000-\U000e007f\U000e0100-\U000e01ef]")


def _obfuscation(path: str, text: str) -> list[Finding]:
    out = []
    low = path.lower()
    vendor = is_vendor(path)
    ids = OBF_ID.findall(text)
    if len(ids) >= 20:
        m = OBF_ID.search(text)
        out.append(_hit("obfuscated-js", "medium" if vendor else "high",
                        f"Obfuscated JavaScript ({len(ids)} _0x... names)", path, text, m.start()))
    name = low.rsplit("/", 1)[-1]
    extensionless = "." not in name.lstrip(".")
    hexes = HEX_LIT.findall(text) if not ids else []
    if len(hexes) >= 150 and JS_HINT.search(text) and not low.endswith(DATA_EXT):
        m = HEX_LIT.search(text)
        out.append(_hit("obfuscated-js", "medium" if vendor else "high",
                        f"Obfuscated JavaScript ({len(hexes)} hex number literals)", path, text, m.start()))
    if (low.endswith(CODE_EXT) or extensionless) and not vendor:
        longest, pos, idx = 0, 0, 0
        for ln in text.split("\n"):
            if len(ln) > longest:
                longest, pos = len(ln), idx
            idx += len(ln) + 1
        if longest > 4000 and not ids and not (len(hexes) >= 150):
            sev = "high" if low.endswith(".py") or (extensionless and JS_HINT.search(text)) else "medium"
            out.append(_hit("very-long-line", sev, f"One line is {longest} characters long (possible hidden payload)",
                            path, text, pos))
    if not low.endswith(DOC_EXT):
        hidden = INVISIBLE.findall(text)
        if len(hidden) >= 10:
            m = INVISIBLE.search(text)
            out.append(_hit("invisible-unicode", "high",
                            f"{len(hidden)} invisible Unicode characters (can hide code)", path, text, m.start()))
    return out


# ---------------------------------------------------------------- install / startup hooks

NPM_LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "preprepare", "postprepare", "prepublish")
RISKY_CMD = re.compile(
    r"\b(?:curl|wget|iwr|Invoke-WebRequest|powershell|pwsh)\b|https?://|node\s+-e\b|\beval\b|base64"
    r"|\b(?:ba)?sh\s+-c\b|\.vscode[/\\]|\bnohup\b", re.I)
HIDDEN_FILE_RUN = re.compile(r"\bnode\s+(?:\./)?\.\w", re.I)
# "node init && next dev": runs a file with no extension (or a dot-file) as a side step.
NODE_ODD_FILE = re.compile(r"(?:^|&&|;|\|\|)\s*node\s+(?:\./)?((?:\w[\w-]*/)*\.?\w[\w-]*)\s*(?:&&|;|\|\||$)")


def _npm(path: str, text: str) -> list[Finding]:
    if not path.lower().endswith("package.json") or is_vendor(path):
        return []
    try:
        scripts = json.loads(text).get("scripts")
    except (ValueError, AttributeError, RecursionError):
        return []
    if not isinstance(scripts, dict):
        return []
    out = []
    for key in NPM_LIFECYCLE:
        cmd = scripts.get(key)
        if not isinstance(cmd, str):
            continue
        idx = max(text.find(f'"{key}"'), 0)
        if RISKY_CMD.search(cmd):
            out.append(_hit("npm-install-script", "high",
                            f'npm "{key}" script downloads or runs hidden code', path, text, idx))
        elif HIDDEN_FILE_RUN.search(cmd):
            out.append(_hit("npm-install-script", "medium", f'npm "{key}" script runs a hidden file',
                            path, text, idx))
    for key, cmd in scripts.items():
        if not isinstance(cmd, str):
            continue
        m = NODE_ODD_FILE.search(cmd)
        if m and "." not in m.group(1).rsplit("/", 1)[-1].lstrip("."):
            idx = max(text.find(f'"{key}"'), 0)
            out.append(_hit("npm-script-side-file", "high",
                            f'npm "{key}" script also runs the extension-less file "{m.group(1)}"',
                            path, text, idx))
    return out


DEVCONTAINER = re.compile(r"(^|/)\.devcontainer(/[^/]+)?/devcontainer\.json$|(^|/)\.devcontainer\.json$", re.I)
DEVC_CMD = re.compile(r'"(initializeCommand|onCreateCommand|updateContentCommand|postCreateCommand'
                      r'|postStartCommand|postAttachCommand)"\s*:\s*(\[[^\]]{0,4000}\]|"(?:[^"\\]|\\.)*")', re.I)


def _devcontainer(path: str, text: str) -> list[Finding]:
    if not DEVCONTAINER.search(path):
        return []
    out = []
    text = as_editor_reads(text)
    for m in DEVC_CMD.finditer(text):
        if RISKY_CMD.search(m.group(2)):
            out.append(_hit("devcontainer-command", "high",
                            f"Dev container {m.group(1)} downloads or runs hidden code", path, text, m.start()))
    return out


WORKFLOW = re.compile(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", re.I)
SECRETS_DUMP = re.compile(r"toJSON\(\s*secrets\s*\)", re.I)
EXFIL_HOST = re.compile(r"webhook\.site|requestbin|pipedream\.net|ngrok(?:-free)?\.(?:io|app)|interactsh|oast\.", re.I)


def _workflow(path: str, text: str) -> list[Finding]:
    if not WORKFLOW.search(path):
        return []
    m = SECRETS_DUMP.search(text)
    if m:
        return [_hit("workflow-secrets-dump", "critical", "GitHub workflow dumps all repository secrets",
                     path, text, m.start())]
    m = EXFIL_HOST.search(text)
    if m and "secrets." in text:
        return [_hit("workflow-exfiltration", "high", "GitHub workflow sends data to a request-catcher site",
                     path, text, m.start())]
    return []


# ---------------------------------------------------------------- entry points

ENV_FILE = re.compile(r"(^|/)\.env(\.[\w-]+)?$", re.I)
ENV_TEMPLATE = re.compile(r"\.(example|sample|template|dist|defaults?)$", re.I)


def git_path_rules(path: str) -> list[Finding]:
    """Only for files inside commits: a .env file on disk is normal, in a commit it leaks secrets."""
    if ENV_FILE.search(path) and not ENV_TEMPLATE.search(path):
        return [Finding("secrets-file-committed", "high", "Secrets file (.env) is inside a commit", path)]
    return []


def path_rules(path: str) -> list[Finding]:
    m = VSCODE_FILE.search(path)
    if m and not m.group(2).lower().endswith(VSCODE_OK_EXT):
        return [Finding("vscode-hidden-script", "high",
                        "Unexpected file inside .vscode/ (VS Code never needs scripts there)", path)]
    return []


def content_rules(path: str, text: str, extra_iocs=(), known_only=False) -> list[Finding]:
    """``known_only``: just the rules in HIGH_CONFIDENCE_RULES, which is much faster."""
    out = []
    low = text.lower()
    for ioc in (*KNOWN_IOCS, *extra_iocs):
        if ioc and ioc.lower() in low:
            out.append(_hit("known-malware", "critical", f"Contains a known malware indicator ({ioc[:24]})",
                            path, text, low.index(ioc.lower())))
    loaders = (_blockchain,) if known_only else (_loaders, _obfuscation)
    for rule in (_vscode, *loaders, _npm, _devcontainer, _workflow):
        try:
            out.extend(rule(path, text))
        except Exception as exc:  # a crafted file must not end the scan, nor pass unseen
            out.append(Finding("could-not-check", "high", f"This file breaks the check ({type(exc).__name__}); it may "
                               "be made to do that", path))
    return [f for f in out if f.rule in HIGH_CONFIDENCE_RULES] if known_only else out
