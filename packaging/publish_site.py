"""Copy the built apps into website/downloads and update version, sizes and checksums on the page.

    python packaging/publish_site.py dist/v1.2.0
    python packaging/publish_site.py dist/v1.2.0 OWNER/REPO    # link to that repository's latest GitHub release
"""
import hashlib
import re
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from gitprotector import __version__ as V  # noqa: E402

built, site = Path(sys.argv[1]), ROOT / "website"
out = site / "downloads"
out.mkdir(exist_ok=True)
for src, name in ((f"GitProtector-Setup-{V}.exe", "GitProtector-Setup.exe"),
                  (f"gitprotector_{V}_amd64.deb", "gitprotector_amd64.deb"),
                  ("GitProtector-linux-x86_64.tar.gz", "GitProtector-linux-x86_64.tar.gz")):
    shutil.copy(built / src, out / name)
with zipfile.ZipFile(out / "GitProtector-source.zip", "w", zipfile.ZIP_DEFLATED) as z:
    files = [ROOT / n for n in ("README.md", "LICENSE", "CODE_SIGNING.md")] + [p for d in ("gitprotector", "packaging", "tests") for p in (ROOT / d).rglob("*")]
    for p in files:
        if p.is_file() and "__pycache__" not in p.parts:
            z.write(p, Path("GitProtector-source") / p.relative_to(ROOT))
downloads = [p for p in sorted(out.iterdir()) if p.name != "SHA256SUMS.txt"]
(out / "SHA256SUMS.txt").write_text(
    "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in downloads), newline="\n")
page = (site / "index.html").read_text(encoding="utf-8")
page = re.sub(r"(<span data-version>)[^<]*", rf"\g<1>{V}", page)
for p in downloads:
    size = p.stat().st_size
    text = f"{size / 1e6:.0f} MB" if size >= 1e6 else f"{size / 1e3:.0f} KB"
    page = re.sub(rf'(data-size="{re.escape(p.name)}">)[^<]*', rf"\g<1>{text}", page)
if len(sys.argv) > 2:
    page = re.sub(r'href="[^"]*/(?=(?:' + "|".join(re.escape(p.name) for p in [*downloads, out / "SHA256SUMS.txt"]) + r')")',
                  f'href="https://github.com/{sys.argv[2]}/releases/latest/download/', page)
(site / "index.html").write_text(page, encoding="utf-8", newline="\n")
print(f"website/ updated for version {V}")
