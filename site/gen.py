#!/usr/bin/env python3
"""rvault.net site generator: wraps each src/pages/*.html body in the shared header/footer and writes it next to this file."""
import pathlib, re, shutil
ROOT = pathlib.Path(__file__).parent
SRC, OUT = ROOT / "src", ROOT
MARK = ('<svg width="{s}" height="{s}" viewBox="0 0 64 64" fill="none" aria-hidden="true">'
        '<rect x="2" y="2" width="60" height="60" fill="#3d4f3d"/>'
        '<rect x="18" y="18" width="28" height="28" fill="#f4f2ed"/>'
        '<rect x="18" y="18" width="28" height="14" fill="#9fb08f"/></svg>')
NAV = [("how-it-works", "How it works"), ("security", "Security"), ("self-host", "Self-host"),
       ("roadmap", "Roadmap"), ("docs", "Docs"), ("download", "Download")]
def page(slug, title, body):
    nav = "".join(f'<a href="{s}.html"{" class=on" if s == slug else ""}>{t}</a>' for s, t in NAV)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<link rel="icon" href="icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="site.css"></head><body>
<header class="hdr"><div class="wrap"><a class="brand" href="index.html">{MARK.format(s=26)}rvault</a>
<nav class="nav">{nav}</nav><a class="chip" href="security.html#gaps">pre-release · AGPL-3.0</a></div></header>
{body}
<footer><div class="wrap">
<div class="fb"><a class="brand" href="index.html" style="font-size:19px">{MARK.format(s=22)}rvault <span style="font-weight:400;color:var(--muted);letter-spacing:-.02em">password vault</span></a>
<p>A zero-knowledge password vault with no account. Open source under AGPL-3.0, with a commercial licence from PDG Global Limited.</p></div>
<nav><span class="label">docs</span><a href="docs.html">Get started</a><a href="docs.html#cli">Command line</a><a href="self-host.html">Self-host the server</a><a href="security.html">Threat model</a></nav>
<nav><span class="label">project</span><a href="how-it-works.html">How it works</a><a href="roadmap.html">Roadmap</a><a href="download.html">Download</a><a href="https://github.com/PDG-Global/rvault-core">Source code</a></nav>
<p class="fine">This site ships no trackers and no analytics.</p>
</div></footer>
</body></html>"""
shutil.copy(SRC / "site.css", OUT / "site.css")
for f in sorted((SRC / "pages").glob("*.html")):
    raw = f.read_text()
    m = re.match(r"<!--\s*title:\s*(.*?)\s*-->\n", raw)
    title = m.group(1) if m else "rvault"
    (OUT / f.name).write_text(page(f.stem, title, raw[m.end():] if m else raw))
    print("built", f.name)
