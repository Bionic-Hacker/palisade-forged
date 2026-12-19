"""Build the Palisade Forged book: Markdown chapters -> HTML -> PDF (WeasyPrint).

Run with `make book`. Chapters are src/*.md, in file-name order.
"""

# ruff: noqa: E501 - the cover, colophon and logo are HTML templates, kept on one line each

from __future__ import annotations

import re
from pathlib import Path

import markdown
from weasyprint import HTML

ROOT = Path(__file__).parent
SRC = ROOT / "src"
OUT = ROOT / "out"
EDITION = "Volume 1 · Phase 0 to Phase 3, Slice 2"
DATE = "December 18, 2026"

LOGO = """<svg viewBox="0 0 120 140" xmlns="http://www.w3.org/2000/svg" class="logo">
<path d="M10 8 H110 V78 L60 132 L10 78 Z" fill="none" stroke="{c}" stroke-width="5" stroke-linejoin="miter"/>
<g fill="{c}">
<path d="M24 98 V44 L30 36 L36 44 V98 Z"/>
<path d="M42 104 V34 L48 26 L54 34 V104 Z"/>
<path d="M54 110 V24 L60 14 L66 24 V110 Z" fill="{a}"/>
<path d="M66 104 V34 L72 26 L78 34 V104 Z"/>
<path d="M84 98 V44 L90 36 L96 44 V98 Z"/>
</g>
<rect x="18" y="96" width="84" height="7" fill="{c}"/>
</svg>"""


def convert(text: str) -> str:
    # Table captions: a line `{: .caption="..."}` right after a table.
    text = re.sub(
        r'^\{: \.caption="([^"]+)"\}\s*$',
        lambda m: f'<p class="tcap">{m.group(1)}</p>',
        text,
        flags=re.M,
    )
    return markdown.markdown(
        text,
        extensions=["tables", "pymdownx.superfences", "attr_list", "md_in_html", "sane_lists"],
        output_format="html5",
    )


def main() -> None:
    body = []
    toc = []
    for path in sorted(SRC.glob("*.md")):
        html = convert(path.read_text())
        body.append(html)
    content = "\n".join(body)

    # Collect the contents: part pages and chapter headings, in order.
    for m in re.finditer(r'<div class="part">.*?</div>|<h1 id="([^"]+)">(.*?)</h1>', content, re.S):
        if m.group(0).startswith('<div class="part">'):
            num = re.search(r'<p class="part-num">(.*?)</p>', m.group(0)).group(1)
            h = re.search(r'<h1 id="([^"]+)">(.*?)</h1>', m.group(0))
            toc.append(("part", h.group(1), f"{num} · {h.group(2)}"))
        else:
            toc.append(("ch", m.group(1), m.group(2)))
    # Chapter h1s get a class (part titles are styled through their wrapper).
    content = re.sub(
        r'(<div class="part">.*?</div>)|<h1 id="',
        lambda m: m.group(1) if m.group(1) else '<h1 class="chapter" id="',
        content,
        flags=re.S,
    )

    toc_html = ['<nav class="toc"><h1 class="toc-title">Contents</h1><ul>']
    for kind, anchor, title in toc:
        title_text = re.sub(r"<[^>]+>", "", title)
        toc_html.append(f'<li class="toc-{kind}"><a href="#{anchor}">{title_text}</a></li>')
    toc_html.append("</ul></nav>")

    cover = f"""
<section class="cover">
  <div class="cover-top">{LOGO.format(c="#d4af37", a="#f0d88f")}</div>
  <p class="cover-kicker">PALISADE <span>FORGED</span></p>
  <h1 class="cover-title">Building Palisade Forged</h1>
  <p class="cover-sub">An enterprise security monitoring and vulnerability management platform, from a $0 lab to an enterprise blueprint</p>
  <p class="cover-sub2">Technical record and operations runbook</p>
  <div class="cover-foot">
    <p class="cover-ed">{EDITION}</p>
    <p>Derrick L. Mack</p>
    <p class="cover-tag">Engineer. Defend. Govern.</p>
  </div>
</section>
<section class="colophon">
  <p><strong>Building Palisade Forged</strong><br>{EDITION}<br>{DATE}</p>
  <p>Covers Phase 0 (architecture), Phase 1, Slices 1 to 6 (tagged v0.1.0), and Phase 2, Slices 1 to 8 (complete; see the Phase 2 exit review), the move to PostgreSQL 18 and the dependency upkeep, and Phase 3: Greenbone's scans, results without a CVE (Slice 2), the POA&amp;M export in NIST OSCAL, FedRAMP's 2026 vulnerability evaluation and reports, and scans under approval. The pages use the interface's palette: midnight verdigris, gold, polished bronze and brushed nickel.</p>
  <p>Repository: github.com/Bionic-Hacker/palisade-forged. Every technical claim in this book is drawn from the repository's code, tests, architecture decision records, runbooks and CI history. Runbook procedures contain only commands that have been run successfully.</p>
  <p>Compliance content is mapping and gap analysis only. Palisade Forged does not claim FedRAMP, FISMA, CMMC or ISO certification.</p>
  <p>Wazuh, OpenVAS, Velociraptor, osquery, Fleet, MeshCentral, Suricata, Zeek, Nuclei, Nessus and other product names belong to their owners and are used only to identify the tools integrated.</p>
</section>
"""
    css = (ROOT / "book.css").read_text()
    doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Building Palisade Forged</title><meta name="author" content="Derrick L. Mack">
<style>{css}</style></head><body>
{cover}
{"".join(toc_html)}
<main>{content}</main>
</body></html>"""
    OUT.mkdir(exist_ok=True)
    (OUT / "book.html").write_text(doc)
    HTML(string=doc, base_url=str(ROOT)).write_pdf(OUT / "Building-Palisade-Forged-Vol1.pdf")
    print("built", OUT / "Building-Palisade-Forged-Vol1.pdf")


if __name__ == "__main__":
    main()
