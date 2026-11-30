# Building Palisade Forged (the book)

The project's technical record and operations runbook, written alongside the code. Each slice
updates its chapter (Part II or III) and any runbook procedure it changes (Part IV) in the same
pull request.

```bash
make book    # writes docs/book/out/Building-Palisade-Forged-Vol1.pdf
```

The first run creates `docs/book/.venv` and installs `requirements.txt` (WeasyPrint needs Pango,
which most Linux desktops already have). The book uses the Inter font if it is installed and
falls back to DejaVu Sans.

| Path | What it is |
|---|---|
| `src/00-preface.md` | Preface |
| `src/10-part1.md` | Part I: foundations, the Phase 0 architecture, how changes are made |
| `src/20-part2.md` | Part II: Phase 1, one chapter per slice, and the exit review |
| `src/30-part3.md` | Part III: Phase 2, one chapter per slice |
| `src/40-part4.md` | Part IV: the runbook |
| `src/50-part5.md` | Part V: next slices and open gaps |
| `src/60-appendices.md` | Commands, settings, permission matrix, Wazuh rules, ADR index, glossary |
| `book.css` | Page layout and typography |
| `build.py` | Markdown to HTML to PDF |

Conventions: table captions go on the line after a table as `{: .caption="Table N.N · Title"}`;
runbook procedures keep the When / Before you start / Steps / Expected result / If it fails layout;
only commands that have been run successfully go into the runbook.
