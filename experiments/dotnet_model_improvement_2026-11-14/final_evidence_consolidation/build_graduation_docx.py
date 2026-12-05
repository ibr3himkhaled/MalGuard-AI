"""Build MalGuard_Final_Report_Draft.docx from the official TM471-B template.

The original template is NOT modified: the file is copied to the destination
first, then the copy is filled in. Content is parsed from the Markdown source
(docs/reports/MALGUARD_FINAL_GRADUATION_REPORT.md): # -> H1, ## -> H2,
### -> H3, bullets -> List Bullet, tables -> docx tables, plain -> Normal.
"""
from __future__ import annotations

import re
import shutil
from pathlib import Path

import docx
from docx.oxml.ns import qn

TEMPLATE = Path(r"I:\Graduation Project Report\TM471-B-Report-Template.docx")
DEST = Path(r"I:\Graduation Project Report\MalGuard_Final_Report_Draft.docx")
MD = Path(r"D:\MalGuard\docs\reports\MALGUARD_FINAL_GRADUATION_REPORT.md")

shutil.copyfile(TEMPLATE, DEST)
doc = docx.Document(str(DEST))

# ---- fill title page placeholders ----
replacements = {
    "<Project TITLE>": "MalGuard — Multi-Format Static Malware Detection Platform",
    "Subtitle": "Static Analysis and Machine-Learning Detection with an External Managed .NET Malware Validation",
    "Name and ID": "[STUDENT NAME AND ID — PLACEHOLDER]",
}
for p in doc.paragraphs[:40]:
    t = p.text.strip()
    if t in replacements:
        new = replacements[t]
        if p.runs:
            p.runs[0].text = new
            for r in p.runs[1:]:
                r.text = ""
        else:
            p.text = new
    elif t.startswith("TM471B:"):
        if p.runs:
            p.runs[0].text = "TM471B: Final Year Project, Fall 2026/2027\nSupervisor: [SUPERVISOR NAME — PLACEHOLDER]"
            for r in p.runs[1:]:
                r.text = ""
        else:
            p.text = "TM471B: Final Year Project, Fall 2026/2027\nSupervisor: [SUPERVISOR NAME — PLACEHOLDER]"

# ---- parse markdown into blocks ----
def add_runs(p, text: str) -> None:
    import re as _re
    parts = _re.split(r"(\*\*[^*]+\*\*)", text)
    for part in parts:
        if part.startswith("**") and part.endswith("**"):
            r = p.add_run(part[2:-2])
            r.bold = True
        elif part:
            p.add_run(part)


lines = MD.read_text(encoding="utf-8").splitlines()
blocks = []  # (kind, payload)
i = 0
para_buf: list[str] = []
while i < len(lines):
    ln = lines[i]
    s = ln.strip()
    if s.startswith("|") and i + 1 < len(lines) and set(lines[i + 1].replace("|", "").replace("-", "").replace(" ", "")) <= {":"} and lines[i + 1].strip().startswith("|"):
        rows = []
        while i < len(lines) and lines[i].strip().startswith("|"):
            cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
            rows.append(cells)
            i += 1
        blocks.append(("table", rows))
        continue
    if s.startswith("# "):
        blocks.append(("h1", s[2:].strip()))
    elif s.startswith("## "):
        blocks.append(("h2", s[3:].strip()))
    elif s.startswith("### "):
        blocks.append(("h3", s[4:].strip()))
    elif re.match(r"^\d+\.\s", s):
        blocks.append(("num", re.sub(r"^\d+\.\s+", "", s)))
    elif s.startswith("- "):
        blocks.append(("bullet", s[2:].strip()))
    elif s == "---":
        pass
    elif s.startswith("*[") or s.startswith("*Note"):
        blocks.append(("normal", s.strip("*")))
    elif s.startswith("**") and s.rstrip().endswith("**"):
        blocks.append(("normal", s))
    elif s:
        para_buf.append(s)
    else:
        if para_buf:
            blocks.append(("normal", " ".join(para_buf)))
            para_buf = []
    i += 1
if para_buf:
    blocks.append(("normal", " ".join(para_buf)))

# ---- clean template front-matter guidance text (Arabic tips, separators), fill abstract ----
abstract_text = None
for bi, (kind, payload) in enumerate(blocks):
    if kind in ("h1", "h2") and payload.strip() == "Abstract":
        for kind2, payload2 in blocks[bi + 1:]:
            if kind2 == "normal" and payload2.startswith("Malicious software continues"):
                abstract_text = payload2
                break
        break
if abstract_text:
    paras = doc.paragraphs
    ab_idx = next(i for i, p in enumerate(paras) if p.style.name == "H1" and p.text.strip() == "Abstract")
    anchor = paras[ab_idx]
    new_p = doc.add_paragraph(style="Normal")
    add_runs(new_p, abstract_text)
    anchor._element.addnext(new_p._element)
# remove guidance/tip paragraphs anywhere in front matter
for p in list(doc.paragraphs):
    t = p.text.strip()
    if t.startswith("نصائح") or t.startswith("---") or (t.startswith("عدد الكلمات") and len(t) < 200 and "الفصل الثاني" in t):
        p._element.getparent().remove(p._element)

# ---- clear template body between 'Chapter 1 Introduction' H1 and end ----
paras = doc.paragraphs
start_idx = next(i for i, p in enumerate(paras) if p.style.name == "H1" and p.text.strip().startswith("Chapter 1"))
# delete all body paragraphs from start_idx to the last paragraph (keep nothing after; we re-insert everything)
body = doc.element.body
for p in paras[start_idx:]:
    p._element.getparent().remove(p._element)

# also drop template tables? tables in body remain; remove all tables (template placeholders)
for t in list(doc.tables):
    t._element.getparent().remove(t._element)


def insert_para(text: str, style: str) -> None:
    p = doc.add_paragraph(text, style=style)


def style_for(kind: str, text: str) -> str:
    if kind == "h1":
        return "H1"
    if kind == "h2":
        if text.startswith("Chapter ") or text in ("References", "Abstract"):
            return "H1"
        return "H2"
    if kind == "h3":
        return "H3"
    if kind == "bullet":
        return "List Paragraph"
    if kind == "num":
        return "List Paragraph"
    return "Normal"


# bold-run handling is defined above (add_runs)


# render only from the first chapter block onward (front matter handled in template)
start_bi = next(i for i, (k, t) in enumerate(blocks) if k in ("h1", "h2") and t.strip().startswith("Chapter 1"))
for kind, payload in blocks[start_bi:]:
    if kind == "table":
        rows = payload
        tbl = doc.add_table(rows=len(rows), cols=len(rows[0]))
        tbl.style = "Table Grid"
        for ri, row in enumerate(rows):
            for ci, cell in enumerate(row):
                if ci < len(tbl.rows[ri].cells):
                    tbl.rows[ri].cells[ci].text = cell
    else:
        p = doc.add_paragraph(style=style_for(kind, payload))
        add_runs(p, payload)

doc.save(str(DEST))
print("saved", DEST)
print("paragraphs:", len(doc.paragraphs))
