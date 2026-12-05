"""Inspect the reviewed TM471B report: word counts, placeholders, figures, tables."""
import re
import docx
from pathlib import Path

d = docx.Document(r"I:\Graduation Project Report\MalGuard_TM471B_PartB_Final_Reviewed.docx")
paras = d.paragraphs

# chapter word counts
def ch_bounds():
    idx = {}
    for i, p in enumerate(paras):
        t = p.text.strip()
        if p.style.name == "Heading 1" and t.startswith("Chapter"):
            n = int(re.match(r"Chapter (\d)", t).group(1))
            idx[n] = i
        elif p.style.name == "Heading 1" and t == "References":
            idx["ref"] = i
        elif p.style.name == "Heading 1" and "الملخص" in t:
            idx["ar"] = i
    return idx

b = ch_bounds()
order = sorted([(v, k) for k, v in b.items()])
counts = {}
for j, (start, key) in enumerate(order):
    end = order[j + 1][0] if j + 1 < len(order) else len(paras)
    w = sum(len(p.text.split()) for p in paras[start:end])
    counts[str(key)] = w
print("word counts:", counts)
print("main body total:", sum(v for k, v in counts.items() if str(k).isdigit()))

# placeholders / leftover template text
pat = re.compile(r"(PLACEHOLDER|Write the (figure|table)|Text here\.|\[.*?PLACEHOLDER.*?\]|Dr\. Name|<Project|xxx|\[Insert)", re.I)
print("\nplaceholder-ish paragraphs:")
for i, p in enumerate(paras):
    if pat.search(p.text):
        print(" ", i, "|", p.text.strip()[:110])

# figures (inline shapes) and captions
print("\ninline images:", len(d.inline_shapes))
caps = [p.text.strip() for p in paras if re.match(r"^(Figure|Table|الشكل|الجدول)\s*\d", p.text.strip())]
print("captions found:", len(caps))
for c in caps[:30]:
    print("  ", c[:100])

# tables inventory
print("\ntables:", len(d.tables))
for ti, t in enumerate(d.tables):
    first = " | ".join(c.text.strip()[:22] for c in t.rows[0].cells)[:110]
    print(f"  T{ti}: {len(t.rows)}x{len(t.columns)} | {first}")
