"""Phase 3: validate, dedupe, and manifest the collected benign macro files.

For every file in raw/: sha256, structural classification via [Content_Types]
(macroEnabled main part), VBA project presence, size, repo provenance; then
dedupe and check overlap against consolidated corpus, benign_pptm_manifest,
and MOD2SAD downloads. Output: independent_benign_manifest.jsonl.
"""
import hashlib
import io
import json
import zipfile
from pathlib import Path
from collections import Counter

RAW = Path(r"E:\MalGuard-Data\powerpoint\benign_macro_expansion\raw")
OUT = Path(r"D:\MalGuard\experiments\powerpoint_benign_macro_expansion"
           r"\independent_benign_manifest.jsonl")

CORPUS = {json.loads(l)["sha256"] for l in Path(
    r"E:\MalGuard-Data\powerpoint\manifests\consolidated_corpus.jsonl")
    .read_text(encoding="utf-8").splitlines() if l.strip()}
BENIGN_PPTM = {json.loads(l)["sha256"] for l in Path(
    r"E:\MalGuard-Data\powerpoint\manifests\benign_pptm_manifest.jsonl")
    .read_text(encoding="utf-8").splitlines() if l.strip()}
MOD2SAD = {json.loads(l)["sha256"] for l in Path(
    r"E:\MalGuard-Data\powerpoint\manifests\mod2sad_ppt_downloads.jsonl")
    .read_text(encoding="utf-8").splitlines() if l.strip()}


def classify(raw: bytes):
    if raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole_other", False
    if not raw.startswith(b"PK\x03\x04"):
        return "not_ooxml", False
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            names = zf.namelist()
            ct = zf.read("[Content_Types].xml").decode("utf-8", "replace")
            main_ppt = (
                "presentationml" in ct
                or "addin.macroEnabled" in ct
                or "template.macroEnabled" in ct
                or "presentation.macroEnabled" in ct)
            if not main_ppt:
                return "ooxml_not_presentation", False
            macro = ("macroEnabled" in ct
                     or any("vbaProject" in n for n in names)
                     or any("vbaProject" in n for n in ct.split()))
            kind = "pptm"
            if "addin.macroEnabled" in ct:
                kind = "ppam"
            elif "template.macroEnabled" in ct:
                kind = "potm"
            elif "presentation.macroEnabled" in ct:
                kind = "pptm"
            return kind, bool(macro)
    except Exception:  # noqa: BLE001
        return "bad_zip", False


rows, seen = [], {}
overlap = Counter()
for p in sorted(RAW.rglob("*")):
    if not p.is_file():
        continue
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    fmt, has_vba = classify(raw)
    repo = p.parent.name
    if fmt in ("pptm", "ppam", "potm"):
        rel = p.relative_to(RAW)
        prior = "consolidated_corpus" if sha in CORPUS else ""
        prior += "|benign_pptm_manifest" if sha in BENIGN_PPTM else ""
        prior += "|mod2sad" if sha in MOD2SAD else ""
        if sha in seen:
            seen[sha]["duplicates"].append(str(rel))
            continue
        row = {
            "sha256": sha,
            "path": str(p),
            "repo": repo,
            "member_name": p.name,
            "bytes": len(raw),
            "structural_format": fmt,
            "vba_present": has_vba,
            "prior_overlap": prior or "none",
            "label": "benign",
            "label_confidence": "high (source: open-source office library "
                                "test asset or public VBA macro repository)",
            "source_group": repo,
            "source_url": f"https://github.com/{repo}",
            "duplicates": [],
        }
        rows.append(row)
        seen[sha] = row
        overlap[prior or "none"] += 1

with open(OUT, "w", encoding="utf-8") as f:
    for r in rows:
        f.write(json.dumps(r) + "\n")

fmt_c = Counter(r["structural_format"] for r in rows)
vba_c = Counter((r["structural_format"], r["vba_present"]) for r in rows)
grp = Counter(r["source_group"] for r in rows)
print(f"unique benign macro-family files: {len(rows)}")
print("formats:", dict(fmt_c))
print("vba:", dict(vba_c))
print("prior overlap:", dict(overlap))
print("source groups:", dict(grp))
new = [r for r in rows if r["prior_overlap"] == "none"]
print("fully new (no prior training overlap):", len(new))
print("new formats:", dict(Counter(r["structural_format"] for r in new)))
