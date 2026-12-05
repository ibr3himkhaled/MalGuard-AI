"""Inventory stored mod2sad files; verify sha256; classify structurally.

Rebuilds mod2sad_ppt_downloads.jsonl from what is actually on disk in
E:\\MalGuard-Data\\powerpoint\\malicious\\mod2sad\\, so later failing runs
cannot lose evidence. Only re-download is needed for missing hashes.
"""
import hashlib
import io
import json
import zipfile
from pathlib import Path

OUT = Path(r"E:\MalGuard-Data\powerpoint\malicious\mod2sad")
MANIFEST = Path(r"E:\MalGuard-Data\powerpoint\manifests\mod2sad_ppt_downloads.jsonl")
CAND = json.load(open(
    r"E:\MalGuard-Data\powerpoint\manifests\mod2sad_ppt_candidates.json",
    encoding="utf-8"))
by_sha = {c["sha256"]: c for c in CAND}


def classify(raw: bytes) -> str:
    if raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole_ppt_candidate"
    if raw.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                names = zf.namelist()
                ct = zf.read("[Content_Types].xml")
                if b"presentationml" in ct or b"addin.macroEnabled" in ct:
                    return "pptm" if any("vbaproject" in n for n in names) else "pptx"
                return "ooxml_not_presentation"
        except Exception:  # noqa: BLE001
            return "bad_zip"
    return "not_ppt_container"


rows = []
on_disk = {}
for p in sorted(OUT.iterdir()):
    raw = p.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    fmt = classify(raw)
    on_disk[sha] = (p, raw, fmt)
    cand = by_sha.get(sha, {})
    ok = fmt in ("pptm", "pptx", "ole_ppt_candidate")
    rows.append({
        "sha256": sha,
        "mb_file_type": cand.get("mb_file_type"),
        "name": cand.get("name"),
        "signature": cand.get("sig"),
        "stored_as": str(p),
        "bytes": len(raw),
        "structural_format": fmt,
        "label": "malicious" if ok else "rejected_not_powerpoint",
        "label_confidence": "high (MOD2SAD A-1 malicious list + MB platform)"
        if ok else "",
        "source": "MOD2SAD A-1 (MalwareBazaar-sourced families)",
        "source_url": "https://github.com/Jh1nJax/MOD2SAD (hash lists, MIT)",
        "download_status": "stored_verified" if ok else "stored_rejected_not_powerpoint",
    })

missing = [c for c in CAND if c["sha256"] not in on_disk]
with open(MANIFEST, "w", encoding="utf-8") as f:
    for r in rows:
        f.write(json.dumps(r) + "\n")

from collections import Counter
print("on disk:", len(rows), Counter((r["structural_format"], r["download_status"]) for r in rows))
print("missing (need download):", len(missing))
for c in missing:
    print("  ", c["sha256"][:16], c.get("mb_file_type"), (c.get("name") or "")[:40])
