"""Targeted MOD²SAD PowerPoint recovery: download only hashes that the
metadata sweep confirmed as PowerPoint-family on MalwareBazaar.

For each candidate: get_file (AES zip 'infected', pyzipper), verify the inner
file's SHA-256 equals the requested MOD2SAD hash, structural validation (OLE
magic / OPC ppt parts), then store under
E:\\MalGuard-Data\\powerpoint\\malicious\\mod2sad\\ with a manifest row.
"""
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")
from mb_client import post  # noqa: E402

CAND = Path(r"E:\MalGuard-Data\powerpoint\manifests\mod2sad_ppt_candidates.json")
OUT = Path(r"E:\MalGuard-Data\powerpoint\malicious\mod2sad")
MANIFEST = Path(r"E:\MalGuard-Data\powerpoint\manifests\mod2sad_ppt_downloads.jsonl")
OUT.mkdir(parents=True, exist_ok=True)

if not CAND.exists():
    print("no ppt candidates yet (sweep still running?)")
    raise SystemExit(0)
cands = json.loads(CAND.read_text(encoding="utf-8"))
print("ppt candidates:", len(cands))

import pyzipper  # noqa: E402

rows = []
for c in cands:
    sha = c["sha256"]
    try:
        raw_zip = post({"query": "get_file", "sha256_hash": sha}, raw=True,
                       timeout=120)
        if not raw_zip or not raw_zip.startswith(b"PK"):
            status = "unknown"
            try:
                status = json.loads(raw_zip.decode(errors="replace")).get(
                    "query_status", "unknown")
            except Exception:  # noqa: BLE001
                pass
            print(f"miss  {sha[:16]} (status={status})")
            continue
        with pyzipper.AESZipFile(io.BytesIO(raw_zip)) as zf:
            zf.setpassword(b"infected")
            names = zf.namelist()
            raw = zf.read(names[0])
    except Exception as e:  # noqa: BLE001
        print(f"err   {sha[:16]}: {type(e).__name__} {e}")
        continue
    actual = hashlib.sha256(raw).hexdigest()
    if actual != sha:
        print(f"hash-mismatch {sha[:16]} -> {actual[:16]}")
        continue
    # structural validation
    fmt = "other"
    if raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        fmt = "ole_ppt_candidate"
    elif raw.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf2:
                names2 = zf2.namelist()
                ct = zf2.read("[Content_Types].xml")
                if b"presentationml" in ct or b"addin.macroEnabled" in ct:
                    fmt = "pptm" if any("vbaproject" in n for n in names2) else "pptx"
        except Exception:  # noqa: BLE001
            fmt = "bad_zip"
    else:
        fmt = "not_ppt_container"
    dest = OUT / f"{sha}.pptm" if fmt in ("pptm", "pptx") else OUT / f"{sha}.ppt.ole"
    if fmt in ("other", "bad_zip", "not_ppt_container"):
        dest = OUT / f"{sha}.rejected"
        dest.write_bytes(raw)
        print(f"stored-rejected {sha[:16]} fmt={fmt}")
        rows.append({"sha256": sha, "mb_file_type": c.get("mb_file_type"),
                     "stored_as": str(dest), "structural_format": fmt,
                     "download_status": "stored_rejected_not_powerpoint"})
        continue
    dest.write_bytes(raw)
    print(f"ok    {sha[:16]} fmt={fmt} bytes={len(raw)}")
    rows.append({
        "sha256": sha, "mb_file_type": c.get("mb_file_type"),
        "stored_as": str(dest), "bytes": len(raw),
        "structural_format": fmt, "label": "malicious",
        "label_confidence": "high (MOD2SAD A-1 malicious list + MB platform)",
        "source": "MOD2SAD A-1 (MalwareBazaar-sourced families)",
        "source_url": "https://github.com/Jh1nJax/MOD2SAD (hash lists, MIT)",
        "download_status": "stored_verified",
    })

with open(MANIFEST, "w", encoding="utf-8") as f:
    for r in rows:
        f.write(json.dumps(r) + "\n")
print("stored:", sum(1 for r in rows if r["download_status"] == "stored_verified"),
      "/", len(rows))
