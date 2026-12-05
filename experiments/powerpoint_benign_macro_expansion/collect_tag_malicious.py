"""Download ~40 independent malicious ppam + pptx from the tag lists."""
import hashlib
import io
import json
import sys
import time
import zipfile
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")
from mb_client import post  # noqa: E402
import pyzipper  # noqa: E402

corpus = {json.loads(l)["sha256"] for l in open(
    r"E:\MalGuard-Data\powerpoint\manifests\consolidated_corpus.jsonl",
    encoding="utf-8")}
outdir = Path(r"E:\MalGuard-Data\powerpoint\benign_macro_expansion\malicious")
man_path = Path(r"D:\MalGuard\experiments\powerpoint_benign_macro_expansion"
                r"\independent_malicious_manifest.jsonl")
have = set()
if man_path.exists():
    have = {json.loads(l)["sha256"] for l in man_path.read_text(
        encoding="utf-8").splitlines() if l.strip()}

TARGETS = {"ppam": 40, "pptx": 20}
rows = []
for tag, goal in TARGETS.items():
    r = post({"query": "get_taginfo", "tag": tag, "limit": 1000})
    data = [d for d in (r.get("data") or [])
            if (d.get("sha256_hash") or d.get("sha256") or "").lower()
            not in corpus]
    print(tag, "candidates:", len(data))
    got = 0
    for d in data:
        if got >= goal:
            break
        sha = (d.get("sha256_hash") or d.get("sha256")).lower()
        if sha in have:
            continue
        time.sleep(2)
        raw_zip = post({"query": "get_file", "sha256_hash": sha}, raw=True,
                       timeout=120)
        if not isinstance(raw_zip, (bytes, bytearray)) or \
                not raw_zip.startswith(b"PK"):
            continue
        try:
            with pyzipper.AESZipFile(io.BytesIO(raw_zip)) as zf:
                zf.setpassword(b"infected")
                raw = zf.read(zf.namelist()[0])
        except Exception:  # noqa: BLE001
            continue
        if hashlib.sha256(raw).hexdigest() != sha:
            continue
        fmt = "other"
        if raw.startswith(b"PK\x03\x04"):
            try:
                with zipfile.ZipFile(io.BytesIO(raw)) as z2:
                    ct = z2.read("[Content_Types].xml")
                    names = z2.namelist()
                    if b"addin.macroEnabled" in ct:
                        fmt = "ppam"
                    elif b"template.macroEnabled" in ct:
                        fmt = "potm"
                    elif b"presentationml" in ct:
                        fmt = ("pptm" if any("vbaproject" in n for n in names)
                               else "pptx")
            except Exception:  # noqa: BLE001
                fmt = "bad_zip"
        if fmt in ("other", "bad_zip"):
            continue
        dest = outdir / f"{sha}.{fmt}"
        dest.write_bytes(raw)
        rows.append({
            "sha256": sha, "path": str(dest), "structural_format": fmt,
            "mb_file_type": tag, "file_name": d.get("file_name"),
            "bytes": len(raw), "label": "malicious",
            "label_confidence":
                "high (MalwareBazaar confirmed-malware platform)",
            "source": "MalwareBazaar (independent collection)",
            "source_url": f"https://bazaar.abuse.ch/sample/{sha}/",
            "download_status": "stored_verified",
        })
        have.add(sha)
        got += 1
        print(f"  ok {sha[:16]} fmt={fmt}")

with open(man_path, "a", encoding="utf-8") as f:
    for r in rows:
        f.write(json.dumps(r) + "\n")
from collections import Counter
print("total independent malicious now:", len(have),
      dict(Counter(r["structural_format"] for r in rows)))
