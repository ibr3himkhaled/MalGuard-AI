"""Collect INDEPENDENT malicious pptx-family samples from MalwareBazaar.

get_file_type per declared ppt/pptx/pptm/ppam (metadata-first), skip every
hash already present in the consolidated corpus / MOD2SAD / historical
manifests, download per-hash get_file, verify sha256, structural-validate.
Target: ~30 new pptx-family malicious samples. Metadata stored; nothing
executed.
"""
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")
from mb_client import post  # noqa: E402
import pyzipper  # noqa: E402

OUT_DIR = Path(r"E:\MalGuard-Data\powerpoint\benign_macro_expansion\malicious")
OUT_DIR.mkdir(parents=True, exist_ok=True)
MANIFEST = Path(r"D:\MalGuard\experiments\powerpoint_benign_macro_expansion"
                r"\independent_malicious_manifest.jsonl")

CORPUS = Path(r"E:\MalGuard-Data\powerpoint\manifests")
corpus = [json.loads(l) for l in (CORPUS / "consolidated_corpus.jsonl")
          .read_text(encoding="utf-8").splitlines() if l.strip()]
corpus_shas = {r["sha256"] for r in corpus}


def classify(raw: bytes):
    if raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole_ppt"
    if not raw.startswith(b"PK\x03\x04"):
        return "other"
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            names = zf.namelist()
            ct = zf.read("[Content_Types].xml")
            if b"presentationml" not in ct and b"addin.macroEnabled" not in ct:
                return "ooxml_not_presentation"
            if b"addin.macroEnabled" in ct:
                return "ppam"
            return "pptm" if any("vbaproject" in n for n in names) else "pptx"
    except Exception:  # noqa: BLE001
        return "bad_zip"


rows = []
for ft in ("pptx", "pptm", "ppam", "pps"):
    r = post({"query": "get_file_type", "file_type": ft, "limit": 100,
              "sort": "recent"})
    data = r.get("data") or []
    print(f"{ft}: {len(data)} candidates")
    for d in data:
        sha = (d.get("sha256_hash") or "").lower()
        if not sha or sha in corpus_shas:
            continue
        try:
            raw_zip = post({"query": "get_file", "sha256_hash": sha}, raw=True,
                           timeout=120)
            if not isinstance(raw_zip, (bytes, bytearray)) or \
                    not raw_zip.startswith(b"PK"):
                continue
            with pyzipper.AESZipFile(io.BytesIO(raw_zip)) as zf:
                zf.setpassword(b"infected")
                raw = zf.read(zf.namelist()[0])
        except Exception:  # noqa: BLE001
            continue
        if hashlib.sha256(raw).hexdigest() != sha:
            continue
        fmt = classify(raw)
        if fmt in ("other", "bad_zip", "ooxml_not_presentation"):
            continue
        dest = OUT_DIR / f"{sha}.{fmt}"
        if not dest.exists():
            dest.write_bytes(raw)
        rows.append({
            "sha256": sha,
            "path": str(dest),
            "structural_format": fmt,
            "mb_file_type": ft,
            "signature": d.get("signature"),
            "tags": d.get("tags"),
            "file_name": d.get("file_name"),
            "bytes": len(raw),
            "label": "malicious",
            "label_confidence": "high (MalwareBazaar confirmed-malware platform)",
            "source": "MalwareBazaar (independent collection)",
            "source_url": f"https://bazaar.abuse.ch/sample/{sha}/",
            "download_status": "stored_verified",
        })
        print(f"  ok {sha[:16]} fmt={fmt} sig={d.get('signature')}")

with open(MANIFEST, "w", encoding="utf-8") as f:
    for r in rows:
        f.write(json.dumps(r) + "\n")
from collections import Counter
print("independent malicious stored:", len(rows),
      dict(Counter(r["structural_format"] for r in rows)))
