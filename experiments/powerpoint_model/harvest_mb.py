"""Harvest PowerPoint malware samples from MalwareBazaar.

Stage 1: collect sha256 candidate lists (file_type + tags) with metadata.
Stage 2: download via query=get_file (AES zip, pw 'infected'), extract with
pyzipper, validate actual format by magic bytes, store, and append manifest.
Never executes or renders sample content; static bytes only.
"""
from __future__ import annotations

import hashlib
import io
import json
import sys
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")
from mb_client import post  # noqa: E402

import pyzipper  # noqa: E402

DATA = Path(r"E:\MalGuard-Data\powerpoint")
MAL = DATA / "malicious"
MANIFEST = DATA / "manifests" / "mb_malicious.jsonl"
CAND = DATA / "manifests" / "mb_candidates.json"

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ZIP_MAGIC = b"PK\x03\x04"


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def collect_candidates() -> list[dict]:
    if CAND.exists():
        return json.loads(CAND.read_text(encoding="utf-8"))
    seen: dict[str, dict] = {}
    queries: list[tuple[str, str, str]] = []
    for ft in ("ppt", "pptx", "pptm"):
        queries.append(("file_type", ft, ft))
    for tag in ("ppt", "pptx", "pptm", "Office", "maldoc", "PPS", "pps"):
        queries.append(("tag", tag, f"tag:{tag}"))
    for kind, value, label in queries:
        data = {"limit": 1000}
        if kind == "file_type":
            data["query"] = "get_file_type"
            data["file_type"] = value
        else:
            data["query"] = "get_taginfo"
            data["tag"] = value
        r = post(data)
        rows = r.get("data") or []
        st = r.get("query_status")
        print(f"{label}: status={st} rows={len(rows)}")
        for d in rows:
            h = d.get("sha256_hash")
            if not h or h in seen:
                continue
            seen[h] = {
                "sha256": h,
                "mb_file_type": d.get("file_type"),
                "mime": d.get("file_type_mime"),
                "file_name": d.get("file_name"),
                "signature": d.get("signature"),
                "tags": d.get("tags") or [],
                "first_seen": d.get("first_seen"),
                "file_size": d.get("file_size"),
                "queried_as": label,
            }
        time.sleep(1.5)
    out = sorted(seen.values(), key=lambda d: (d["mb_file_type"] or "", d["sha256"]))
    CAND.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print("unique candidates:", len(out))
    byft: dict[str, int] = {}
    for d in out:
        byft[d["mb_file_type"] or "?"] = byft.get(d["mb_file_type"] or "?", 0) + 1
    print("by file_type:", byft)
    return out


def format_of(b: bytes) -> str:
    if b.startswith(OLE_MAGIC):
        return "ole"
    if b.startswith(ZIP_MAGIC):
        return "zip"
    if b.startswith(b"%PDF"):
        return "pdf"
    return "other"


def download_all(candidates: list[dict], daily_budget: int = 1800) -> None:
    # only take candidates plausibly PowerPoint; MB's tag/family queries pull in
    # exe/js/doc noise, and every download spends the shared 2,000/day budget
    ppt_types = {"ppt", "pptx", "pptm", "pps", "ppsx", "pot", "potx", "potm"}
    candidates = [
        c for c in candidates
        if (c.get("mb_file_type") or "") in ppt_types
        or "powerpoint" in (c.get("mime") or "").lower()
        or ((c.get("file_name") or "").lower().endswith(
            (".ppt", ".pptx", ".pptm", ".pps", ".ppsx", ".pot", ".potx", ".potm")))
    ]
    print("powerpoint candidates after filter:", len(candidates))
    done: set[str] = set()
    if MANIFEST.exists():
        for line in MANIFEST.read_text(encoding="utf-8").splitlines():
            try:
                done.add(json.loads(line)["sha256"])
            except Exception:
                continue
    print("already downloaded:", len(done))
    spent = 0
    for c in candidates:
        if spent >= daily_budget:
            print("daily budget reached")
            break
        if c["sha256"] in done:
            continue
        raw = post({"query": "get_file", "sha256_hash": c["sha256"]}, raw=True, timeout=120)
        spent += 1
        if not isinstance(raw, (bytes, bytearray)) or raw[:2] != b"PK":
            with open(DATA / "manifests" / "mb_download_failures.log", "ab") as fh:
                fh.write(f"{c['sha256']}\t{(raw if isinstance(raw, (bytes, bytearray)) else str(raw))[:60]!r}\n".encode())
            time.sleep(0.6)
            continue
        try:
            with pyzipper.AESZipFile(io.BytesIO(raw)) as zf:
                zf.setpassword(b"infected")
                names = zf.namelist()
                if len(names) != 1:
                    raise ValueError(f"{len(names)} members")
                sample = zf.read(names[0])
        except Exception as e:  # noqa: BLE001
            with open(DATA / "manifests" / "mb_download_failures.log", "ab") as fh:
                fh.write(f"{c['sha256']}\tEXTRACT_FAIL\t{type(e).__name__}: {e}\n".encode())
            time.sleep(0.6)
            continue
        h = sha256(sample)
        fmt = format_of(sample)
        rec = dict(c)
        rec.update({
            "actual_format": fmt,
            "downloaded_sha256": h,
            "zip_container_sha256": c["sha256"],
            "bytes": len(sample),
            "downloaded_utc": datetime.now(timezone.utc).isoformat(),
            "source": "malwarebazaar",
            "source_url": f"https://bazaar.abuse.ch/sample/{c['sha256']}/",
            "license": "abuse.ch fair use",
            "label": "malicious",
            "label_confidence": "high (MalwareBazaar confirmed-malware platform)",
            "duplicate": False,
            "processing_status": "stored",
        })
        if fmt == "ole":
            ext = ".ppt.ole"  # exact ppt vs doc/xls decided later by OLE stream names
        elif fmt == "zip":
            ext = ".pptx.zip"
        else:
            ext = ".unknown.bin"
        p = MAL / f"{h[:32]}{ext}"
        if not p.exists():
            p.write_bytes(sample)
        with open(MANIFEST, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
        time.sleep(0.4)
        if spent % 100 == 0:
            print(f"downloaded {spent}, stored total {len(done) + spent}")
    print("session downloads:", spent)


if __name__ == "__main__":
    download_all(collect_candidates())
