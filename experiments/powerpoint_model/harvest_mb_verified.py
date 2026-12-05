"""Selective download of metadata-verified PowerPoint candidates.

Reads mb_pptx_verified.json (candidates whose get_info metadata confirms the
PowerPoint family), downloads ONLY those via get_file (AES zip, pw
'infected'), validates the real container by magic bytes, and appends to the
mb_malicious manifest. No unfiltered archive downloads.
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

import pyzipper  # noqa: E402

sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")
from mb_client import post  # noqa: E402

DATA = Path(r"E:\MalGuard-Data\powerpoint")
MAL = DATA / "malicious"
MAN = DATA / "manifests" / "mb_malicious.jsonl"
VERIFIED = DATA / "manifests" / "mb_pptx_verified.json"
ALLOWED_TYPES = {"ppt", "pptx", "pptm", "pps", "ppa", "ppam", "pot", "ppsx"}


def sha256_of(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def format_of(b: bytes) -> str:
    if b.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if b.startswith(b"PK\x03\x04"):
        return "zip"
    return "other"


def main() -> None:
    cands = json.load(open(VERIFIED, encoding="utf-8"))
    done: set[str] = set()
    if MAN.exists():
        for line in MAN.read_text(encoding="utf-8").splitlines():
            try:
                done.add(json.loads(line)["sha256"])
            except Exception:
                continue
    todo = [c for c in cands if c["sha256"] not in done
            and (c.get("file_type") or "").lower() in ALLOWED_TYPES]
    print("verified candidates:", len(cands), "to download:", len(todo))
    spent, stored = 0, 0
    for c in todo:
        raw = post({"query": "get_file", "sha256_hash": c["sha256"]}, raw=True, timeout=120)
        spent += 1
        if not isinstance(raw, (bytes, bytearray)) or raw[:2] != b"PK":
            (DATA / "manifests" / "mb_download_failures.log").open("ab").write(
                f"{c['sha256']}\tno_zip\t{str(raw)[:60]!r}\n".encode())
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
            (DATA / "manifests" / "mb_download_failures.log").open("ab").write(
                f"{c['sha256']}\tEXTRACT_FAIL\t{type(e).__name__}: {e}\n".encode())
            time.sleep(0.6)
            continue
        h = sha256_of(sample)
        fmt = format_of(sample)
        # structural double-check: zip containers must be PresentationML OPC
        if fmt == "zip":
            try:
                with zipfile.ZipFile(io.BytesIO(sample)) as zf:
                    names = zf.namelist()
                    ct = zf.read("[Content_Types].xml") if "[Content_Types].xml" in names else b""
                    is_ppt = b"presentationml" in ct or b"ms-powerpoint" in ct \
                        or any(n.startswith("ppt/") for n in names)
                if not is_ppt:
                    fmt = "other_zip"
            except Exception:
                fmt = "bad_zip"
        rec = {
            "sha256": c["sha256"],
            "actual_format": fmt,
            "downloaded_sha256": h,
            "bytes": len(sample),
            "downloaded_utc": datetime.now(timezone.utc).isoformat(),
            "source": "malwarebazaar",
            "source_url": f"https://bazaar.abuse.ch/sample/{c['sha256']}/",
            "license": "abuse.ch fair use",
            "label": "malicious",
            "label_source": "MalwareBazaar confirmed-malware platform record "
                            f"(file_type={c.get('file_type')}, tags={c.get('tags')})",
            "label_confidence": "high",
            "mb_file_type": c.get("file_type"),
            "mb_tags": c.get("tags"),
            "file_name": c.get("name"),
            "duplicate": False,
            "processing_status": "stored" if fmt in ("ole", "zip") else f"not_powerpoint_{fmt}",
        }
        if fmt == "ole":
            p = MAL / f"{h[:32]}.ppt.ole"
        elif fmt == "zip":
            p = MAL / f"{h[:32]}.pptx.zip"
        else:
            p = MAL / f"{h[:32]}.unknown.bin"
        if not p.exists():
            p.write_bytes(sample)
        stored += fmt in ("ole", "zip")
        with open(MAN, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
        time.sleep(0.4)
        if spent % 25 == 0:
            print(f"downloaded {spent}, ppt stored {stored}")
    print(f"session downloads: {spent}, powerpoint stored: {stored}")


if __name__ == "__main__":
    main()
