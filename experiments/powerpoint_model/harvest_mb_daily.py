"""Measure ppt yield in one MalwareBazaar daily batch (streaming, static-only)."""
import io
import json
import ssl
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pyzipper

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

import sys

DATA = Path(r"E:\MalGuard-Data\powerpoint")
OUT = DATA / "mb_daily"
OUT.mkdir(parents=True, exist_ok=True)
MAN = DATA / "manifests" / "mb_daily_manifest.jsonl"
DAY = sys.argv[1] if len(sys.argv) > 1 else "2026-11-14"
URL = f"https://datalake.abuse.ch/malware-bazaar/daily/{DAY}.zip"
ZIPTMP = OUT / f"{DAY}.zip"

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def sha256(b):
    import hashlib
    return hashlib.sha256(b).hexdigest()


def is_pptx_zip(b):
    try:
        with zipfile.ZipFile(io.BytesIO(b)) as zf:
            names = zf.namelist()
            if "[Content_Types].xml" not in names:
                return False
            ct = zf.read("[Content_Types].xml")
            return b"presentationml" in ct or any(
                n.startswith(("ppt/",)) for n in names)
    except Exception:
        return False


def is_ppt_ole(b):
    """OLE office family whose directory carries PowerPoint streams."""
    import struct
    if not b.startswith(OLE_MAGIC):
        return False
    # read CFB directory cheaply: parse header, get FAT, first directory sector
    try:
        sector_size = 1 << struct.unpack_from("<H", b, 30)[0]
        if sector_size != 512:
            return False  # cheap path only
        n_fat = struct.unpack_from("<I", b, 44)[0]
        difat_first = struct.unpack_from("<I", b, 68)[0]
        fat = []
        difat = list(struct.unpack_from("<109I", b, 76))
        # read DIFAT chain (usually empty)
        s = difat_first
        seen = set()
        while s not in (0xFFFFFFFE, 0xFFFFFFFF) and s not in seen and len(fat) < 2000:
            seen.add(s)
            off = 512 + s * 512
            difat.extend(struct.unpack_from("<128I", b, off) if len(b) >= off + 512 else ())
            s = b[off + 508:off + 512]
            s = struct.unpack_from("<I", b, off + 508)[0]
        for sid in difat[:n_fat]:
            if sid == 0xFFFFFFFF or sid >= (len(b) // 512) - 1:
                continue
            off = 512 + sid * 512
            fat.extend(struct.unpack_from("<128I", b, off))
        # directory chain from first dir sector
        dir_first = struct.unpack_from("<I", b, 48)[0]
        names = []
        s = dir_first
        steps = 0
        while s not in (0xFFFFFFFE, 0xFFFFFFFF) and steps < 10000:
            steps += 1
            off = 512 + s * 512
            if off + 512 > len(b):
                break
            for e in range(4):
                entry = b[off + e * 128: off + (e + 1) * 128]
                nlen = struct.unpack_from("<H", entry, 64)[0]
                if 0 < nlen <= 64:
                    name = entry[:nlen].decode("utf-16-le", errors="replace").rstrip("\x00")
                    names.append(name)
            s = fat[s] if s < len(fat) else 0xFFFFFFFF
        ppt_markers = ("PowerPoint Document", "Current User", "PPDoc")
        return any(any(m.lower() in n.lower() for m in ppt_markers) for n in names)
    except Exception:
        return False


def main():
    if not ZIPTMP.exists() or ZIPTMP.stat().st_size == 0:
        pass
    expected_done = ZIPTMP.stat().st_size if ZIPTMP.exists() else 0
    import urllib.request
    while True:
        req = urllib.request.Request(URL, headers={"User-Agent": "x"})
        if expected_done:
            req.add_header("Range", f"bytes={expected_done}-")
        try:
            resp = urllib.request.urlopen(req, timeout=300, context=ctx)
            mode = "ab" if expected_done and resp.status == 206 else "wb"
            if mode == "wb":
                expected_done = 0
            with resp, open(ZIPTMP, mode) as f:
                total = expected_done
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    f.write(chunk)
                    total += len(chunk)
                    if total % (200 << 20) < (1 << 20):
                        print(f"downloaded {total/1e6:.0f} MB", flush=True)
            break
        except Exception as exc:  # noqa: BLE001 - resume on transient failures
            expected_done = ZIPTMP.stat().st_size if ZIPTMP.exists() else 0
            print(f"download interrupted at {expected_done/1e6:.0f} MB "
                  f"({type(exc).__name__}: {exc}); resuming", flush=True)
            if expected_done < 1 << 20:
                time.sleep(5)
    print("zip size MB:", ZIPTMP.stat().st_size / 1e6)
    counts = {"ole_office": 0, "ppt_ole": 0, "pptx": 0, "other": 0}
    with open(MAN, "a", encoding="utf-8") as man, \
         pyzipper.AESZipFile(ZIPTMP) as zf:
        zf.setpassword(b"infected")
        members = zf.namelist()
        print("members:", len(members))
        for i, name in enumerate(members):
            try:
                b = zf.read(name)
            except Exception:
                counts["other"] += 1
                continue
            tag = None
            if b.startswith(OLE_MAGIC):
                counts["ole_office"] += 1
                if is_ppt_ole(b):
                    tag = "ppt"
                    counts["ppt_ole"] += 1
            elif is_pptx_zip(b):
                tag = "pptx"
                counts["pptx"] += 1
            if tag:
                h = sha256(b)
                rec = {"sha256": h, "day": DAY, "member": name,
                       "format": tag, "bytes": len(b),
                       "downloaded_utc": datetime.now(timezone.utc).isoformat(),
                       "source": "malwarebazaar_daily_batch",
                       "source_url": URL,
                       "license": "abuse.ch fair use",
                       "label": "malicious",
                       "label_confidence": "high (MalwareBazaar confirmed-malware platform)",
                       "duplicate": False,
                       "processing_status": "stored"}
                (OUT / f"{h}.{tag}").write_bytes(b)
                man.write(json.dumps(rec) + "\n")
            if i % 500 == 0:
                print(i, counts, flush=True)
    print("FINAL:", counts)


if __name__ == "__main__":
    main()
