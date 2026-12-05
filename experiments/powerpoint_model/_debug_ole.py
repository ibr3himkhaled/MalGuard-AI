"""Debug MB bad_ole / docx-zip classifications."""
import io
import json
import zipfile
from pathlib import Path

import olefile

DATA = Path(r"E:\MalGuard-Data\powerpoint")
man = DATA / "manifests" / "mb_malicious.jsonl"
rows = [json.loads(l) for l in man.read_text(encoding="utf-8").splitlines() if l.strip()]
print("rows:", len(rows))

bad = 0
for r in rows[:400]:
    if r.get("actual_format") != "ole":
        continue
    p = DATA / "malicious" / f"{r['downloaded_sha256'][:32]}.ppt.ole"
    if not p.exists():
        continue
    b = p.read_bytes()
    if not b.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        print("NOT OLE MAGIC:", r.get("mb_file_type"), r.get("file_name"), b[:8])
        bad += 1
        continue
    try:
        with olefile.OleFileIO(io.BytesIO(b)) as ole:
            names = ["/".join(n) for n in ole.listdir()]
        print("OLE OK:", r.get("mb_file_type"), r.get("file_name"), "streams:", names[:6])
    except Exception as e:  # noqa: BLE001
        print("OLEFAIL:", type(e).__name__, e, "|", r.get("mb_file_type"), r.get("file_name"), "| size", len(b))
        bad += 1
    if bad > 6:
        break
