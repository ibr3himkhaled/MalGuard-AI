"""Purge non-OLE/non-ZIP records from mb_malicious.jsonl and their files."""
import json
from pathlib import Path

DATA = Path(r"E:\MalGuard-Data\powerpoint")
MAN = DATA / "manifests" / "mb_malicious.jsonl"
MAL = DATA / "malicious"

keep, dropped = [], 0
for line in MAN.read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    r = json.loads(line)
    if r.get("actual_format") not in ("ole", "zip"):
        p = MAL / f"{r['downloaded_sha256'][:32]}{r['actual_format_ext'] if 'actual_format_ext' in r else ''}"
        for cand in MAL.glob(f"{r['downloaded_sha256'][:32]}*"):
            cand.unlink(missing_ok=True)
        dropped += 1
        continue
    keep.append(line)

MAN.write_text("\n".join(keep) + "\n", encoding="utf-8")
print("kept:", len(keep), "dropped:", dropped)
