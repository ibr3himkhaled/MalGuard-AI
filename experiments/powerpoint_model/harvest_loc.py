"""Build the LOC dot-gov PowerPoint benign manifest with real format validation."""
from __future__ import annotations

import hashlib
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path

DATA = Path(r"E:\MalGuard-Data\powerpoint")
LOC = DATA / "loc" / "dot-gov" / "powerpoint_data"
MAN = DATA / "manifests" / "loc_manifest.jsonl"


def classify_zip(path: Path) -> str:
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            if "[Content_Types].xml" not in names:
                return "other_zip"
            ct = zf.read("[Content_Types].xml")
            if b"presentationml" in ct or any(n.startswith("ppt/") for n in names):
                return "pptx"
            if b"wordprocessingml" in ct or any(n.startswith("word/") for n in names):
                return "docx"
            if b"spreadsheetml" in ct or any(n.startswith("xl/") for n in names):
                return "xlsx"
            return "other_zip"
    except Exception:
        return "bad_zip"


def classify(path: Path) -> str:
    b = path.read_bytes()[:8]
    if b.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ppt_ole"
    if b.startswith(b"PK\x03\x04"):
        return classify_zip(path)
    if b.startswith(b"%PDF"):
        return "pdf"
    return "other"


def main() -> None:
    files = sorted(p for p in LOC.rglob("*") if p.is_file() and p.suffix.lower() == ".pptx")
    # also pick up anything not extension-marked
    others = sorted(p for p in LOC.rglob("*") if p.is_file() and p.suffix.lower() != ".pptx")
    print("declared pptx:", len(files), "other files:", len(others))
    done: set[str] = set()
    if MAN.exists():
        for line in MAN.read_text(encoding="utf-8").splitlines():
            try:
                done.add(json.loads(line)["sha256"])
            except Exception:
                pass
    counts: dict[str, int] = {}
    kept = 0
    with open(MAN, "a", encoding="utf-8") as fh:
        for p in files + others:
            try:
                raw = p.read_bytes()
            except OSError:
                continue
            h = hashlib.sha256(raw).hexdigest()
            branch = classify(p)
            counts[branch] = counts.get(branch, 0) + 1
            if branch not in ("pptx", "ppt_ole"):
                continue
            if h in done:
                continue
            rec = {
                "sha256": h,
                "loc_path": str(p.relative_to(LOC)),
                "original_name": p.name,
                "source": "LC Labs Selected Dot Gov Media Types (Powerpoint dataset)",
                "source_url": "https://data.labs.loc.gov/dot-gov/",
                "downloaded_utc": datetime.now(timezone.utc).isoformat(),
                "bytes": len(raw),
                "branch": branch,
                "label": "benign",
                "label_source": "Library of Congress .gov web archive collection "
                                "(public-domain government presentations)",
                "label_confidence": "high (archived public-sector web content)",
                "license": "public domain / no known restrictions (LC)",
                "duplicate": False,
                "processing_status": "stored",
            }
            fh.write(json.dumps(rec) + "\n")
            done.add(h)
            kept += 1
    print("branch counts (all files):", counts)
    print("kept pptx/ppt benign:", kept)


if __name__ == "__main__":
    main()
