"""P5 DOCX reconciliation step 1: snapshot + text extraction (read-only on I:).

Snapshots the mission-named report target (SHA-256 + byte copy into the P5
evidence directory), then extracts all paragraph/table text with python-docx
for comparison against the verified production state. The original file on I:
is only READ; the snapshot copy is the working artifact.
"""
from __future__ import annotations

import hashlib
import shutil
from datetime import datetime, timezone
from pathlib import Path

TARGET = Path(r"I:\Graduation Project Report\MalGuard_TM471B_PartB_Final_Reviewed.docx")
DEMO = Path(r"D:\MalGuard\experiments\final_release_demo")
SNAP = DEMO / "docx_snapshot"
SNAP.mkdir(parents=True, exist_ok=True)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    meta = {
        "target": str(TARGET),
        "exists": TARGET.exists(),
        "snapshot_time_utc": datetime.now(timezone.utc).isoformat(),
    }
    assert TARGET.exists(), "mission target DOCX not found on I:"
    meta["sha256"] = sha256_file(TARGET)
    meta["size_bytes"] = TARGET.stat().st_size
    meta["mtime"] = TARGET.stat().st_mtime

    copy = SNAP / TARGET.name
    shutil.copy2(TARGET, copy)
    meta["snapshot_path"] = str(copy)
    meta["snapshot_sha256"] = sha256_file(copy)
    assert meta["sha256"] == meta["snapshot_sha256"], "snapshot copy differs"

    from docx import Document

    doc = Document(copy)
    lines: list[str] = []
    for para in doc.paragraphs:
        text = para.text.strip()
        if text:
            style = para.style.name if para.style is not None else ""
            lines.append(f"[{style}] {text}")
    for t_idx, table in enumerate(doc.tables):
        lines.append(f"--- table {t_idx} ---")
        for row in table.rows:
            cells = [c.text.strip().replace("\n", " / ") for c in row.cells]
            lines.append(" | ".join(cells))
    text_path = DEMO / "docx_snapshot" / "target_text_extracted.txt"
    text_path.write_text("\n".join(lines), encoding="utf-8")
    meta["paragraph_count"] = len(doc.paragraphs)
    meta["table_count"] = len(doc.tables)
    meta["text_extract_path"] = str(text_path)
    meta["text_lines"] = len(lines)
    (DEMO / "docx_snapshot" / "snapshot_meta.json").write_text(
        json_dumps(meta), encoding="utf-8"
    )
    print("snapshot:", meta["snapshot_path"])
    print("sha256:", meta["sha256"])
    print("paragraphs:", meta["paragraph_count"], "tables:", meta["table_count"])
    print("text lines:", len(lines))


def json_dumps(obj: dict) -> str:
    import json

    return json.dumps(obj, indent=1)


if __name__ == "__main__":
    main()
