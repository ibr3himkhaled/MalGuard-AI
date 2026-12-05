"""Build the live machine-readable PowerPoint dataset inventory.

Structural identification for every stored sample (never trusting filenames),
deduplicated by SHA-256, with per-format counts split between the primary
supervised training set and an 'uncertain/other' holding area.
"""
from __future__ import annotations

import hashlib
import io
import json
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

DATA = Path(r"E:\MalGuard-Data\powerpoint")
OUT = DATA / "manifests" / "dataset_inventory.json"


def sha256_of(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def structural_format(p: Path, declared_file_type: str | None = None) -> str:
    """Internal-structure PowerPoint identification (never by extension)."""
    try:
        raw = p.read_bytes()
    except OSError:
        return "unreadable"
    if raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        import sys as _sys

        _sys.path.insert(0, r"D:\MalGuard\experiments\powerpoint_model")
        from classify_formats import classify_ole  # noqa: E402

        result = classify_ole(p)
        if result == "mb_ambiguous":
            # Ambiguous OLE (macro-only ppt containers etc.): MB's declared
            # file_type decides ppt-family vs other office, exactly like
            # classify_formats.py.
            declared = (declared_file_type or "").lower()
            return "ppt" if declared in ("ppt", "pps", "ppa", "ppam", "pot") \
                else f"declared_{declared or 'unknown'}"
        return {
            "ppt": "ppt", "pptx": "pptx", "doc": "doc", "xls": "xls",
        }.get(result, result)
    if raw.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                names = zf.namelist()
                if "[Content_Types].xml" in names:
                    ct = zf.read("[Content_Types].xml")
                    has_vba = any("vbaProject" in n for n in names)
                    if b"presentationml" in ct or b"ms-powerpoint" in ct or \
                            any(n.startswith("ppt/") for n in names):
                        return "pptm" if has_vba else "ppam" if \
                            b"addin" in ct else "pptx"
                    if b"wordprocessingml" in ct or any(n.startswith("word/") for n in names):
                        return "docx"
                    if b"spreadsheetml" in ct or any(n.startswith("xl/") for n in names):
                        return "xlsx"
                return "other_zip"
        except Exception:
            return "bad_zip"
    if raw.startswith(b"%PDF"):
        return "pdf"
    return "other"


def main() -> None:
    entries: dict[str, dict] = {}

    def add(p: Path, label: str, source: str, source_url: str, license_: str,
            confidence: str, manifest_row: dict | None = None) -> None:
        h = manifest_row.get("sha256") if manifest_row and manifest_row.get("sha256") else sha256_of(p)
        if h in entries:
            entries[h]["duplicate"] = True
            return
        fmt = structural_format(p, (manifest_row.get("mb_file_type")
                                    if manifest_row else None))
        entries[h] = {
            "sha256": h,
            "original_filename": manifest_row.get("file_name") or p.name
            if manifest_row else p.name,
            "path": str(p),
            "bytes": p.stat().st_size,
            "actual_detected_format": fmt,
            "source": source,
            "source_url": source_url,
            "label": label,
            "label_confidence": confidence,
            "download_status": "stored",
            "structural_validation_status": (
                "valid_powerpoint" if fmt in ("ppt", "pptx", "pptm", "ppam")
                else f"not_powerpoint:{fmt}"),            "duplicate": False,
            "license": license_,
            "training_set": "primary" if fmt in ("ppt", "pptx", "pptm", "ppam")
            else "uncertain_excluded",
        }

    # MB malicious (structural validation decides ppt vs pptx; manifest rows)
    for line in (DATA / "manifests" / "mb_malicious.jsonl").read_text(
        encoding="utf-8").splitlines():
        r = json.loads(line)
        if r.get("branch") not in ("ppt", "pptx"):
            continue
        ext = ".ppt.ole" if r.get("actual_format") == "ole" else ".pptx.zip"
        p = DATA / "malicious" / f"{r['downloaded_sha256'][:32]}{ext}"
        if p.exists():
            add(p, "malicious", "MalwareBazaar",
                r.get("source_url") or "", "abuse.ch fair use (research)",
                "high (confirmed-malware platform)", r)

    # Dike (both containers)
    for line in (DATA / "manifests" / "dike_manifest.jsonl").read_text(
        encoding="utf-8").splitlines():
        r = json.loads(line)
        if r.get("branch") not in ("ppt", "pptx"):
            continue
        name = f"{r['sha256']}.ole" if r.get("actual_format") != "zip" else f"{r['sha256']}.olezip"
        p = DATA / "dike" / name
        if p.exists():
            add(p, r.get("label", "benign"), "DikeDataset",
                "https://github.com/iosifache/DikeDataset", "MIT (repository)",
                "high (directory) + malice confidence " + str(r.get("label_confidence")), r)

    # LOC benign
    for line in (DATA / "manifests" / "loc_manifest.jsonl").read_text(
        encoding="utf-8").splitlines():
        r = json.loads(line)
        p = DATA / "loc" / "dot-gov" / "powerpoint_data" / r["loc_path"]
        if p.exists():
            add(p, "benign", "LC Labs dot-gov PowerPoint dataset",
                "https://data.labs.loc.gov/dot-gov/",
                "public domain / no known restrictions (LC)",
                "high (archived public-sector web content)", r)

    # Zenodo benign
    for line in (DATA / "manifests" / "zenodo_manifest.jsonl").read_text(
        encoding="utf-8").splitlines():
        r = json.loads(line)
        p = DATA / "benign" / f"zenodo_{r['sha256'][:32]}.pptx"
        if p.exists():
            add(p, "benign", "HF Forceless/Zenodo10K", r.get("source_url") or "",
                "CC BY 4.0", "high (open-access scholarly presentations)", r)

    rows = sorted(entries.values(), key=lambda x: (x["label"], x["actual_detected_format"], x["sha256"]))
    tally = Counter((r["label"], r["actual_detected_format"]) for r in rows)
    training = Counter((r["label"], r["actual_detected_format"]) for r in rows
                       if r["training_set"] == "primary")
    inventory = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "method": "structural identification of internal containers; "
                  "never by filename or declared extension",
        "counts_by_label_detected_format": {
            f"{l}/{f}": n for (l, f), n in sorted(tally.items())},
        "primary_training_set_counts": {
            f"{l}/{f}": n for (l, f), n in sorted(training.items())},
        "uncertain_or_other_excluded": {
            f"{l}/{f}": n for (l, f), n in sorted((tally - training).items())},
        "rows": rows,
    }
    OUT.write_text(json.dumps(inventory, indent=1), encoding="utf-8")
    print("rows:", len(rows))
    print("primary:", json.dumps(inventory["primary_training_set_counts"], indent=1))
    print("excluded:", json.dumps(inventory["uncertain_or_other_excluded"], indent=1))


if __name__ == "__main__":
    main()
