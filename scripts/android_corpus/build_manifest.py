#!/usr/bin/env python3
"""Build the APK validation manifest CSV from corpus files and metadata.

Reads all APK files in the corpus directories, verifies SHA-256,
and writes/updates manifests/apk_validation_manifest.csv with complete
metadata for each sample.

Also creates manifests/apk_validation_manifest.json with the same data
in JSON format for easier programmatic access.
"""

from __future__ import annotations

import csv
import hashlib
import json
import zipfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CORPUS_DIR = Path("E:/MalGuard_External/android/validation_corpus_v1")
MANIFESTS_DIR = CORPUS_DIR / "manifests"
METADATA_DIR = CORPUS_DIR / "metadata"

SUBDIRS = {
    "standard": CORPUS_DIR / "malware" / "standard",
    "obfuscated": CORPUS_DIR / "malware" / "obfuscated",
    "benign": CORPUS_DIR / "benign",
}

FIELDNAMES = [
    "sample_id", "filename", "sha256", "file_size_bytes", "label",
    "category", "family", "source", "source_reference",
    "package_name", "first_seen_date", "download_date",
    "vt_detected", "vt_total", "vt_scan_date",
    "label_confidence", "obfuscation_evidence",
    "sha256_verified", "duplicate", "inclusion_status",
    "exclusion_reason",
]


@dataclass
class ManifestRecord:
    sample_id: str
    filename: str
    sha256: str
    file_size_bytes: int
    label: str
    category: str
    family: str = ""
    source: str = ""
    source_reference: str = ""
    package_name: str = ""
    first_seen_date: str = ""
    download_date: str = ""
    vt_detected: str = ""
    vt_total: str = ""
    vt_scan_date: str = ""
    label_confidence: str = "low"
    obfuscation_evidence: str = ""
    sha256_verified: str = "true"
    duplicate: str = "false"
    inclusion_status: str = "pending_review"
    exclusion_reason: str = ""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_package_name(apk_path: Path) -> str | None:
    """Try to extract package name from APK AndroidManifest.xml without execution."""
    try:
        with zipfile.ZipFile(apk_path) as zf:
            manifest_names = [n for n in zf.namelist() if n.endswith("AndroidManifest.xml")]
            if not manifest_names:
                return None
            manifest_data = zf.read(manifest_names[0])
            # The manifest is XML binary (AXML). We can't easily parse it without
            # axmlprinter or similar. Try a simple string search for package attribute.
            text = manifest_data.decode("utf-8", errors="ignore")
            import re
            m = re.search(r'package="([^"]+)"', text)
            if m:
                return m.group(1)
            return None
    except Exception:
        return None


def main() -> None:
    MANIFESTS_DIR.mkdir(parents=True, exist_ok=True)
    METADATA_DIR.mkdir(parents=True, exist_ok=True)

    # Load existing manifest to preserve any manually entered metadata
    existing: dict[str, dict[str, Any]] = {}
    manifest_csv = MANIFESTS_DIR / "apk_validation_manifest.csv"
    if manifest_csv.exists():
        with open(manifest_csv, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                sha = (row.get("sha256") or "").strip().lower()
                if sha:
                    existing[sha] = row

    records: list[ManifestRecord] = []
    seen_hashes: set[str] = set()
    duplicate_count = 0

    for category_label, subdir in SUBDIRS.items():
        if not subdir.exists():
            print(f"Directory not found: {subdir}")
            continue

        for apk in sorted(subdir.glob("*.apk")):
            sha256 = sha256_file(apk).lower()
            size = apk.stat().st_size

            # Duplicate check
            is_duplicate = sha256 in seen_hashes or sha256 in existing
            if is_duplicate:
                duplicate_count += 1
                print(f"  Duplicate: {apk.name} (sha256={sha256[:16]}...)")

            seen_hashes.add(sha256)

            # Determine label and source from directory
            if subdir == SUBDIRS["benign"]:
                label = "benign"
                category = "benign"
                source = "f_droid"
                confidence = "medium"
            else:
                label = "malware"
                category = config_subcategory(subdir)
                source = "pending_review"
                confidence = "low"

            # Preserve existing metadata if available
            prev = existing.get(sha256, {})

            # Extract package name if possible
            pkg = extract_package_name(apk)
            if not pkg and prev.get("package_name"):
                pkg = prev.get("package_name")

            record = ManifestRecord(
                sample_id=prev.get("sample_id") or f"{category_label}-{sha256[:12]}",
                filename=apk.name,
                sha256=sha256,
                file_size_bytes=size,
                label=label,
                category=category,
                family=prev.get("family", ""),
                source=prev.get("source") or source,
                source_reference=prev.get("source_reference") or apk.name,
                package_name=pkg or "",
                first_seen_date=prev.get("first_seen_date") or "",
                download_date=prev.get("download_date") or datetime.now(timezone.utc).isoformat(),
                vt_detected=prev.get("vt_detected") or "",
                vt_total=prev.get("vt_total") or "",
                vt_scan_date=prev.get("vt_scan_date") or "",
                label_confidence=prev.get("label_confidence") or confidence,
                obfuscation_evidence=prev.get("obfuscation_evidence") or "",
                sha256_verified="true",
                duplicate="true" if is_duplicate else "false",
                inclusion_status=prev.get("inclusion_status") or ("excluded" if is_duplicate else "pending_review"),
                exclusion_reason=prev.get("exclusion_reason") or ("duplicate_sha256" if is_duplicate else ""),
            )
            records.append(record)

    # Write CSV
    with open(manifest_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()
        for r in records:
            writer.writerow(asdict(r))

    # Write JSON
    manifest_json = MANIFESTS_DIR / "apk_validation_manifest.json"
    json_data = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "total_samples": len(records),
        "by_category": {
            "standard": sum(1 for r in records if r.category == "standard"),
            "obfuscated": sum(1 for r in records if r.category == "obfuscated"),
            "benign": sum(1 for r in records if r.category == "benign"),
        },
        "by_label": {
            "malware": sum(1 for r in records if r.label == "malware"),
            "benign": sum(1 for r in records if r.label == "benign"),
        },
        "duplicates": duplicate_count,
        "records": [asdict(r) for r in records],
    }
    manifest_json.write_text(json.dumps(json_data, indent=2), encoding="utf-8")

    print(f"Manifest written: {manifest_csv}")
    print(f"  Total samples: {len(records)}")
    print(f"  Duplicates: {duplicate_count}")
    print(f"  By category: {json_data['by_category']}")
    print(f"  JSON manifest: {manifest_json}")


def config_subcategory(subdir: Path) -> str:
    """Map subdirectory path to category label."""
    name = subdir.name.lower()
    if name == "obfuscated":
        return "obfuscated"
    return "standard"


if __name__ == "__main__":
    main()
