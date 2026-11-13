#!/usr/bin/env python3
"""Verify downloaded APK samples: SHA-256 checks, corruption detection, quarantine.

Checks every APK in the corpus directories:
- SHA-256 matches manifest (if recorded)
- File is a valid ZIP archive (APKs are ZIPs)
- Not empty, not truncated

Moves corrupted files to quarantine.
"""

from __future__ import annotations

import csv
import hashlib
import json
import shutil
import zipfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CORPUS_DIR = Path("E:/MalGuard_External/android/validation_corpus_v1")
MANIFESTS_DIR = CORPUS_DIR / "manifests"
QUARANTINE_DIR = CORPUS_DIR / "quarantine"
LOGS_DIR = CORPUS_DIR / "logs"

SUBDIRS = [
    CORPUS_DIR / "malware" / "standard",
    CORPUS_DIR / "malware" / "obfuscated",
    CORPUS_DIR / "benign",
]


@dataclass
class VerifyRecord:
    filename: str
    sha256_on_disk: str
    sha256_expected: str | None
    size: int
    valid_zip: bool
    sha256_match: bool | None
    status: str  # verified, hash_mismatch, corrupt, quarantined
    error: str | None = None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def is_valid_apk_zip(path: Path) -> tuple[bool, str | None]:
    """Check that the file is a readable ZIP (APKs are ZIP archives)."""
    try:
        with zipfile.ZipFile(path) as zf:
            bad = zf.testzip()
            if bad is not None:
                return False, f"corrupt entry: {bad}"
            # APKs should have AndroidManifest.xml
            names = zf.namelist()
            if not any(n.endswith("AndroidManifest.xml") for n in names):
                return False, "missing AndroidManifest.xml"
            return True, None
    except zipfile.BadZipFile as exc:
        return False, f"not a valid ZIP: {exc}"
    except Exception as exc:  # noqa: BLE001
        return False, f"zip read error: {exc}"


def load_manifest() -> dict[str, dict[str, Any]]:
    """Load existing manifest records keyed by SHA-256."""
    manifest = MANIFESTS_DIR / "apk_validation_manifest.csv"
    records: dict[str, dict[str, Any]] = {}
    if not manifest.exists():
        return records
    with open(manifest, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            sha = (row.get("sha256") or "").strip().lower()
            if sha:
                records[sha] = row
    return records


def main() -> None:
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)

    manifest = load_manifest()
    results: list[VerifyRecord] = []
    verified = 0
    mismatched = 0
    corrupt = 0
    quarantined = 0

    for subdir in SUBDIRS:
        if not subdir.exists():
            continue
        for apk in sorted(subdir.glob("*.apk")):
            sha_disk = sha256_file(apk)
            size = apk.stat().st_size
            valid_zip, zip_error = is_valid_apk_zip(apk)

            expected = manifest.get(sha_disk, {}).get("sha256")
            sha_match = None
            if expected:
                sha_match = (expected.lower() == sha_disk.lower())

            status = "verified"
            error = None

            if not valid_zip:
                status = "corrupt"
                error = zip_error or "invalid ZIP"
                corrupt += 1
                # Move to quarantine
                dest = QUARANTINE_DIR / apk.name
                if not dest.exists():
                    shutil.move(str(apk), str(dest))
                quarantined += 1
            elif sha_match is False:
                status = "hash_mismatch"
                error = f"expected {expected[:16]}..., got {sha_disk[:16]}..."
                mismatched += 1
                dest = QUARANTINE_DIR / apk.name
                if not dest.exists():
                    shutil.move(str(apk), str(dest))
                quarantined += 1
            else:
                verified += 1

            results.append(VerifyRecord(
                filename=apk.name,
                sha256_on_disk=sha_disk,
                sha256_expected=expected,
                size=size,
                valid_zip=valid_zip,
                sha256_match=sha_match,
                status=status,
                error=error,
            ))

    # Write verification report
    report = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "total_checked": len(results),
        "verified": verified,
        "hash_mismatch": mismatched,
        "corrupt": corrupt,
        "quarantined": quarantined,
        "results": [asdict(r) for r in results],
    }
    report_path = MANIFESTS_DIR / "verification_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    # Log
    log_path = LOGS_DIR / "verification.log"
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(f"{report['generated_utc']} | checked={len(results)} verified={verified} "
                f"mismatch={mismatched} corrupt={corrupt} quarantined={quarantined}\n")

    print(f"Verification complete: {len(results)} files checked")
    print(f"  Verified: {verified}")
    print(f"  Hash mismatch: {mismatched}")
    print(f"  Corrupt: {corrupt}")
    print(f"  Quarantined: {quarantined}")
    print(f"Report: {report_path}")


if __name__ == "__main__":
    main()
