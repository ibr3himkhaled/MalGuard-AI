#!/usr/bin/env python3
"""Resumable Android APK sample acquisition from authorized sources.

Downloads APK binaries from MalwareBazaar (malware) and F-Droid (benign)
using API keys read from environment variables. Never hardcodes secrets.

Supports dry-run mode and resumable downloads (skips already-verified files).

Usage:
    # Dry run (no downloads)
    python scripts/android_corpus/acquire_samples.py --dry-run

    # Acquire up to 30 malware samples from MalwareBazaar
    $env:MALWAREBAZAAR_AUTH_KEY = "<key>"
    python scripts/android_corpus/acquire_samples.py --source malwarebazaar --category malware --limit 30

    # Acquire benign samples from F-Droid
    python scripts/android_corpus/acquire_samples.py --source f_droid --category benign --limit 30
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

# Add src to path for APK inference integration
_SRC = Path(__file__).resolve().parents[2] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

CORPUS_DIR = Path("E:/MalGuard_External/android/validation_corpus_v1")
MALWARE_DIR = CORPUS_DIR / "malware"
OBFUSCATED_DIR = CORPUS_DIR / "malware" / "obfuscated"
STANDARD_DIR = CORPUS_DIR / "malware" / "standard"
BENIGN_DIR = CORPUS_DIR / "benign"
MANIFESTS_DIR = CORPUS_DIR / "manifests"
QUARANTINE_DIR = CORPUS_DIR / "quarantine"
LOGS_DIR = CORPUS_DIR / "logs"

# API endpoints
MALWAREBAZAAR_API = "https://mb-api.abuse.ch/api/v1/"
ANDROZOO_DOWNLOAD = "https://androzoo.uni.lu/api/download"
ANDROZOO_CSV = "https://androzoo.uni.lu/static/lists/latest.csv.gz"

# Password for MalwareBazaar password-protected ZIP archives
MALWAREBAZAAR_ZIP_PASSWORD = "infected"


@dataclass
class DownloadRecord:
    """Record of one download attempt."""

    sample_id: str
    filename: str
    sha256: str
    source: str
    category: str
    url: str
    status: str  # downloaded, skipped, failed, quarantined
    error: str | None = None
    file_size: int | None = None
    sha256_verified: bool = False
    download_date_utc: str | None = None


@dataclass
class AcquisitionConfig:
    """Configuration for sample acquisition."""

    source: str
    category: str  # malware, benign
    subcategory: str  # standard, obfuscated, benign
    limit: int
    dry_run: bool = False
    resume: bool = True
    api_key: str | None = None


def ensure_dirs() -> None:
    """Create all required corpus directories."""
    for d in (
        STANDARD_DIR,
        OBFUSCATED_DIR,
        BENIGN_DIR,
        MANIFESTS_DIR,
        QUARANTINE_DIR,
        LOGS_DIR,
    ):
        d.mkdir(parents=True, exist_ok=True)


def sha256_file(path: Path) -> str:
    """Compute SHA-256 of a file."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_existing_hashes(directory: Path) -> set[str]:
    """Load SHA-256 hashes of already-downloaded files to avoid re-downloads."""
    hashes: set[str] = set()
    if not directory.exists():
        return hashes
    for apk in directory.glob("*.apk"):
        try:
            hashes.add(sha256_file(apk).lower())
        except OSError:
            pass
    return hashes


def load_manifest_hashes() -> set[str]:
    """Load SHA-256 hashes from the existing manifest to detect duplicates."""
    manifest = MANIFESTS_DIR / "apk_validation_manifest.csv"
    hashes: set[str] = set()
    if manifest.exists():
        with open(manifest, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                sha = (row.get("sha256") or "").strip().lower()
                if sha:
                    hashes.add(sha)
    return hashes


def log_download(record: DownloadRecord) -> None:
    """Append one download record to the acquisition log."""
    log_path = LOGS_DIR / "acquisition.log"
    line = (
        f"{record.download_date_utc} | {record.status:12s} | "
        f"{record.source:20s} | {record.category:10s} | "
        f"{record.sample_id} | {record.filename} | {record.sha256[:16]}..."
    )
    if record.error:
        line += f" | ERROR: {record.error}"
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def save_manifest(records: list[DownloadRecord]) -> None:
    """Append download records to the manifest CSV."""
    manifest_path = MANIFESTS_DIR / "apk_validation_manifest.csv"
    fieldnames = [
        "sample_id", "filename", "sha256", "file_size_bytes", "label",
        "category", "family", "source", "source_reference",
        "package_name", "first_seen_date", "download_date",
        "vt_detected", "vt_total", "vt_scan_date",
        "label_confidence", "obfuscation_evidence",
        "sha256_verified", "duplicate", "inclusion_status",
        "exclusion_reason",
    ]
    write_header = not manifest_path.exists()
    with open(manifest_path, "a", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        if write_header:
            writer.writeheader()
        for r in records:
            writer.writerow({
                "sample_id": r.sample_id,
                "filename": r.filename,
                "sha256": r.sha256,
                "file_size_bytes": r.file_size,
                "label": r.category,
                "category": r.category,
                "family": "",
                "source": r.source,
                "source_reference": r.filename,
                "package_name": "",
                "first_seen_date": "",
                "download_date": r.download_date_utc,
                "vt_detected": "",
                "vt_total": "",
                "vt_scan_date": "",
                "label_confidence": "low",
                "obfuscation_evidence": "",
                "sha256_verified": "true" if r.sha256_verified else "false",
                "duplicate": "false",
                "inclusion_status": "included" if r.status == "downloaded" else "excluded",
                "exclusion_reason": "" if r.status == "downloaded" else r.status,
            })


def fetch_malwarebazaar_recent_detections(
    auth_key: str, hours: int = 48, limit: int = 1000
) -> list[dict[str, Any]]:
    """Query MalwareBazaar for recent malware detections.

    Returns a list of sample metadata dicts from the API response.
    """
    headers = {"Auth-Key": auth_key}
    data = {"query": "recent_detections", "hours": str(hours)}
    try:
        resp = requests.post(
            MALWAREBAZAAR_API, data=data, headers=headers, timeout=60
        )
        resp.raise_for_status()
        result = resp.json()
        if result.get("query_status") == "ok":
            return result.get("data", [])
        print(f"MalwareBazaar API error: {result.get('query_status')}")
        return []
    except Exception as exc:  # noqa: BLE001
        print(f"MalwareBazaar request failed: {exc}")
        return []


def fetch_malwarebazaar_by_filetype(
    auth_key: str, file_type: str = "apk", limit: int = 1000
) -> list[dict[str, Any]]:
    """Query MalwareBazaar for samples of a specific file type."""
    headers = {"Auth-Key": auth_key}
    data = {"query": "get_file_type", "file_type": file_type, "limit": str(limit)}
    try:
        resp = requests.post(
            MALWAREBAZAAR_API, data=data, headers=headers, timeout=60
        )
        resp.raise_for_status()
        result = resp.json()
        if result.get("query_status") == "ok":
            return result.get("data", [])
        print(f"MalwareBazaar API error: {result.get('query_status')}")
        return []
    except Exception as exc:  # noqa: BLE001
        print(f"MalwareBazaar request failed: {exc}")
        return []


def verify_sample_is_apk(auth_key: str, sha256_hash: str) -> bool:
    """Verify a sample's actual file type is APK via get_info query."""
    headers = {"Auth-Key": auth_key}
    data = {"query": "get_info", "hash": sha256_hash}
    try:
        resp = requests.post(
            MALWAREBAZAAR_API, data=data, headers=headers, timeout=30
        )
        resp.raise_for_status()
        result = resp.json()
        if result.get("query_status") == "ok":
            data_list = result.get("data", [])
            if data_list:
                sample = data_list[0]
                # Check actual file_type field
                actual_type = sample.get("file_type", "").lower()
                return actual_type == "apk"
        return False
    except Exception:  # noqa: BLE001
        return False


def download_malwarebazaar_file(
    auth_key: str, sha256_hash: str, dest: Path
) -> tuple[bool, str | None]:
    """Download a malware sample from MalwareBazaar.

    Returns (success, error_message). The downloaded file is a password-protected
    ZIP (password: "infected"). We store it as-is in quarantine for later
    extraction/verification.
    """
    headers = {"Auth-Key": auth_key}
    data = {"query": "get_file", "sha256_hash": sha256_hash}
    try:
        resp = requests.post(
            MALWAREBAZAAR_API, data=data, headers=headers, timeout=120
        )
        resp.raise_for_status()
        if resp.status_code == 200 and len(resp.content) > 0:
            # Write to temp then atomic rename
            with tempfile.NamedTemporaryFile(
                dir=dest.parent, delete=False, suffix=".zip"
            ) as tf:
                tf.write(resp.content)
                temp_path = Path(tf.name)
            temp_path.replace(dest)
            return True, None
        return False, f"Unexpected response: status={resp.status_code}, len={len(resp.content)}"
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"


def acquire_malwarebazaar(
    config: AcquisitionConfig,
    existing_hashes: set[str],
    manifest_hashes: set[str],
) -> list[DownloadRecord]:
    """Acquire malware samples from MalwareBazaar."""
    records: list[DownloadRecord] = []
    auth_key = config.api_key or os.environ.get("MALWAREBAZAAR_AUTH_KEY")
    if not auth_key:
        print("ERROR: MALWAREBAZAAR_AUTH_KEY not set and no --api-key provided")
        print("  Register at https://auth.abuse.ch/ and set the environment variable.")
        return records

    # Use filetype query for APK as primary query
    print(f"Querying MalwareBazaar for APK samples (limit={config.limit})...")
    samples = fetch_malwarebazaar_by_filetype(auth_key, file_type="apk", limit=config.limit * 5)  # Get extra for verification filtering
    if not samples:
        print("Trying recent detections as fallback...")
        samples = fetch_malwarebazaar_recent_detections(auth_key, hours=48, limit=config.limit * 5)

    # Filter for APK file type and verify actual file_type via get_info
    print(f"  Found {len(samples)} candidate samples, verifying file types...")
    verified_samples = []
    for i, sample in enumerate(samples):
        sha256 = (sample.get("sha256_hash") or "").lower()
        if not sha256:
            continue
        if sha256 in existing_hashes or sha256 in manifest_hashes:
            continue
        
        # Verify actual file type is APK
        if verify_sample_is_apk(auth_key, sha256):
            verified_samples.append(sample)
            fname = sample.get('file_name', sha256[:16])
            try:
                print(f"  [{len(verified_samples)}/{config.limit}] Verified APK: {fname}")
            except UnicodeEncodeError:
                print(f"  [{len(verified_samples)}/{config.limit}] Verified APK: {sha256[:16]}...")
            if len(verified_samples) >= config.limit:
                break
        else:
            actual_type = "unknown"
            # Quick check via get_info for logging
            try:
                headers = {"Auth-Key": auth_key}
                data = {"query": "get_info", "hash": sha256}
                resp = requests.post(MALWAREBAZAAR_API, data=data, headers={"Auth-Key": auth_key}, timeout=10)
                if resp.ok:
                    result = resp.json()
                    if result.get("query_status") == "ok" and result.get("data"):
                        actual_type = result["data"][0].get("file_type", "unknown")
            except:
                pass
            fname = sample.get('file_name', sha256[:16])
            try:
                print(f"  Skipping non-APK ({actual_type}): {fname}")
            except UnicodeEncodeError:
                print(f"  Skipping non-APK ({actual_type}): {sha256[:16]}...")
        
        time.sleep(0.5)  # Rate limiting for verification calls
    
    samples = verified_samples
    print(f"  Verified {len(samples)} APK samples")
    downloaded = 0

    for i, sample in enumerate(samples):
        if downloaded >= config.limit:
            break

        sha256 = (sample.get("sha256_hash") or "").lower()
        if not sha256:
            continue
        if sha256 in existing_hashes or sha256 in manifest_hashes:
            print(f"  [{i+1}/{len(samples)}] Skipping duplicate: {sha256[:16]}...")
            continue

        file_name = sample.get("file_name") or f"{sha256[:16]}.apk.zip"
        signature = sample.get("signature") or "unknown"

        dest_dir = OBFUSCATED_DIR if config.subcategory == "obfuscated" else STANDARD_DIR
        dest = dest_dir / f"{sha256}.zip"

        sample_id = f"mb-{sha256[:12]}"

        if config.dry_run:
            try:
                print(f"  [DRY-RUN] Would download: {file_name} (sha256={sha256[:16]}..., sig={signature})")
            except UnicodeEncodeError:
                print(f"  [DRY-RUN] Would download: {sha256[:16]}... (sig={signature})")
            downloaded += 1
            continue

        try:
            print(f"  [{i+1}/{len(samples)}] Downloading: {file_name} (sig={signature})")
        except UnicodeEncodeError:
            print(f"  [{i+1}/{len(samples)}] Downloading: {sha256[:16]}... (sig={signature})")
        success, error = download_malwarebazaar_file(auth_key, sha256, dest)

        record = DownloadRecord(
            sample_id=sample_id,
            filename=file_name,
            sha256=sha256,
            source="malwarebazaar",
            category="malware",
            url=MALWAREBAZAAR_API,
            status="downloaded" if success else "failed",
            error=error,
            file_size=dest.stat().st_size if dest.exists() and success else None,
            sha256_verified=False,  # Will verify in verify step
            download_date_utc=datetime.now(timezone.utc).isoformat(),
        )
        records.append(record)
        log_download(record)

        if success:
            downloaded += 1
            existing_hashes.add(sha256)
            manifest_hashes.add(sha256)
            time.sleep(1)  # Be polite to the API
        else:
            # Remove failed download
            if dest.exists():
                dest.unlink()

    return records


def acquire_f_droid_benign(
    config: AcquisitionConfig,
    existing_hashes: set[str],
    manifest_hashes: set[str],
) -> list[DownloadRecord]:
    """Acquire benign samples from F-Droid (already largely done via external_validation).

    This script identifies already-downloaded F-Droid samples and records them
    in the corpus manifest without re-downloading.
    """
    records: list[DownloadRecord] = []

    # The F-Droid samples are already in E:/MalGuard_External/android/external_validation/samples/benign/
    f_droid_dir = Path("E:/MalGuard_External/android/external_validation/samples/benign")
    if not f_droid_dir.exists():
        print("F-Droid samples directory not found at E:/MalGuard_External/...")
        return records

    manifest = json.loads(
        (Path("D:/MalGuard/experiments/apk_candidate/external_validation/manifests/final_manifest.json")).read_text()
    )
    samples = manifest.get("samples", [])
    print(f"Found {len(samples)} F-Droid samples in external validation manifest")

    downloaded = 0
    for sample in samples:
        if downloaded >= config.limit:
            break

        sha256 = (sample.get("sha256") or "").lower()
        if not sha256 or sha256 in existing_hashes or sha256 in manifest_hashes:
            continue

        filename = sample.get("filename") or ""
        apk_path = f_droid_dir / filename
        if not apk_path.exists():
            print(f"  Skipping {filename}: file not found on disk")
            continue

        # Verify hash
        actual_hash = sha256_file(apk_path).lower()
        if actual_hash != sha256:
            print(f"  Hash mismatch for {filename}: expected {sha256[:16]}..., got {actual_hash[:16]}...")
            continue

        # Copy to corpus benign dir
        dest = BENIGN_DIR / filename
        if not dest.exists():
            import shutil
            shutil.copy2(apk_path, dest)

        record = DownloadRecord(
            sample_id=f"fdroid-{sha256[:12]}",
            filename=filename,
            sha256=sha256,
            source="f_droid",
            category="benign",
            url=sample.get("source_url", ""),
            status="downloaded",
            error=None,
            file_size=sample.get("size"),
            sha256_verified=True,
            download_date_utc=datetime.now(timezone.utc).isoformat(),
        )
        records.append(record)
        existing_hashes.add(sha256)
        manifest_hashes.add(sha256)
        downloaded += 1

    print(f"  Recorded {downloaded} F-Droid benign samples")
    return records


def acquire_source(config: AcquisitionConfig) -> list[DownloadRecord]:
    """Dispatch to the appropriate acquisition function."""
    existing_hashes = load_existing_hashes(STANDARD_DIR) | load_existing_hashes(OBFUSCATED_DIR) | load_existing_hashes(BENIGN_DIR)
    manifest_hashes = load_manifest_hashes()

    if config.source == "malwarebazaar":
        return acquire_malwarebazaar(config, existing_hashes, manifest_hashes)
    if config.source == "f_droid":
        return acquire_f_droid_benign(config, existing_hashes, manifest_hashes)
    if config.source == "androzoo":
        print("AndroZoo requires an API key from androzoo@uni.lu")
        print("  Set ANDROZOO_API_KEY env var once you have a key")
        return []
    print(f"Unknown source: {config.source}")
    return []


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Acquire Android APK samples from authorized sources"
    )
    parser.add_argument(
        "--source",
        required=True,
        choices=["malwarebazaar", "androzoo", "f_droid"],
        help="Source to acquire from",
    )
    parser.add_argument(
        "--category",
        required=True,
        choices=["malware", "benign"],
        help="Sample category",
    )
    parser.add_argument(
        "--subcategory",
        required=True,
        choices=["standard", "obfuscated", "benign"],
        help="Sample subcategory",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=30,
        help="Maximum number of samples to acquire",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Do not download; show what would be done",
    )
    parser.add_argument(
        "--api-key",
        help="API key (overrides environment variable)",
    )
    args = parser.parse_args()

    ensure_dirs()

    config = AcquisitionConfig(
        source=args.source,
        category=args.category,
        subcategory=args.subcategory,
        limit=args.limit,
        dry_run=args.dry_run,
        api_key=args.api_key,
    )

    records = acquire_source(config)

    # Save manifest entries
    save_manifest(records)

    print(f"\nAcquisition complete: {len(records)} records processed")
    for r in records:
        print(f"  {r.status:12s} | {r.source:15s} | {r.filename} | {r.sha256[:16]}...")


if __name__ == "__main__":
    main()
