#!/usr/bin/env python3
"""Dataset leakage checker for the APK validation corpus.

Compares every sample SHA-256 against:
1. The LAMDA dataset identity inventory (train/val/test splits)
2. The existing F-Droid external validation corpus
3. Duplicates within the new corpus itself

Produces manifests/leakage_check_report.json with all findings.
"""

from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

CORPUS_DIR = Path("E:/MalGuard_External/android/validation_corpus_v1")
MANIFESTS_DIR = CORPUS_DIR / "manifests"
REPORTS_DIR = CORPUS_DIR / "reports"

# LAMDA identity inventory (from prior research)
LAMDA_META = Path("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline_meta.npz")

# F-Droid external validation manifest (already frozen)
FDROID_MANIFEST = Path("D:/MalGuard/experiments/apk_candidate/external_validation/manifests/final_manifest.json")

# Reference APK corpus (10 benign reference APKs used for regression)
REFERENCE_APKS_DIR = Path("E:/MalGuard_External/android/lamda_parity/reference_apks")


@dataclass
class LeakageRecord:
    sample_id: str
    filename: str
    sha256: str
    category: str
    leakage_type: str  # lamda_train, lamda_val, lamda_test, f_droid, reference, internal_duplicate, none
    details: str


def load_lamda_hashes() -> tuple[set[str], dict[str, str]]:
    """Load LAMDA dataset hashes with their split assignments.

    Returns (all_hashes, hash_to_split) where split is 'train', 'val', or 'test'.
    """
    import numpy as np

    meta = np.load(LAMDA_META, allow_pickle=True)
    hashes = set()
    hash_to_split: dict[str, str] = {}

    # The meta file contains hashes, y (labels), and year_months
    # We don't have explicit split info, so we infer from year:
    # 2013-2020 = train, 2021 = val, 2022-2025 = test (based on prior research)
    year_months = meta.get("year_months", [])
    for i, h in enumerate(meta.get("hashes", [])):
        sha = str(h).lower()
        hashes.add(sha)
        ym = str(year_months[i]) if i < len(year_months) else ""
        year = ym[:4] if ym else ""
        if year in ("2013", "2014", "2016", "2017", "2018", "2019", "2020"):
            split = "train"
        elif year == "2021":
            split = "val"
        elif year in ("2022", "2023", "2024", "2025"):
            split = "test"
        else:
            split = "unknown"
        hash_to_split[sha] = split

    return hashes, hash_to_split


def load_fdroid_hashes() -> set[str]:
    """Load SHA-256 hashes from the frozen F-Droid external validation corpus."""
    fdroid_hashes: set[str] = set()

    # First check the F-Droid external validation manifest
    if FDROID_MANIFEST.exists():
        import json as _json
        data = _json.loads(FDROID_MANIFEST.read_text())
        for s in data.get("samples", []):
            sha = (s.get("sha256") or "").lower()
            if sha:
                fdroid_hashes.add(sha)

    # Also check our own manifest (in case F-Droid samples were added)
    corpus_manifest = MANIFESTS_DIR / "apk_validation_manifest.csv"
    if corpus_manifest.exists():
        with open(corpus_manifest, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                sha = (row.get("sha256") or "").strip().lower()
                if sha:
                    fdroid_hashes.add(sha)

    return fdroid_hashes


def load_reference_hashes() -> set[str]:
    """Load SHA-256 hashes of the 10 reference APKs."""
    hashes: set[str] = set()
    if not REFERENCE_APKS_DIR.exists():
        return hashes
    for apk in REFERENCE_APKS_DIR.glob("*.apk"):
        h = hashlib.sha256(apk.read_bytes()).hexdigest().lower()
        hashes.add(h)
    return hashes


def load_corpus_samples() -> list[dict[str, str]]:
    """Load all samples from the corpus manifest."""
    samples: list[dict[str, str]] = []
    manifest = MANIFESTS_DIR / "apk_validation_manifest.csv"
    if not manifest.exists():
        return samples
    with open(manifest, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            samples.append({
                "sample_id": row.get("sample_id", ""),
                "filename": row.get("filename", ""),
                "sha256": (row.get("sha256") or "").strip().lower(),
                "category": row.get("category", ""),
            })
    return samples


def main() -> None:

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    # Load reference sets
    print("Loading LAMDA identity inventory...")
    lamda_hashes, lamda_splits = load_lamda_hashes()
    print(f"  LAMDA hashes: {len(lamda_hashes)}")

    print("Loading F-Droid validation hashes...")
    fdroid_hashes = load_fdroid_hashes()
    print(f"  F-Droid hashes: {len(fdroid_hashes)}")

    print("Loading reference APK hashes...")
    ref_hashes = load_reference_hashes()
    print(f"  Reference hashes: {len(ref_hashes)}")

    # Load corpus samples
    samples = load_corpus_samples()
    print(f"  Corpus samples: {len(samples)}")

    # Check each sample for leakage
    records: list[LeakageRecord] = []
    seen_in_corpus: set[str] = set()
    internal_duplicates: set[str] = set()

    for sample in samples:
        sha = sample["sha256"]
        if not sha:
            continue

        # Check internal duplicates first
        if sha in seen_in_corpus:
            internal_duplicates.add(sha)
            records.append(LeakageRecord(
                sample_id=sample["sample_id"],
                filename=sample["filename"],
                sha256=sha,
                category=sample["category"],
                leakage_type="internal_duplicate",
                details="Duplicate SHA-256 within corpus (first seen earlier)",
            ))
            continue
        seen_in_corpus.add(sha)

        # Check LAMDA
        if sha in lamda_hashes:
            split = lamda_splits.get(sha, "unknown")
            records.append(LeakageRecord(
                sample_id=sample["sample_id"],
                filename=sample["filename"],
                sha256=sha,
                category=sample["category"],
                leakage_type=f"lamda_{split}",
                details=f"Exact SHA-256 match with LAMDA {split} split",
            ))
            continue

        # Check F-Droid
        if sha in fdroid_hashes:
            records.append(LeakageRecord(
                sample_id=sample["sample_id"],
                filename=sample["filename"],
                sha256=sha,
                category=sample["category"],
                leakage_type="f_droid",
                details="Exact SHA-256 match with F-Droid external validation corpus",
            ))
            continue

        # Check reference APKs
        if sha in ref_hashes:
            records.append(LeakageRecord(
                sample_id=sample["sample_id"],
                filename=sample["filename"],
                sha256=sha,
                category=sample["category"],
                leakage_type="reference",
                details="Exact SHA-256 match with reference APK corpus (10 regression APKs)",
            ))
            continue

        # No leakage found
        records.append(LeakageRecord(
            sample_id=sample["sample_id"],
            filename=sample["filename"],
            sha256=sha,
            category=sample["category"],
            leakage_type="none",
            details="No overlap identified with any reference dataset",
        ))

    # Build report
    leakage_by_type: dict[str, int] = {}
    for r in records:
        leakage_by_type[r.leakage_type] = leakage_by_type.get(r.leakage_type, 0) + 1

    report = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "total_corpus_samples": len(samples),
        "lamda_inventory_size": len(lamda_hashes),
        "fdroid_hashes_size": len(fdroid_hashes),
        "reference_hashes_size": len(ref_hashes),
        "internal_duplicates": len(internal_duplicates),
        "leakage_by_type": leakage_by_type,
        "leakage_free_samples": leakage_by_type.get("none", 0),
        "records": [asdict(r) for r in records],
    }

    report_path = REPORTS_DIR / "leakage_check_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"\nLeakage check complete: {len(samples)} samples checked")
    print(f"  Leakage-free: {leakage_by_type.get('none', 0)}")
    for leak_type, count in sorted(leakage_by_type.items()):
        if leak_type != "none":
            print(f"  {leak_type}: {count}")
    print(f"Report: {report_path}")


if __name__ == "__main__":
    main()
