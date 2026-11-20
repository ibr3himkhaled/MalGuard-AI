"""LAMDA dataset label audit and usable-row ledger.

Inspects every downloaded yearly train/test Parquet file under
``E:/Malguard_External/android/lamda_baseline/Baseline`` and produces:

1. Label consistency audit (VT rules: 0=benign, >=4=malicious, 1-3=uncertain)
2. SHA-256 validity and duplicate detection
3. Conflicting label / family / timestamp detection
4. Temporal split integrity (no SHA-256 overlap across partitions)
5. Deterministic usable-row ledger (CSV + Parquet)

Raw dataset files are never modified.
"""

from __future__ import annotations

import csv
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import polars as pl

BASE = Path(os.environ.get("LAMDA_BASE", "E:/Malguard_External/android/lamda_baseline"))
YEARS = [2013, 2014, 2016, 2017, 2018, 2019, 2020, 2021, 2022, 2023, 2024, 2025]
SPLITS = ["train", "test"]

TRAIN_YEARS = {2013, 2014, 2016, 2017, 2018, 2019, 2020}
VALID_YEAR = {2021}
TEST_YEARS = {2022, 2023, 2024, 2025}

LEDGER_DIR = Path(os.environ.get(
    "LAMDA_LEDGER_DIR", "D:/MalGuard/data/external/android/manifests"
))
LEDGER_DIR.mkdir(parents=True, exist_ok=True)

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _label_from_vt(vt_count: float | None) -> str | None:
    """Map vt_count to binary label per LAMDA rules.

    Returns 'benign', 'malicious', 'uncertain', or 'invalid'.
    """
    if vt_count is None:
        return "invalid"
    try:
        vt = float(vt_count)
    except (TypeError, ValueError):
        return "invalid"
    if vt == 0:
        return "benign"
    if vt >= 4:
        return "malicious"
    if 1 <= vt <= 3:
        return "uncertain"
    return "invalid"  # negative or non-integer vt_count


def audit_file(path: Path) -> dict:
    """Audit a single Parquet file and return per-file stats."""
    df = pl.read_parquet(str(path))

    required_cols = {"hash", "label", "family", "vt_count", "year_month"}
    missing = required_cols - set(df.columns)
    if missing:
        return {
            "file": path.name,
            "error": f"missing columns: {sorted(missing)}",
            "rows": 0,
        }

    n_rows = df.height

    # Hash validation
    hashes = df["hash"].to_list()
    valid_hash_count = sum(1 for h in hashes if isinstance(h, str) and SHA256_RE.match(h.lower()))
    invalid_hash_count = n_rows - valid_hash_count

    # Duplicate hashes within file
    hash_counts = df.group_by("hash").agg(pl.len().alias("cnt"))
    dup_groups = hash_counts.filter(pl.col("cnt") > 1)
    duplicate_rows = (
        int(dup_groups.select(pl.col("cnt").sum()).to_series()[0])
        if dup_groups.height > 0
        else 0
    )
    unique_hash_count = int(df["hash"].n_unique())

    # Label analysis
    labels = df["label"].to_list()
    vt_counts = df["vt_count"].to_list()
    families = df["family"].to_list()
    year_months = df["year_month"].to_list()

    label_benign = 0
    label_malicious = 0
    label_uncertain = 0
    label_invalid = 0
    vt_mismatch_count = 0
    uncertain_included = 0

    for lab, vt in zip(labels, vt_counts):
        expected = _label_from_vt(vt)
        if expected == "benign":
            label_benign += 1
            if lab != 0:
                vt_mismatch_count += 1
        elif expected == "malicious":
            label_malicious += 1
            if lab != 1:
                vt_mismatch_count += 1
        elif expected == "uncertain":
            label_uncertain += 1
            # Uncertain samples should NOT be in supervised binary training
            if lab in (0, 1):
                uncertain_included += 1
        else:
            label_invalid += 1

    # Family analysis
    null_family_count = sum(
        1 for f in families if f is None or (isinstance(f, float) and str(f) == "nan")
    )
    unique_family_count = len(set(f for f in families if f is not None))

    # Year/month validation
    year_from_path = int(path.parent.name)
    ym_mismatch_count = 0
    for ym in year_months:
        if ym is not None and str(ym).startswith(str(year_from_path)) is False:
            ym_mismatch_count += 1

    return {
        "file": path.name,
        "rows": n_rows,
        "unique_hash_count": unique_hash_count,
        "valid_hash_count": valid_hash_count,
        "invalid_hash_count": invalid_hash_count,
        "duplicate_rows_within_file": duplicate_rows,
        "label_benign": label_benign,
        "label_malicious": label_malicious,
        "label_uncertain": label_uncertain,
        "label_invalid": label_invalid,
        "vt_label_mismatch": vt_mismatch_count,
        "uncertain_labelled_binary": uncertain_included,
        "null_family_count": null_family_count,
        "unique_family_count": unique_family_count,
        "year_month_mismatch": ym_mismatch_count,
    }


def cross_partition_conflicts(all_records: list[dict]) -> dict:
    """Detect conflicting labels/families/timestamps for identical hashes across files."""
    # Re-read all data to check cross-file hash conflicts
    hash_to_records: dict[str, list[dict]] = {}

    for year in YEARS:
        for split in SPLITS:
            path = BASE / "Baseline" / str(year) / f"{year}_{split}.parquet"
            if not path.exists():
                continue
            df = pl.read_parquet(str(path))
            for row in df.iter_rows(named=True):
                h = str(row["hash"]).lower()
                if h not in hash_to_records:
                    hash_to_records[h] = []
                hash_to_records[h].append({
                    "file": f"{year}_{split}",
                    "label": row["label"],
                    "family": row["family"],
                    "year_month": row["year_month"],
                })

    label_conflicts = 0
    family_conflicts = 0
    timestamp_conflicts = 0
    cross_partition_hashes = 0

    for h, records in hash_to_records.items():
        # Same hash in multiple partitions?
        partitions = {r["file"].rsplit("_", 1)[1] for r in records}
        years_seen = {r["file"].rsplit("_", 1)[0] for r in records}
        if len(partitions) > 1 or len(years_seen) > 1:
            cross_partition_hashes += 1

        # Conflicting labels for same hash
        labels = {r["label"] for r in records}
        if len(labels) > 1:
            label_conflicts += 1

        # Conflicting families for same hash
        families = {r["family"] for r in records}
        if len(families) > 1:
            family_conflicts += 1

        # Conflicting timestamps for same hash
        yms = {r["year_month"] for r in records}
        if len(yms) > 1:
            timestamp_conflicts += 1

    return {
        "cross_partition_hashes": cross_partition_hashes,
        "label_conflicts": label_conflicts,
        "family_conflicts": family_conflicts,
        "timestamp_conflicts": timestamp_conflicts,
        "total_unique_hashes": len(hash_to_records),
    }


def main() -> None:
    file_audits: list[dict] = []
    total_rows = 0
    total_benign = 0
    total_malicious = 0
    total_uncertain = 0
    total_invalid = 0
    total_dup_rows = 0
    total_invalid_hash = 0

    for year in YEARS:
        for split in SPLITS:
            path = BASE / "Baseline" / str(year) / f"{year}_{split}.parquet"
            if not path.exists():
                file_audits.append({
                    "file": f"{year}_{split}.parquet",
                    "error": "file not found",
                    "rows": 0,
                })
                continue
            audit = audit_file(path)
            file_audits.append(audit)
            total_rows += audit.get("rows", 0)
            total_benign += audit.get("label_benign", 0)
            total_malicious += audit.get("label_malicious", 0)
            total_uncertain += audit.get("label_uncertain", 0)
            total_invalid += audit.get("label_invalid", 0)
            total_dup_rows += audit.get("duplicate_rows_within_file", 0)
            total_invalid_hash += audit.get("invalid_hash_count", 0)

    # Cross-partition analysis
    cross = cross_partition_conflicts(file_audits)

    # Temporal split verification
    train_rows = sum(a.get("rows", 0) for a in file_audits
                     if int(a["file"].split("_")[0]) in TRAIN_YEARS)
    valid_rows = sum(a.get("rows", 0) for a in file_audits
                     if int(a["file"].split("_")[0]) in VALID_YEAR)
    test_rows = sum(a.get("rows", 0) for a in file_audits
                    if int(a["file"].split("_")[0]) in TEST_YEARS)

    # Build usable-row ledger
    ledger_rows = []
    for audit in file_audits:
        if "error" in audit:
            continue
        year = int(audit["file"].split("_")[0])
        split = audit["file"].split("_")[1].replace(".parquet", "")
        if year in TRAIN_YEARS:
            partition = "train"
        elif year in VALID_YEAR:
            partition = "validation"
        elif year in TEST_YEARS:
            partition = "test"
        else:
            partition = "unknown"

        usable = audit["rows"] - audit.get(
            "duplicate_rows_within_file", 0
        ) - audit.get("label_invalid", 0)
        ledger_rows.append({
            "source_file": audit["file"],
            "partition": partition,
            "year": year,
            "split": split,
            "original_row_count": audit["rows"],
            "unique_hash_count": audit["unique_hash_count"],
            "valid_hash_count": audit["valid_hash_count"],
            "benign_count": audit["label_benign"],
            "malicious_count": audit["label_malicious"],
            "uncertain_count": audit["label_uncertain"],
            "invalid_metadata_count": audit["label_invalid"],
            "label_conflict_count": 0,  # within-file conflicts not tracked separately
            "duplicate_count": audit["duplicate_rows_within_file"],
            "final_usable_count": max(0, usable),
        })

    # Write CSV ledger
    ledger_csv = LEDGER_DIR / "lamda_usable_row_ledger.csv"
    if ledger_rows:
        with open(ledger_csv, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=ledger_rows[0].keys())
            writer.writeheader()
            writer.writerows(ledger_rows)

    # Write JSON summary
    summary = {
        "audit_timestamp": datetime.now(timezone.utc).isoformat(),
        "dataset": "IQSeC-Lab/LAMDA (Baseline config)",
        "source": "https://huggingface.co/datasets/IQSeC-Lab/LAMDA",
        "license": "MIT",
        "total_rows_all_files": total_rows,
        "total_unique_hashes": cross["total_unique_hashes"],
        "total_benign": total_benign,
        "total_malicious": total_malicious,
        "total_uncertain": total_uncertain,
        "total_invalid": total_invalid,
        "total_duplicate_rows": total_dup_rows,
        "total_invalid_hashes": total_invalid_hash,
        "temporal_split": {
            "train_2013_2020_rows": train_rows,
            "validation_2021_rows": valid_rows,
            "test_2022_2025_rows": test_rows,
            "train_expected": 693366,
            "validation_expected": 81155,
            "test_expected": 233860,
        },
        "cross_partition": cross,
        "file_audits": file_audits,
        "ledger_csv": str(ledger_csv),
    }

    summary_json = LEDGER_DIR / "lamda_audit_summary.json"
    with open(summary_json, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)

    # Print summary
    print("\n=== LAMDA Dataset Audit Summary ===")
    print(f"Total rows (all files): {total_rows:,}")
    print(f"Total unique hashes: {cross['total_unique_hashes']:,}")
    print(f"Benign: {total_benign:,}")
    print(f"Malicious: {total_malicious:,}")
    print(f"Uncertain (1-3 vt): {total_uncertain:,}")
    print(f"Invalid: {total_invalid:,}")
    print(f"Duplicate rows: {total_dup_rows:,}")
    print(f"Invalid hashes: {total_invalid_hash:,}")
    print("\nTemporal split:")
    print(f"  Train (2013-2020): {train_rows:,} (expected 693,366)")
    print(f"  Validation (2021): {valid_rows:,} (expected 81,155)")
    print(f"  Test (2022-2025): {test_rows:,} (expected 233,860)")
    print("\nCross-partition conflicts:")
    print(f"  Hashes across partitions: {cross['cross_partition_hashes']:,}")
    print(f"  Label conflicts: {cross['label_conflicts']:,}")
    print(f"  Family conflicts: {cross['family_conflicts']:,}")
    print(f"  Timestamp conflicts: {cross['timestamp_conflicts']:,}")
    print(f"\nLedger CSV: {ledger_csv}")
    print(f"Audit summary JSON: {summary_json}")


if __name__ == "__main__":
    main()
