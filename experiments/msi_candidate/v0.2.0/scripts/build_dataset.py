"""Build the v0.2.0 real-world MSI dataset and feature cache.

Reads the authoritative manifests produced by the acquisition/expansion
cycle, re-verifies every SHA-256 and MSI structure, extracts the frozen
97-feature MSI contract, and partitions the corpus into:

* ``primary`` -- <= 50 MiB and fully readable/confirmed by the production
  ``inspect_msi_file`` path.  This is exactly the population the production
  MSI analyzer can accept and score.
* ``out_of_envelope`` -- > 50 MiB but still readable/confirmed by the
  production window.  These are structurally valid MSI packages, but the
  production analyzer refuses uploads above 50 MiB, so they are outside the
  serving envelope.  Their table features are not decoded because the
  inspection window is truncated.
* ``unrepresentable`` -- > 50 MiB and not readable by the production window
  (the CFB directory lies beyond the 50 MiB read).  They were confirmed by the
  dataset-only streaming verifier, but ``extract_msi_ml_features`` returns an
  all-zero vector for them.  Training on those vectors would teach the model
  that an unreadable package is benign, so they are excluded.

No sample is installed, executed, uploaded, or unpacked.  Only bounded
directory/table metadata is read.
"""

from __future__ import annotations

import hashlib
import json
import math
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np

REPO = Path(__file__).resolve().parents[4]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from malguard.analyzers.msi.package import inspect_msi_file
from malguard.ml.msi_document_features import extract_msi_ml_features
from malguard.ml.msi_document_schema import MSI_FEATURE_NAMES, MSI_SCHEMA

DATASET_ROOT = Path(r"D:\MalGuard_Datasets\MSI_Research")
EVIDENCE = REPO / "experiments" / "msi_candidate" / "real_world_dataset"
OUT = REPO / "experiments" / "msi_candidate" / "v0.2.0"
DATASETS = OUT / "datasets"
DATASETS.mkdir(parents=True, exist_ok=True)

BENIGN_MANIFEST = EVIDENCE / "benign_manifest.jsonl"
MALICIOUS_MANIFEST = EVIDENCE / "combined_malicious_manifest.jsonl"
WINDOW_BYTES = 50 * 1024 * 1024


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def canonical_publisher(publisher: str | None) -> str:
    """Canonicalise a certificate publisher to its common name.

    Exact publisher strings differ by locality/case for the same signer.  Using
    the full string would split one publisher across partitions and leak
    closely related installers, so the CN is the grouping key.
    """
    import re

    if not publisher:
        return ""
    match = re.search(r'CN=("([^"]+)"|([^,]+))', publisher)
    if match:
        return (match.group(2) or match.group(3)).strip().lower()
    return publisher.strip().lower()


def build_group_key(row: dict[str, Any]) -> str:
    """Benign: publisher entity; malicious: family.  Never a model feature."""
    if row["label"] == "malicious":
        return f"family:{row.get('family') or 'unknown'}"
    cn = canonical_publisher(row.get("publisher"))
    if cn:
        return f"publisher:{cn}"
    return f"package:{row.get('package_id') or row['sha256']}"


def verify_one(row: dict[str, Any], index: int, total: int) -> dict[str, Any]:
    label = row["label"]
    path = Path(row.get("local_path", ""))
    record: dict[str, Any] = {
        "sha256": str(row.get("sha256", "")).lower(),
        "label": label,
        "confidence": row.get("confidence"),
        "source": row.get("source"),
        "family": row.get("family"),
        "package_id": row.get("package_id"),
        "publisher": row.get("publisher"),
        "publisher_cn": canonical_publisher(row.get("publisher")),
        "file_name": row.get("file_name"),
        "file_size_bytes": int(row.get("file_size_bytes") or 0),
        "local_path": str(path),
        "manifest_group": build_group_key(row),
        "manifest_validation": (row.get("format") or {}).get("validation_method"),
    }

    if not path.is_file():
        record.update(verification="missing_file", eligible="excluded")
        return record

    actual_size = path.stat().st_size
    record["actual_size_bytes"] = actual_size
    if actual_size != record["file_size_bytes"]:
        record.update(verification="size_mismatch", eligible="excluded")
        return record

    actual_sha = sha256_file(path)
    record["actual_sha256"] = actual_sha
    if actual_sha != record["sha256"]:
        record.update(verification="sha256_mismatch", eligible="excluded")
        return record

    summary = inspect_msi_file(path)
    record.update(
        {
            "production_inventory_readable": bool(summary.inventory_readable),
            "production_confirmed": bool(summary.confirmed),
            "production_window_truncated": bool(summary.window_truncated),
            "production_stream_count": int(summary.stream_count),
            "production_streaming_required": bool(
                not summary.inventory_readable or not summary.confirmed
            ),
        }
    )

    features = extract_msi_ml_features(path)
    vector = [float(features.get(name, 0.0)) for name in MSI_FEATURE_NAMES]
    finite = all(math.isfinite(value) for value in vector)
    nonzero = sum(1 for value in vector if value != 0.0)
    record.update(
        {
            "feature_count": len(vector),
            "feature_finite": bool(finite),
            "feature_nonzero_count": nonzero,
            "feature_vector_sha256": hashlib.sha256(
                np.asarray(vector, dtype="<f8").tobytes()
            ).hexdigest(),
        }
    )

    if not finite or len(vector) != len(MSI_FEATURE_NAMES):
        record.update(verification="feature_error", eligible="excluded")
        return record

    if not summary.inventory_readable or not summary.confirmed:
        record.update(
            verification="structurally_confirmed_by_streaming_only",
            eligible="unrepresentable",
            exclusion_reason=(
                "production inspect_msi_file cannot read this package's CFB "
                "directory within the 50 MiB window; the 97-feature extractor "
                "returns an all-zero vector, so the sample is outside the "
                "production feature contract"
            ),
        )
        return record

    if actual_size > WINDOW_BYTES:
        record.update(
            verification="production_confirmed_truncated",
            eligible="out_of_envelope",
            exclusion_reason=(
                "file exceeds the 50 MiB production MSI upload/analysis cap; "
                "table features are not decoded because the inspection window "
                "is truncated"
            ),
        )
        return record

    record.update(
        verification="production_confirmed_full",
        eligible="primary",
        exclusion_reason=None,
    )
    return record


def main() -> None:
    started = now()
    benign = load_jsonl(BENIGN_MANIFEST)
    malicious = load_jsonl(MALICIOUS_MANIFEST)
    rows = benign + malicious

    print(f"Loaded {len(benign)} benign + {len(malicious)} malicious = {len(rows)}")

    # Manifest-level dedup / label checks before touching the filesystem.
    seen: dict[str, str] = {}
    duplicates: list[dict[str, Any]] = []
    for row in rows:
        digest = str(row.get("sha256", "")).lower()
        if digest in seen:
            duplicates.append(
                {"sha256": digest, "first_label": seen[digest], "second_label": row["label"]}
            )
        seen[digest] = row["label"]
    if duplicates:
        raise SystemExit(f"duplicate SHA-256 in source manifests: {duplicates[:5]}")
    if len(seen) != len(rows):
        raise SystemExit("SHA-256 dedup failed")

    records: list[dict[str, Any]] = []
    for index, row in enumerate(rows, start=1):
        record = verify_one(row, index, len(rows))
        records.append(record)
        if index % 20 == 0 or index == len(rows):
            print(
                f"  [{index:3d}/{len(rows)}] {record['sha256'][:12]} "
                f"{record['label']:<9} {record['verification']:<38} "
                f"nonzero={record.get('feature_nonzero_count')}"
            )

    # Canonical dataset view: everything needed to reproduce membership and
    # grouping, without file paths or source URLs.
    canonical_fields = (
        "sha256", "label", "confidence", "source", "family", "package_id",
        "publisher_cn", "file_size_bytes", "manifest_group", "verification",
        "eligible", "production_inventory_readable", "production_confirmed",
        "production_window_truncated", "feature_nonzero_count",
    )
    canonical = [
        {field: record.get(field) for field in canonical_fields}
        for record in sorted(records, key=lambda item: item["sha256"])
    ]
    canonical_path = DATASETS / "dataset_manifest_canonical.jsonl"
    write_jsonl(canonical_path, canonical)
    manifest_digest = hashlib.sha256(canonical_path.read_bytes()).hexdigest()

    primary = [record for record in records if record["eligible"] == "primary"]
    out_of_envelope = [record for record in records if record["eligible"] == "out_of_envelope"]
    unrepresentable = [record for record in records if record["eligible"] == "unrepresentable"]

    # Feature matrices.  Rows are ordered by SHA-256 so the NPZ is deterministic.
    def matrix(rows_in: list[dict[str, Any]]) -> dict[str, np.ndarray]:
        ordered = sorted(rows_in, key=lambda item: item["sha256"])
        features = []
        for record in ordered:
            vector = extract_msi_ml_features(Path(record["local_path"]))
            features.append([float(vector[name]) for name in MSI_FEATURE_NAMES])
        return {
            "X": np.asarray(features, dtype=np.float64),
            "y": np.asarray([0 if record["label"] == "benign" else 1 for record in ordered], dtype=np.int8),
            "sha256": np.asarray([record["sha256"] for record in ordered]),
            "group": np.asarray([record["manifest_group"] for record in ordered]),
            "label": np.asarray([record["label"] for record in ordered]),
            "confidence": np.asarray([str(record.get("confidence")) for record in ordered]),
            "source": np.asarray([str(record.get("source")) for record in ordered]),
            "family": np.asarray([str(record.get("family") or "") for record in ordered]),
            "package_id": np.asarray([str(record.get("package_id") or "") for record in ordered]),
            "publisher_cn": np.asarray([str(record.get("publisher_cn") or "") for record in ordered]),
            "file_size_bytes": np.asarray([record["file_size_bytes"] for record in ordered], dtype=np.int64),
            "feature_nonzero_count": np.asarray(
                [record["feature_nonzero_count"] for record in ordered], dtype=np.int32
            ),
            "verification": np.asarray([record["verification"] for record in ordered]),
        }

    primary_matrix = matrix(primary)
    np.savez_compressed(
        DATASETS / "features_primary.npz",
        **primary_matrix,
        feature_names=np.asarray(MSI_FEATURE_NAMES),
        schema_id=np.asarray(MSI_SCHEMA.schema_id),
    )
    if out_of_envelope:
        np.savez_compressed(
            DATASETS / "features_out_of_envelope.npz",
            **matrix(out_of_envelope),
            feature_names=np.asarray(MSI_FEATURE_NAMES),
            schema_id=np.asarray(MSI_SCHEMA.schema_id),
        )

    write_jsonl(
        DATASETS / "excluded_unrepresentable.jsonl",
        [
            {
                "sha256": record["sha256"],
                "label": record["label"],
                "file_size_bytes": record["file_size_bytes"],
                "verification": record["verification"],
                "reason": record["exclusion_reason"],
                "feature_nonzero_count": record["feature_nonzero_count"],
            }
            for record in sorted(unrepresentable, key=lambda item: item["sha256"])
        ],
    )
    write_jsonl(
        DATASETS / "excluded_out_of_envelope.jsonl",
        [
            {
                "sha256": record["sha256"],
                "label": record["label"],
                "file_size_bytes": record["file_size_bytes"],
                "verification": record["verification"],
                "reason": record["exclusion_reason"],
                "feature_nonzero_count": record["feature_nonzero_count"],
            }
            for record in sorted(out_of_envelope, key=lambda item: item["sha256"])
        ],
    )

    def summarize(rows_in: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "total": len(rows_in),
            "benign": sum(1 for record in rows_in if record["label"] == "benign"),
            "malicious": sum(1 for record in rows_in if record["label"] == "malicious"),
            "bytes": sum(record["file_size_bytes"] for record in rows_in),
            "unique_sha256": len({record["sha256"] for record in rows_in}),
            "confidence": dict(Counter(record.get("confidence") for record in rows_in)),
            "sources": dict(Counter(record.get("source") for record in rows_in)),
            "benign_packages": len(
                {record.get("package_id") for record in rows_in if record["label"] == "benign"}
            ),
            "benign_publishers": len(
                {
                    record.get("publisher_cn")
                    for record in rows_in
                    if record["label"] == "benign" and record.get("publisher_cn")
                }
            ),
            "malicious_families": len(
                {record.get("family") for record in rows_in if record["label"] == "malicious"}
            ),
            "verification": dict(Counter(record.get("verification") for record in rows_in)),
        }

    summary = {
        "generated_at": started,
        "dataset_root": str(DATASET_ROOT),
        "source_manifests": {
            "benign": str(BENIGN_MANIFEST),
            "malicious": str(MALICIOUS_MANIFEST),
            "benign_sha256": sha256_file(BENIGN_MANIFEST),
            "malicious_sha256": sha256_file(MALICIOUS_MANIFEST),
        },
        "dataset_manifest": str(canonical_path),
        "dataset_manifest_sha256": manifest_digest,
        "verified_total": summarize(records),
        "primary": summarize(primary),
        "out_of_envelope": summarize(out_of_envelope),
        "unrepresentable": summarize(unrepresentable),
        "feature_contract": {
            "schema_id": MSI_SCHEMA.schema_id,
            "schema_version": MSI_SCHEMA.schema_version,
            "feature_count": len(MSI_FEATURE_NAMES),
            "extractor": MSI_SCHEMA.extractor,
            "feature_names_sha256": hashlib.sha256(
                "\n".join(MSI_FEATURE_NAMES).encode("utf-8")
            ).hexdigest(),
        },
        "exclusions": {
            "out_of_envelope": len(out_of_envelope),
            "unrepresentable": len(unrepresentable),
            "reason": (
                "Primary training/evaluation is restricted to <= 50 MiB packages "
                "that the production inspect_msi_file path reads and confirms in "
                "full.  The 50 MiB cap is the production MSI analyzer's upload "
                "limit, so larger verified samples cannot be served.  Samples "
                "whose directory is outside the window return an all-zero "
                "feature vector and are excluded from model fitting."
            ),
        },
        "label_policy": {
            "benign": "verified benign in the acquisition manifest (WinGet identity + SHA-256 + MSI structure)",
            "malicious": "confirmed malicious in the acquisition manifest (signature-matched family or documented external source)",
            "promotions": "none; uncertain/low/medium records were not promoted",
        },
        "dedup": {
            "duplicate_sha256_records": len(duplicates),
            "unique_records": len(seen),
        },
        "primary_matrix": {
            "path": str(DATASETS / "features_primary.npz"),
            "shape": list(primary_matrix["X"].shape),
            "finite": bool(np.isfinite(primary_matrix["X"]).all()),
            "all_zero_rows": int(
                np.sum(np.all(primary_matrix["X"] == 0.0, axis=1))
            ),
        },
        "out_of_envelope_matrix": {
            "path": str(DATASETS / "features_out_of_envelope.npz"),
            "shape": [len(out_of_envelope), len(MSI_FEATURE_NAMES)],
        }
        if out_of_envelope
        else None,
    }
    write_json(DATASETS / "dataset_summary.json", summary)

    print("\nPrimary:", summary["primary"])
    print("Out of envelope:", summary["out_of_envelope"])
    print("Unrepresentable:", summary["unrepresentable"])
    print("Manifest SHA-256:", manifest_digest)
    print("Wrote:", DATASETS)


if __name__ == "__main__":
    main()
