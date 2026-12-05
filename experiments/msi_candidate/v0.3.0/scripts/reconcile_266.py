"""Sample-level reconciliation of all 266 verified MSI records for v0.3.0.

This script is read-only with respect to the dataset and the deployed model.
It re-verifies, for every one of the 266 canonical records:

* file existence and byte size;
* full-file SHA-256 against the recorded digest;
* bounded production structural inspection (``inspect_msi_file``);
* the 97-feature extractor output (finite, nonzero count, vector digest);
* streaming CFB-directory verification for records the production window
  cannot read (dataset-only verifier, metadata sectors only);
* provenance fields from the acquisition manifests;
* v0.2.0 eligibility and the exact exclusion reason;
* future eligibility under the current production envelope.

Outputs (under ``experiments/msi_candidate/v0.3.0/datasets``):

* ``reconciliation_266.jsonl`` -- one record per sample.
* ``reconciliation_summary.json`` -- aggregate counts and audit results.

No sample is installed, executed, unpacked, uploaded, or launched.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[4]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from malguard.analyzers.msi.package import inspect_msi_file  # noqa: E402
from malguard.ml.msi_document_features import extract_msi_ml_features  # noqa: E402
from malguard.ml.msi_document_schema import MSI_FEATURE_NAMES  # noqa: E402

OUT = REPO / "experiments" / "msi_candidate" / "v0.3.0"
DATASETS = OUT / "datasets"
DATASETS.mkdir(parents=True, exist_ok=True)

V020 = REPO / "experiments" / "msi_candidate" / "v0.2.0"
CANONICAL = V020 / "datasets" / "dataset_manifest_canonical.jsonl"
BENIGN_MANIFEST = REPO / "experiments/msi_candidate/real_world_dataset/benign_manifest.jsonl"
MALICIOUS_MANIFEST = (
    REPO / "experiments/msi_candidate/real_world_dataset/combined_malicious_manifest.jsonl"
)
STREAMING_VERIFIER = REPO / "experiments/msi_candidate/real_world_dataset"

sys.path.insert(0, str(STREAMING_VERIFIER))
from verify_large_msi import verify_large_msi  # noqa: E402

WINDOW_BYTES = 50 * 1024 * 1024


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def label_confidence_assessment(row: dict[str, Any], provenance: dict[str, Any]) -> dict[str, Any]:
    """Explain the recorded confidence in operational terms."""
    confidence = str(row.get("confidence") or "")
    label = row.get("label")
    validation = provenance.get("validation") or {}
    auth = validation.get("authenticode_status")
    source = row.get("source")
    if label == "benign":
        if confidence == "high" and auth == "Valid":
            return {
                "recorded": confidence,
                "basis": "WinGet manifest identity + SHA-256 + genuine MSI structure + valid Authenticode",
                "concern": None,
            }
        if auth == "NotSigned":
            return {
                "recorded": confidence,
                "basis": "WinGet manifest identity + SHA-256 + genuine MSI structure; unsigned",
                "concern": "unsigned benign installer; provenance is strong but signer identity is absent",
            }
        if auth == "UnknownError":
            return {
                "recorded": confidence,
                "basis": "WinGet manifest identity + SHA-256 + genuine MSI structure; signature check errored",
                "concern": "Authenticode status UnknownError; signer metadata present but signature not confirmed",
            }
        return {
            "recorded": confidence,
            "basis": f"WinGet manifest identity + SHA-256 + genuine MSI structure; Authenticode={auth}",
            "concern": None if confidence == "high" else "lower-confidence benign record",
        }
    if label == "malicious":
        if confidence == "high":
            return {
                "recorded": confidence,
                "basis": (
                    "MalwareBazaar signature-matched family"
                    if source == "malwarebazaar"
                    else "documented public malware research bundle with exact-hash corroboration"
                ),
                "concern": None,
            }
        return {
            "recorded": confidence,
            "basis": "malicious record below high confidence",
            "concern": "not used for fitting or primary metrics",
        }
    return {"recorded": confidence, "basis": "unknown label", "concern": "invalid label"}


def exclusion_reason(row: dict[str, Any]) -> str | None:
    eligible = row.get("eligible")
    if eligible == "primary":
        return None
    if eligible == "out_of_envelope":
        return (
            "File exceeds the 50 MiB production MSI upload/analysis cap "
            "(production window truncated). Structurally confirmed by the "
            "production analyzer, but only the header/structural features are "
            "observable; the table features are zero. The production serving "
            "path refuses uploads above 50 MiB, so the sample cannot be scored "
            "in production."
        )
    if eligible == "unrepresentable":
        return (
            "File is larger than the 50 MiB production window and its CFB "
            "directory lies beyond the window, so inspect_msi_file cannot "
            "confirm it and the 97-feature extractor returns a vector with "
            "only msi_window_truncated=1. Training on this vector would teach "
            "the model that truncation is benign (36/37 are benign)."
        )
    return "unknown eligibility"


def future_eligibility(row: dict[str, Any], reverification: dict[str, Any]) -> dict[str, Any]:
    eligible = row.get("eligible")
    if eligible == "primary":
        if not reverification.get("sha256_match") or not reverification.get("structure_confirmed"):
            return {
                "status": "blocked",
                "reason": "re-verification failed; do not use until repaired",
            }
        return {
            "status": "eligible_now",
            "reason": (
                "inside the <=50 MiB production envelope, structurally confirmed, "
                "feature vector finite and schema-consistent"
            ),
            "caveats": [
                "label/source confounding remains (benign WinGet vs malicious MalwareBazaar/MTA)",
                "medium-confidence unsigned benign records should be tracked separately",
            ],
        }
    if eligible == "out_of_envelope":
        return {
            "status": "conditional_on_cap_or_streaming_extractor",
            "reason": (
                "structurally valid MSI, but >50 MiB and the production upload cap "
                "refuses it; the current 97-feature contract cannot decode its tables"
            ),
            "requirements": [
                "raise or remove the production 50 MiB MSI cap, or add a bounded "
                "streaming table decoder with an explicit feature contract",
                "re-extract all 97 (or replacement) features and re-run the split",
                "re-verify label and grouping before fitting",
            ],
        }
    if eligible == "unrepresentable":
        return {
            "status": "not_eligible",
            "reason": (
                "no usable feature vector under the current production window; "
                "the only observable value is msi_window_truncated=1"
            ),
            "requirements": [
                "a streaming directory/table decoder that can reach the CFB "
                "directory beyond 50 MiB",
                "a production serving path that can accept files this large",
                "re-extraction and re-verification before any use",
            ],
        }
    return {"status": "not_eligible", "reason": "unknown eligibility"}


def main() -> int:
    started = now()
    canonical = load_jsonl(CANONICAL)
    benign = {row["sha256"].lower(): row for row in load_jsonl(BENIGN_MANIFEST)}
    malicious = {row["sha256"].lower(): row for row in load_jsonl(MALICIOUS_MANIFEST)}
    provenance_by_sha = {**benign, **malicious}

    # Two dataset files were lost from the acquisition directory and were
    # re-downloaded into ``datasets/restored``.  Prefer a restored copy only
    # when its full-file SHA-256 equals the recorded digest, so the record is
    # re-verified against the exact original bytes rather than a placeholder.
    restored_by_sha: dict[str, Path] = {}
    restored_dir = DATASETS / "restored"
    if restored_dir.is_dir():
        for candidate in sorted(restored_dir.glob("*.msi")):
            if candidate.is_file():
                restored_by_sha[sha256_file(candidate)] = candidate

    print(f"Loaded {len(canonical)} canonical records")
    print(f"Loaded {len(restored_by_sha)} restored exact-byte file(s)")

    # Duplicate vector audit is computed after extraction.
    records: list[dict[str, Any]] = []
    hash_failures: list[str] = []
    size_failures: list[str] = []
    structure_failures: list[str] = []
    feature_failures: list[str] = []
    streaming_failures: list[str] = []

    for index, row in enumerate(sorted(canonical, key=lambda item: item["sha256"]), start=1):
        digest = row["sha256"].lower()
        provenance = provenance_by_sha.get(digest)
        if provenance is None:
            provenance = {}
            provenance_note = "no matching acquisition-manifest record"
        else:
            provenance_note = None
        original_path = Path(provenance.get("local_path") or "")
        expected_size = int(row.get("file_size_bytes") or 0)
        path = original_path
        resolved_from_restored = False
        original_ok = False
        if original_path.is_file() and original_path.stat().st_size == expected_size:
            if sha256_file(original_path) == digest:
                path = original_path
                original_ok = True
        if not original_ok and digest in restored_by_sha:
            path = restored_by_sha[digest]
            resolved_from_restored = path != original_path
        reverification: dict[str, Any] = {
            "file_exists": path.is_file(),
            "original_path": str(original_path) if original_path else None,
            "resolved_path": str(path) if path else None,
            "resolved_from_restored_exact_bytes": resolved_from_restored,
            "expected_size_bytes": expected_size,
            "actual_size_bytes": None,
            "size_match": False,
            "expected_sha256": digest,
            "actual_sha256": None,
            "sha256_match": False,
            "structure_attempted": False,
            "structure_readable": None,
            "structure_confirmed": None,
            "window_truncated": None,
            "stream_count": None,
            "recognized_table_count": None,
            "feature_extraction_attempted": False,
            "feature_finite": None,
            "feature_nonzero_count": None,
            "feature_vector_sha256": None,
            "streaming_verification": None,
        }

        if path.is_file():
            actual_size = path.stat().st_size
            reverification["actual_size_bytes"] = actual_size
            reverification["size_match"] = actual_size == reverification["expected_size_bytes"]
            if not reverification["size_match"]:
                size_failures.append(digest)
            actual_sha = sha256_file(path)
            reverification["actual_sha256"] = actual_sha
            reverification["sha256_match"] = actual_sha == digest
            if not reverification["sha256_match"]:
                hash_failures.append(digest)

            summary = inspect_msi_file(path)
            reverification.update(
                {
                    "structure_attempted": True,
                    "structure_readable": bool(summary.inventory_readable),
                    "structure_confirmed": bool(summary.confirmed),
                    "window_truncated": bool(summary.window_truncated),
                    "stream_count": int(summary.stream_count),
                    "recognized_table_count": len(summary.recognized_tables),
                    "production_file_size": int(summary.file_size),
                    "production_in_window_bytes": int(summary.in_window_bytes),
                }
            )
            if row.get("eligible") == "primary" and not (
                summary.inventory_readable and summary.confirmed and not summary.window_truncated
            ):
                structure_failures.append(digest)

            features = extract_msi_ml_features(path)
            vector = [float(features.get(name, 0.0)) for name in MSI_FEATURE_NAMES]
            finite = all(value == value and abs(value) != float("inf") for value in vector)
            nonzero = sum(1 for value in vector if value != 0.0)
            vector_digest = hashlib.sha256(
                __import__("numpy").asarray(vector, dtype="<f8").tobytes()
            ).hexdigest()
            reverification.update(
                {
                    "feature_extraction_attempted": True,
                    "feature_finite": bool(finite),
                    "feature_nonzero_count": int(nonzero),
                    "feature_vector_sha256": vector_digest,
                }
            )
            if not finite or len(vector) != len(MSI_FEATURE_NAMES):
                feature_failures.append(digest)

            if row.get("eligible") == "unrepresentable":
                streaming = verify_large_msi(path)
                reverification["streaming_verification"] = {
                    "method": streaming.get("method"),
                    "inventory_readable": streaming.get("inventory_readable"),
                    "confirmed": streaming.get("confirmed"),
                    "stream_count": streaming.get("stream_count"),
                    "recognized_tables": streaming.get("recognized_tables"),
                    "metadata_bytes_read": streaming.get("metadata_bytes_read"),
                    "structural_warnings": streaming.get("structural_warnings"),
                }
                if not streaming.get("confirmed"):
                    streaming_failures.append(digest)
        else:
            hash_failures.append(digest)

        record = {
            "sha256": digest,
            "label": row.get("label"),
            "source": row.get("source"),
            "family": row.get("family"),
            "package_id": row.get("package_id"),
            "publisher_cn": row.get("publisher_cn"),
            "file_size_bytes": int(row.get("file_size_bytes") or 0),
            "confidence": row.get("confidence"),
            "manifest_group": row.get("manifest_group"),
            "v0_2_0_eligible": row.get("eligible"),
            "v0_2_0_verification": row.get("verification"),
            "v0_2_0_exclusion_reason": exclusion_reason(row),
            "v0_2_0_feature_nonzero_count": row.get("feature_nonzero_count"),
            "provenance": {
                "manifest_origin": provenance.get("manifest_origin"),
                "installer_url": provenance.get("installer_url"),
                "manifest_path": provenance.get("manifest_path"),
                "package_version": provenance.get("package_version"),
                "publisher": provenance.get("publisher"),
                "evidence": provenance.get("evidence"),
                "validation": provenance.get("validation"),
                "note": provenance.get("note"),
                "tags": provenance.get("tags"),
                "provenance_note": provenance_note,
            },
            "label_confidence_assessment": label_confidence_assessment(row, provenance),
            "reverification": reverification,
            "future_eligibility": future_eligibility(row, reverification),
        }
        records.append(record)
        if index % 20 == 0 or index == len(records):
            print(
                f"  [{index:3d}/{len(canonical)}] {digest[:12]} "
                f"{record['label']:<9} {record['v0_2_0_eligible']:<16} "
                f"sha_ok={reverification['sha256_match']} "
                f"nonzero={reverification['feature_nonzero_count']}"
            )

    # Duplicate feature-vector audit.
    vector_groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        digest = record["reverification"]["feature_vector_sha256"]
        if digest:
            vector_groups[digest].append(record)
    duplicate_vectors = []
    for digest, group in vector_groups.items():
        if len(group) > 1:
            duplicate_vectors.append(
                {
                    "feature_vector_sha256": digest,
                    "count": len(group),
                    "labels": sorted({item["label"] for item in group}),
                    "eligible": sorted({item["v0_2_0_eligible"] for item in group}),
                    "sha256": sorted(item["sha256"] for item in group),
                }
            )
    duplicate_vectors.sort(key=lambda item: (-item["count"], item["feature_vector_sha256"]))
    duplicate_by_sha: dict[str, list[str]] = {}
    for group in duplicate_vectors:
        for digest in group["sha256"]:
            duplicate_by_sha[digest] = [other for other in group["sha256"] if other != digest]
    for record in records:
        peers = duplicate_by_sha.get(record["sha256"], [])
        record["duplicate_feature_vector"] = {
            "duplicate": bool(peers),
            "peer_sha256": peers,
            "peer_labels": sorted(
                {
                    item["label"]
                    for item in records
                    if item["sha256"] in peers
                }
            ),
        }

    write_jsonl(DATASETS / "reconciliation_266.jsonl", records)

    def counts(rows: list[dict[str, Any]], key) -> dict[str, int]:
        return dict(sorted(Counter(key(row) for row in rows).items()))

    by_eligible = counts(records, lambda row: row["v0_2_0_eligible"])
    by_label = counts(records, lambda row: row["label"])
    by_source = counts(records, lambda row: row["source"])
    by_confidence = counts(records, lambda row: row["confidence"])
    by_future = counts(records, lambda row: row["future_eligibility"]["status"])
    exclusion_counts = Counter(
        (row["v0_2_0_eligible"], row["label"], row["source"]) for row in records
    )

    primary = [row for row in records if row["v0_2_0_eligible"] == "primary"]
    ooe = [row for row in records if row["v0_2_0_eligible"] == "out_of_envelope"]
    unrep = [row for row in records if row["v0_2_0_eligible"] == "unrepresentable"]
    medium_benign = [row for row in records if row["label"] == "benign" and row["confidence"] == "medium"]

    summary = {
        "generated_at": started,
        "source_manifest": str(CANONICAL),
        "source_manifest_sha256": sha256_file(CANONICAL),
        "total_records": len(records),
        "by_label": by_label,
        "by_source": by_source,
        "by_confidence": by_confidence,
        "by_v0_2_0_eligibility": by_eligible,
        "by_future_eligibility": by_future,
        "exclusion_breakdown": [
            {
                "eligibility": eligibility,
                "label": label,
                "source": source,
                "count": count,
            }
            for (eligibility, label, source), count in sorted(exclusion_counts.items())
        ],
        "v0_2_0_primary": {
            "total": len(primary),
            "benign": sum(1 for row in primary if row["label"] == "benign"),
            "malicious": sum(1 for row in primary if row["label"] == "malicious"),
            "sources": counts(primary, lambda row: row["source"]),
            "confidence": counts(primary, lambda row: row["confidence"]),
        },
        "v0_2_0_out_of_envelope": {
            "total": len(ooe),
            "benign": sum(1 for row in ooe if row["label"] == "benign"),
            "malicious": sum(1 for row in ooe if row["label"] == "malicious"),
            "sources": counts(ooe, lambda row: row["source"]),
            "confidence": counts(ooe, lambda row: row["confidence"]),
        },
        "v0_2_0_unrepresentable": {
            "total": len(unrep),
            "benign": sum(1 for row in unrep if row["label"] == "benign"),
            "malicious": sum(1 for row in unrep if row["label"] == "malicious"),
            "sources": counts(unrep, lambda row: row["source"]),
            "confidence": counts(unrep, lambda row: row["confidence"]),
        },
        "excluded_total": len(ooe) + len(unrep),
        "excluded_benign": sum(1 for row in ooe + unrep if row["label"] == "benign"),
        "excluded_malicious": sum(1 for row in ooe + unrep if row["label"] == "malicious"),
        "medium_confidence_benign": {
            "total": len(medium_benign),
            "primary": sum(1 for row in medium_benign if row["v0_2_0_eligible"] == "primary"),
            "out_of_envelope": sum(
                1 for row in medium_benign if row["v0_2_0_eligible"] == "out_of_envelope"
            ),
            "unrepresentable": sum(
                1 for row in medium_benign if row["v0_2_0_eligible"] == "unrepresentable"
            ),
            "authenticode": dict(
                sorted(
                    Counter(
                        ((row["provenance"].get("validation") or {}).get("authenticode_status"))
                        for row in medium_benign
                    ).items(),
                    key=lambda item: str(item[0]),
                )
            ),
            "note": (
                "All medium-confidence benign records are WinGet-indexed but "
                "unsigned (or signature-check errored). They are not promoted "
                "to high confidence and are tracked separately."
            ),
        },
        "reverification": {
            "hash_failures": hash_failures,
            "size_failures": size_failures,
            "primary_structure_failures": structure_failures,
            "feature_failures": feature_failures,
            "streaming_failures": streaming_failures,
            "all_hashes_match": not hash_failures,
            "all_sizes_match": not size_failures,
            "all_primary_structures_confirmed": not structure_failures,
            "all_feature_vectors_finite": not feature_failures,
            "all_unrepresentable_streaming_confirmed": not streaming_failures,
        },
        "duplicate_feature_vectors": {
            "duplicate_group_count": len(duplicate_vectors),
            "duplicate_sample_count": sum(group["count"] for group in duplicate_vectors),
            "cross_label_group_count": sum(
                1 for group in duplicate_vectors if len(group["labels"]) > 1
            ),
            "groups": duplicate_vectors,
        },
        "future_eligibility_notes": {
            "eligible_now": (
                "187 primary samples remain eligible for v0.3.0 development, "
                "subject to the frozen-test rule: the 28 v0.2.0 test samples "
                "must not be used for tuning, feature selection, or threshold "
                "selection."
            ),
            "conditional": (
                "42 samples are structurally valid but outside the 50 MiB "
                "production cap. They are not usable with the current 97-feature "
                "contract because table features are not decoded. Re-admit only "
                "after a serving-envelope or streaming-extractor change."
            ),
            "not_eligible": (
                "37 samples have no usable feature vector beyond "
                "msi_window_truncated=1. Do not train on them."
            ),
        },
    }
    write_json(DATASETS / "reconciliation_summary.json", summary)
    print(json.dumps({k: summary[k] for k in (
        "total_records", "by_label", "by_source", "by_v0_2_0_eligibility",
        "by_future_eligibility", "excluded_total", "excluded_benign",
        "excluded_malicious", "reverification", "duplicate_feature_vectors",
    )}, indent=2)[:8000])
    print(f"Wrote {DATASETS / 'reconciliation_266.jsonl'}")
    print(f"Wrote {DATASETS / 'reconciliation_summary.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
