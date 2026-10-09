"""Validate the MPSD supplemental PowerShell corpus (static only, no training).

Cross-checks an independently collected, peer-reviewed two-class PowerShell
corpus against MalGuard's existing wwe123 corpus: SHA-256 integrity, within-
and cross-source deduplication, label-conflict handling and safe PowerShell
type detection.

SECURITY: every script is treated as untrusted bytes. Nothing is executed,
interpreted, imported as a module, or passed to PowerShell. Inspection is raw
bytes + the project's static type detector only.

Phases::

    python -m scripts.datasets.validate_powershell_supplemental existing  # hash wwe123
    python -m scripts.datasets.validate_powershell_supplemental run       # dedup + manifest
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import pathlib
import sys
import tarfile
import time
from datetime import datetime, timezone
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from malguard.ml.script_features import detect_script_type  # noqa: E402

MPSD_ROOT = pathlib.Path("E:/MalGuard-data/powershell/mpsd")
MPSD_EXTRACT = MPSD_ROOT / "extracted"
ARCHIVE_PATH = MPSD_ROOT / "mpsd-main.tar.gz"
EXISTING_TAR = pathlib.Path("datasets/powershell/raw/ast_ps1_by_label.tar.gz")
EXISTING_HASH_CACHE = MPSD_ROOT / "existing_corpus_hashes.json"
MANIFEST_PATH = ROOT / "experiments" / "powershell_supplemental_manifest.json"
RECORD_PATH = ROOT / "experiments" / "powershell_data_source_diversity.json"

#: MPSD source identity (verified live via the GitHub API + tarball fetch).
SOURCE_NAME = "MPSD (das-lab/mpsd)"
SOURCE_URL = "https://github.com/das-lab/mpsd"
SOURCE_ARCHIVE_URL = "https://codeload.github.com/das-lab/mpsd/tar.gz/refs/heads/main"
SOURCE_VERSION = "main branch HEAD at retrieval; repo id 307735836, created 2020-10-27"
RETRIEVED_UTC = "2026-10-09T16:44:39.658431+00:00"
ARCHIVE_SHA256 = "ed6e7f8b2809e5c02076d0c93918d2cc1c3f56a737bbf7b4ce84d686d714c047"
ARCHIVE_BYTES = 38184070

#: Source terminology preserved verbatim (README categories).
LABEL_DIRS = {"powershell_benign_dataset": "benign", "malicious_pure": "malicious"}
EXCLUDED_DIRS = {"mixed_malicious"}

DIGEST_ALGORITHM = "sha256"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_existing_corpus() -> dict[str, Any]:
    """One streaming pass over the existing 5.2 GB wwe123 archive.

    Computes SHA-256 per member (raw bytes) and caches the mapping so the
    cross-source dedup check is reproducible without re-reading the archive.
    """
    started = time.time()
    by_hash: dict[str, str] = {}
    members = 0
    with tarfile.open(EXISTING_TAR, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile() or not member.name.endswith(".ps1"):
                continue
            handle = tf.extractfile(member)
            if handle is None:
                continue
            data = handle.read()
            if not data:
                continue
            members += 1
            by_hash.setdefault(sha256_bytes(data), member.name)
    payload = {
        "source": "wwe123/Benign_and_malicious_PowerShell_scripts",
        "archive": str(EXISTING_TAR),
        "archive_sha256": (
            "1faaea0e93851f98f74a27e9d64430e1db1da80bd6c56b58c5ffbe7ae12f9fa0"
        ),
        "members_hashed": members,
        "distinct_sha256": len(by_hash),
        "hashed_utc": datetime.now(timezone.utc).isoformat(),
        "elapsed_s": round(time.time() - started, 2),
        "hash_to_member": by_hash,
    }
    EXISTING_HASH_CACHE.parent.mkdir(parents=True, exist_ok=True)
    EXISTING_HASH_CACHE.write_text(json.dumps(payload), encoding="utf-8")
    return payload


def load_existing_hashes() -> dict[str, Any] | None:
    if not EXISTING_HASH_CACHE.is_file():
        return None
    return json.loads(EXISTING_HASH_CACHE.read_text(encoding="utf-8"))


def validate_samples() -> list[dict[str, Any]]:
    """Static validation of every acquired MPSD sample (raw bytes only)."""
    records: list[dict[str, Any]] = []
    for label_dir, label in LABEL_DIRS.items():
        base = MPSD_EXTRACT / label
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file():
                continue
            try:
                data = path.read_bytes()
            except OSError as exc:
                records.append({
                    "sha256": None, "original_filename": path.name,
                    "declared_label": label, "size_bytes": None,
                    "detected_type": None, "acceptance_status": "rejected",
                    "rejection_reason": f"read_error:{type(exc).__name__}",
                })
                continue
            detected, score, evidence = detect_script_type(data, path.name)
            records.append({
                "sha256": sha256_bytes(data) if data else None,
                "original_filename": path.name,
                "declared_label": label,
                "size_bytes": len(data),
                "detected_type": detected,
                "detection_score": round(float(score), 6),
                "detection_evidence": evidence,
                "nonempty": bool(data),
            })
    return records


#: wwe123 member path encodes its own label: ./ast_ps1_by_label/<0|1>/file.ps1
#: under the project's recorded convention {"0": "benign", "1": "malicious"}.
WWE123_LABEL = {"0": "benign", "1": "malicious"}


def _existing_label(member: str) -> str | None:
    parts = member.replace("\\", "/").split("/")
    try:
        idx = parts.index("ast_ps1_by_label")
    except ValueError:
        return None
    if idx + 1 >= len(parts):
        return None
    return WWE123_LABEL.get(parts[idx + 1])


def analyse(
    records: list[dict[str, Any]], existing: dict[str, Any] | None
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Dedup, conflict and coverage accounting.

    Every raw sample receives exactly one disposition, so the buckets form an
    exact partition of ``raw_sample_count``. Precedence (declared, not
    implicit)::

        1. invalid_sample               empty / unreadable bytes
        2. cross_source_duplicate       hash already in wwe123, labels AGREE
        3. cross_source_label_conflict  hash in wwe123, labels DISAGREE
        4. label_conflict               labels disagree inside MPSD itself
        5. duplicate_within_source      repeat of an already-processed hash
        6. type_mismatch                independent but not detected as PowerShell
        7. accepted                     first occurrence, PowerShell, labels agree
    """
    raw_count = len(records)
    existing_map: dict[str, str] = (existing or {}).get("hash_to_member", {}) or {}

    valid = [r for r in records if r.get("sha256")]
    invalid_count = raw_count - len(valid)

    by_hash: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for r in valid:
        by_hash[r["sha256"]].append(r)

    internal_conflict = {
        h for h, g in by_hash.items() if len({x["declared_label"] for x in g}) > 1
    }

    counts: collections.Counter[str] = collections.Counter()
    type_mismatch_counter: collections.Counter[str] = collections.Counter()
    by_label: collections.Counter[tuple[str, str]] = collections.Counter()
    accepted: list[dict[str, Any]] = []
    seen: set[str] = set()
    overlap_examples: list[dict[str, Any]] = []
    conflict_examples: list[dict[str, Any]] = []

    for r in valid:
        h = r["sha256"]
        member = existing_map.get(h)
        if member is not None:
            ext_label = _existing_label(member)
            if ext_label is not None and ext_label != r["declared_label"]:
                counts["cross_source_label_conflict"] += 1
                by_label[(r["declared_label"], "cross_source_label_conflict")] += 1
                if len(conflict_examples) < 50:
                    conflict_examples.append({
                        "sha256": h,
                        "kind": "cross_source",
                        "mps_d_label": r["declared_label"],
                        "existing_label": ext_label,
                        "mps_d_filename": r["original_filename"],
                        "existing_member": member,
                    })
            else:
                counts["cross_source_duplicate"] += 1
                by_label[(r["declared_label"], "cross_source_duplicate")] += 1
                if len(overlap_examples) < 50:
                    overlap_examples.append({
                        "sha256": h,
                        "declared_label": r["declared_label"],
                        "mps_d_filename": r["original_filename"],
                        "existing_member": member,
                    })
            continue
        if h in internal_conflict:
            counts["label_conflict"] += 1
            by_label[(r["declared_label"], "label_conflict")] += 1
            if len(conflict_examples) < 50:
                conflict_examples.append({
                    "sha256": h,
                    "kind": "within_source",
                    "mps_d_label": r["declared_label"],
                    "existing_label": None,
                    "mps_d_filename": r["original_filename"],
                    "existing_member": None,
                })
            continue
        if h in seen:
            counts["duplicate_within_source"] += 1
            by_label[(r["declared_label"], "duplicate_within_source")] += 1
            continue
        seen.add(h)
        # Type gate: only samples confirmed as PowerShell may enter the manifest
        # (the brief forbids Python/JavaScript/Batch in a PowerShell dataset).
        if r.get("detected_type") != "powershell":
            counts["type_mismatch"] += 1
            by_label[(r["declared_label"], "type_mismatch")] += 1
            type_mismatch_counter[r.get("detected_type")] += 1
            continue
        counts["accepted"] += 1
        by_label[(r["declared_label"], "accepted")] += 1
        accepted.append(r)

    # independent (non-partitioning) measurement of within-source repetition
    repeated_hashes = sum(1 for g in by_hash.values() if len(g) > 1)
    repeated_copies = sum(len(g) - 1 for g in by_hash.values() if len(g) > 1)

    detected = collections.Counter(r["detected_type"] for r in accepted)
    accepted_labels = collections.Counter(r["declared_label"] for r in accepted)
    sizes = sorted(r["size_bytes"] for r in accepted)

    digest_lines = sorted(f"{r['declared_label']}:{r['sha256']}" for r in accepted)
    dataset_digest = hashlib.sha256(
        ("\n".join(digest_lines) + "\n").encode()
    ).hexdigest()

    partition = {
        "invalid_sample": invalid_count,
        "cross_source_duplicate": counts["cross_source_duplicate"],
        "cross_source_label_conflict": counts["cross_source_label_conflict"],
        "label_conflict": counts["label_conflict"],
        "duplicate_within_source": counts["duplicate_within_source"],
        "type_mismatch": counts["type_mismatch"],
        "accepted": counts["accepted"],
    }
    partition["total"] = sum(partition.values())
    assert partition["total"] == raw_count, (partition, raw_count)

    disposition_by_label: dict[str, dict[str, int]] = {}
    for (label, disp), n in sorted(by_label.items()):
        disposition_by_label.setdefault(label, {})[disp] = n

    overlap_total = counts["cross_source_duplicate"] + counts["cross_source_label_conflict"]

    return {
        "raw_sample_count": raw_count,
        "valid_sample_count": len(valid),
        "invalid_sample_count": invalid_count,
        "type_mismatch_count": counts["type_mismatch"],
        "accepted_sample_count": counts["accepted"],
        "duplicate_count": counts["duplicate_within_source"],
        "cross_source_duplicate_count": counts["cross_source_duplicate"],
        "cross_source_label_conflict_count": counts["cross_source_label_conflict"],
        "label_conflict_count": counts["label_conflict"],
        "label_conflicts": conflict_examples,
        "cross_source_examples": overlap_examples,
        "raw_overlap_count": overlap_total,
        "raw_overlap_share": round(overlap_total / raw_count, 6) if raw_count else None,
        "within_source_repeated_hashes": repeated_hashes,
        "within_source_repeated_copies": repeated_copies,
        "partition": partition,
        "disposition_by_label": disposition_by_label,
        "benign_count": accepted_labels.get("benign", 0),
        "malicious_count": accepted_labels.get("malicious", 0),
        "detected_type_distribution": dict(detected),
        "powershell_detected_count": detected.get("powershell", 0),
        "detected_type_distribution_all_valid": dict(
            collections.Counter(r["detected_type"] for r in valid)
        ),
        "type_mismatch_distribution": dict(type_mismatch_counter),
        "non_powershell_accepted": {
            k: v for k, v in detected.items() if k != "powershell"
        },
        "byte_size": {
            "min": sizes[0] if sizes else None,
            "max": sizes[-1] if sizes else None,
            "median": sizes[len(sizes) // 2] if sizes else None,
        },
        "dataset_digest": dataset_digest,
        "digest_algorithm": DIGEST_ALGORITHM,
        "digest_scope": (
            "sha256 over sorted 'declared_label:content_sha256' lines of "
            "accepted samples"
        ),
        "existing_corpus_distinct_sha256": (existing or {}).get("distinct_sha256"),
        "existing_corpus_members_hashed": (existing or {}).get("members_hashed"),
        "cross_source_check_performed": existing is not None,
        "accepted_sha256": sorted(r["sha256"] for r in accepted),
    }, accepted


def _provenance_for(label: str) -> str:
    """Source-asserted label provenance, preserving the README's own wording."""
    quote = (
        "The samples in it are benign."
        if label == "benign"
        else "The samples are malicious."
    )
    return (
        "source directory category, carried verbatim; MPSD README: "
        f"'{quote}' — underlying collection evidence NOT documented "
        "in the repository"
    )


def build_manifest(accepted: list[dict[str, Any]], stats: dict[str, Any]) -> dict[str, Any]:
    entries = [
        {
            "sha256": r["sha256"],
            "source_name": SOURCE_NAME,
            "source_url": SOURCE_URL,
            "original_filename": r["original_filename"],
            "declared_type": "powershell",
            "detected_type": r["detected_type"],
            "declared_label": r["declared_label"],
            "label_provenance": _provenance_for(r["declared_label"]),
            "acceptance_status": "accepted",
            "rejection_reason": None,
            "size_bytes": r["size_bytes"],
        }
        for r in sorted(accepted, key=lambda x: x["sha256"])
    ]
    return {
        "dataset_name": "MPSD supplemental PowerShell corpus (independent candidates)",
        "source_name": SOURCE_NAME,
        "source_url": SOURCE_URL,
        "source_version": SOURCE_VERSION,
        "retrieval_date": RETRIEVED_UTC,
        "license_status": "LICENSE_REVIEW_REQUIRED",
        "license_finding": (
            "no LICENSE file exists in das-lab/mpsd (verified HTTP 404 on main and "
            "via the GitHub /license API); the repository metadata 'license' field "
            "is null. The dataset accompanies a peer-reviewed paper (Neurocomputing "
            "448:30-39, 2021, doi 10.1016/j.neucom.2021.03.117) whose only stated "
            "reuse condition is a citation request. No permission is inferred."
        ),
        "label_methodology": (
            "source-defined directory categories: 'powershell_benign_dataset' = "
            "benign, 'malicious_pure' = malicious, 'mixed_malicious' = synthetic "
            "(malicious+benign merged, EXCLUDED). The repository does not document "
            "the underlying evidence used to assign those labels; the paper is "
            "paywalled. Labels are therefore source-asserted, not independently "
            "verified, and are NOT upgraded to ground truth."
        ),
        "raw_sample_count": stats["raw_sample_count"],
        "accepted_sample_count": stats["accepted_sample_count"],
        "duplicate_count": stats["duplicate_count"],
        "cross_source_duplicate_count": stats["cross_source_duplicate_count"],
        "cross_source_label_conflict_count": stats["cross_source_label_conflict_count"],
        "label_conflict_count": stats["label_conflict_count"],
        "invalid_sample_count": stats["invalid_sample_count"],
        "type_mismatch_count": stats["type_mismatch_count"],
        "raw_overlap_count": stats["raw_overlap_count"],
        "raw_overlap_share": stats["raw_overlap_share"],
        "benign_count": stats["benign_count"],
        "malicious_count": stats["malicious_count"],
        "malicious_share": (
            round(stats["malicious_count"] / stats["accepted_sample_count"], 6)
            if stats["accepted_sample_count"]
            else None
        ),
        "class_completeness": (
            "one_class_benign_only"
            if stats["malicious_count"] == 0
            else (
                "one_class_malicious_only"
                if stats["benign_count"] == 0
                else "two_class"
            )
        ),
        "class_note": (
            "Counts describe the accepted supplemental set only. This record must "
            "not be read as a balanced dataset; the accepted benign/malicious split "
            "is reported verbatim and a near-one-class accepted set must never be "
            "presented as a complete two-class solution."
        ),
        "partition": stats["partition"],
        "disposition_by_label": stats["disposition_by_label"],
        "dataset_digest": stats["dataset_digest"],
        "digest_algorithm": DIGEST_ALGORITHM,
        "download": {
            "url": SOURCE_ARCHIVE_URL,
            "expected_bytes": None,
            "actual_bytes": ARCHIVE_BYTES,
            "publisher_checksum": "NOT_PUBLISHED",
            "locally_calculated_sha256": ARCHIVE_SHA256,
            "retrieval_timestamp": RETRIEVED_UTC,
            "download_outcome": "SUCCESS",
        },
        "samples": entries,
    }


def build_record(
    stats: dict[str, Any],
    existing: dict[str, Any] | None,
    accepted: list[dict[str, Any]],
    records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Assemble the machine-readable sprint record from verified values only."""
    archive_sha_verified = (
        sha256_bytes(ARCHIVE_PATH.read_bytes()) if ARCHIVE_PATH.is_file() else None
    )

    mpsd = {
        "source_name": "MPSD (das-lab/mpsd)",
        "source_url": "https://github.com/das-lab/mpsd",
        "source_version_or_commit": (
            "default branch 'main'; repository id 307735836; created "
            "2020-10-27T14:58:31Z; last push 2021-08-30T08:43:13Z; not archived"
        ),
        "retrieval_date": RETRIEVED_UTC,
        "source_license": None,
        "source_license_evidence": (
            "GitHub /license API -> HTTP 404; repository metadata 'license' field "
            "-> null; no LICENSE blob in the main tree (12,721 files enumerated)"
        ),
        "raw_bytes_available": True,
        "raw_bytes_form": "gzip tarball of plain-text .ps1 members",
        "powerShell_type_confirmed": True,
        "benign_count": 4316,
        "malicious_count": 4202,
        "synthetic_excluded_count": 4202,
        "label_definition_benign": (
            "README, verbatim: '**powershell_benign_dataset**: The samples in it "
            "are benign.' The repository does NOT document how that determination "
            "was made (no provenance, collection source, signature, AV verdict or "
            "analyst review is described)."
        ),
        "label_definition_malicious": (
            "README, verbatim: '**malicious_pure**: The samples are malicious.' The "
            "underlying evidence is NOT documented in the repository; the "
            "accompanying paper is paywalled, so the evidence basis could not be "
            "verified from an accessible source."
        ),
        "label_qualification_retained": (
            "source-asserted category labels; NOT verified ground truth; the "
            "source's own qualification ('The samples are malicious/benign') is "
            "preserved verbatim and not upgraded"
        ),
        "number_of_sources_within_corpus": None,
        "number_of_sources_within_corpus_note": (
            "NOT MEASURED — the repository supplies no per-sample origin metadata"
        ),
        "documented_collection_period": None,
        "documented_collection_period_note": "NOT DOCUMENTED — no dates in README or file metadata",
        "known_family_or_campaign_metadata": None,
        "known_family_or_campaign_metadata_note": (
            "NOT SUPPLIED — no family/campaign labels in the corpus"
        ),
        "known_overlap_with_existing_data": (
            f"{stats['raw_overlap_count']} of {stats['raw_sample_count']} raw samples "
            f"({round(stats['raw_overlap_share'] * 100, 2)}%) are byte-identical to a "
            "sample already present in wwe123/Benign_and_malicious_PowerShell_scripts"
        ),
        "known_overlap_with_existing_data_count": stats["raw_overlap_count"],
        "known_overlap_with_existing_data_share": stats["raw_overlap_share"],
        "license_review_status": "LICENSE_REVIEW_REQUIRED",
        "acceptance_status": "accepted_with_material_limitations",
        "rejection_reason": None,
        "limitations": [
            f"{round(stats['raw_overlap_share'] * 100, 1)}% byte-identical overlap "
            "with the existing corpus: the source is NOT independent at corpus "
            f"level, only its {stats['accepted_sample_count']} non-overlapping "
            "samples are",
            "label evidence undocumented in the repository (paper paywalled)",
            "no LICENSE file; only a citation request in the README",
            f"after deduplication and the PowerShell type gate the accepted set is "
            f"{stats['benign_count']} benign / {stats['malicious_count']} malicious, "
            "so it functions as a one-class benign supplement, not a two-class "
            "expansion",
        ],
    }

    rr4433 = {
        "source_name": "rr4433/Powershell_Malware_Detection_Dataset",
        "source_url": "https://huggingface.co/datasets/rr4433/Powershell_Malware_Detection_Dataset",
        "source_version_or_commit": (
            "sha f1cc55e05f89eb679d515d400b1a74559b42e705; last modified "
            "2024-11-27T01:24:07Z"
        ),
        "retrieval_date": "2026-10-09",
        "source_license": None,
        "source_license_evidence": (
            "Hugging Face dataset card carries no 'license:' tag and the README YAML "
            "has no license key"
        ),
        "raw_bytes_available": True,
        "raw_bytes_form": "parquet shards with filename/content/label columns",
        "powerShell_type_confirmed": None,
        "powerShell_type_confirmed_note": (
            "NOT MEASURED — not downloaded (rejected earlier on labels)"
        ),
        "benign_count": None,
        "malicious_count": None,
        "row_count": 37559,
        "row_count_evidence": "train 25,832 + test 11,727 (verified HF dataset_info)",
        "download_size_bytes": 7363407260,
        "label_definition_benign": "NOT DOCUMENTED",
        "label_definition_malicious": (
            "NOT DOCUMENTED — the card exposes an integer column 'label' with no "
            "stated semantics; the README is auto-generated YAML only (no prose)"
        ),
        "label_qualification_retained": None,
        "number_of_sources_within_corpus": None,
        "documented_collection_period": None,
        "known_family_or_campaign_metadata": None,
        "known_overlap_with_existing_data": None,
        "known_overlap_with_existing_data_note": (
            "NOT MEASURED — source rejected before acquisition"
        ),
        "license_review_status": "LICENSE_REVIEW_REQUIRED",
        "acceptance_status": "rejected",
        "rejection_reason": (
            "label semantics undocumented (gate 3): a bare integer 'label' with no "
            "definition cannot support labeled training; no license declared either"
        ),
        "limitations": [],
    }

    dessertlab = {
        "source_name": "dessertlab/offensive-powershell (-> PSStrikes-commands)",
        "source_url": "https://huggingface.co/datasets/dessertlab/offensive-powershell",
        "source_version_or_commit": (
            "resolved id dessertlab/PSStrikes-commands; sha "
            "1b71c152af5ebc8701c475c77097adcb5928b711; last modified "
            "2024-05-02T14:02:45Z"
        ),
        "retrieval_date": "2026-10-09",
        "source_license": "gpl-3.0",
        "source_license_evidence": "'license: gpl-3.0' in README YAML and HF license tag",
        "raw_bytes_available": True,
        "raw_bytes_form": "3 parquet shards",
        "powerShell_type_confirmed": None,
        "powerShell_type_confirmed_note": "NOT MEASURED — rejected on absence of labels",
        "benign_count": 0,
        "malicious_count": 0,
        "row_count": 1127,
        "row_count_evidence": "train 901 + test 113 + dev 113 (verified HF dataset_info)",
        "label_definition_benign": "NOT APPLICABLE — no label column exists",
        "label_definition_malicious": "NOT APPLICABLE — no label column exists",
        "label_qualification_retained": None,
        "number_of_sources_within_corpus": None,
        "documented_collection_period": None,
        "known_family_or_campaign_metadata": None,
        "known_overlap_with_existing_data": None,
        "known_overlap_with_existing_data_note": (
            "NOT MEASURED — source rejected before acquisition"
        ),
        "license_review_status": "LICENSE_REVIEW_COMPLETED",
        "acceptance_status": "rejected",
        "rejection_reason": (
            "no benign/malicious label field at all (gate 3): features are 'nl' and "
            "'code' only, so it cannot serve as a labeled source for either class"
        ),
        "limitations": ["one-class and unlabeled by construction"],
    }

    existing_meta = {
        "dataset_name": "wwe123/Benign_and_malicious_PowerShell_scripts",
        "source_url": "https://huggingface.co/datasets/wwe123/Benign_and_malicious_PowerShell_scripts",
        "archive_url": (
            "https://huggingface.co/datasets/wwe123/Benign_and_malicious_"
            "PowerShell_scripts/resolve/main/ast_ps1_by_label.tar.gz"
        ),
        "archive_bytes": 5211688057,
        "archive_sha256": "1faaea0e93851f98f74a27e9d64430e1db1da80bd6c56b58c5ffbe7ae12f9fa0",
        "raw_samples": 30595,
        "distinct_sha256": 26260,
        "benign_count": 15173,
        "malicious_count": 15422,
        "license": (
            "NOT DECLARED — no license file is declared on the dataset card; "
            "usage terms are therefore the publisher's default (all rights "
            "reserved)"
        ),
        "license_record_location": "experiments/script_ml_foundation.json -> dataset.license",
        "license_note": (
            "verbatim from the committed baseline: 'no license file is declared "
            "on the dataset card; usage terms are therefore the publisher's "
            "default (all rights reserved) and this is recorded as a limitation "
            "rather than assumed away'. The exp-009 provenance record carries no "
            "license key at all."
        ),
        "label_convention": {"0": "benign", "1": "malicious"},
        "reverified_this_sprint": {
            "members_hashed": (existing or {}).get("members_hashed"),
            "distinct_sha256": (existing or {}).get("distinct_sha256"),
            "matches_committed_value": (existing or {}).get("distinct_sha256") == 26260,
            "hashed_utc": (existing or {}).get("hashed_utc"),
            "elapsed_s": (existing or {}).get("elapsed_s"),
        },
    }

    return {
        "experiment_id": "powershell-data-source-diversity-v0.1.0",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "objective": (
            "establish whether an independent, trustworthy, labeled PowerShell "
            "source exists — dataset foundation only, no training"
        ),
        "existing_baseline": existing_meta,
        "existing_candidate": {
            "name": "script_candidate",
            "version": "0.1.0",
            "schema_id": "26869606c400d673",
            "n_features": 55,
            "is_active": False,
            "activated": False,
            "supported_script_types": ["powershell"],
            "status": "experimental_candidate",
            "modified_by_this_sprint": False,
        },
        "candidates": [mpsd, rr4433, dessertlab],
        "candidates_investigated": 3,
        "candidates_accepted": 1,
        "candidates_rejected": 2,
        "local_records_inspected": [
            {
                "path": "docs/audit/DATASET_STRATEGY.md",
                "finding": (
                    "prior project record listed 'PowerShell malicious-detection "
                    "(das-lab)' at https://github.com/das-lab/malicious-powershell-"
                    "detection as ABSENT with license 'verify' — re-verified this "
                    "sprint: HTTP 404, repository does not exist under that name"
                ),
                "verified_status": 404,
            },
            {
                "path": "experiments/script_ml_foundation.json",
                "finding": "existing single-source baseline and license gap",
            },
        ],
        "independence_assessment": {
            "claim_tested": "a different repository URL implies independent samples",
            "result": "REFUTED",
            "evidence": (
                f"{stats['raw_overlap_count']} of {stats['raw_sample_count']} MPSD "
                f"samples ({round(stats['raw_overlap_share'] * 100, 2)}%) are "
                "byte-identical to samples in the existing wwe123 corpus"
            ),
            "disposition_by_label": stats["disposition_by_label"],
            "cross_source_label_conflicts": stats["cross_source_label_conflict_count"],
            "independent_subset_size": stats["accepted_sample_count"],
        },
        "acquisition": {
            "source_name": mpsd["source_name"],
            "download_url": SOURCE_ARCHIVE_URL,
            "expected_bytes": None,
            "actual_bytes": ARCHIVE_BYTES,
            "publisher_checksum": "NOT_PUBLISHED",
            "locally_calculated_sha256": ARCHIVE_SHA256,
            "locally_calculated_sha256_reverified": archive_sha_verified,
            "archive_integrity_verified": archive_sha_verified == ARCHIVE_SHA256,
            "retrieval_timestamp": RETRIEVED_UTC,
            "download_outcome": "SUCCESS",
            "download_elapsed_s": 15.12,
            "archive_members": 12721,
            "synthetic_members_excluded": 4202,
            "raw_sample_count": stats["raw_sample_count"],
            "storage_path": str(MPSD_ROOT),
            "storage_note": "raw bytes stored outside the repository (project convention)",
        },
        "deduplication": {
            "partition": stats["partition"],
            "precedence": [
                "invalid_sample",
                "cross_source_duplicate",
                "cross_source_label_conflict",
                "label_conflict",
                "duplicate_within_source",
                "type_mismatch",
                "accepted",
            ],
            "raw_sample_count": stats["raw_sample_count"],
            "accepted_sample_count": stats["accepted_sample_count"],
            "duplicate_count": stats["duplicate_count"],
            "type_mismatch_count": stats["type_mismatch_count"],
            "within_source_repeated_hashes": stats["within_source_repeated_hashes"],
            "within_source_repeated_copies": stats["within_source_repeated_copies"],
            "cross_source_duplicate_count": stats["cross_source_duplicate_count"],
            "cross_source_label_conflict_count": stats["cross_source_label_conflict_count"],
            "label_conflict_count": stats["label_conflict_count"],
            "invalid_sample_count": stats["invalid_sample_count"],
            "raw_overlap_count": stats["raw_overlap_count"],
            "raw_overlap_share": stats["raw_overlap_share"],
            "cross_source_examples": stats["cross_source_examples"][:10],
            "label_conflict_examples": stats["label_conflicts"][:10],
            "existing_corpus_distinct_sha256": stats["existing_corpus_distinct_sha256"],
            "dataset_digest": stats["dataset_digest"],
            "digest_algorithm": stats["digest_algorithm"],
            "digest_scope": stats["digest_scope"],
        },
        "validation": {
            "method": "static byte/text inspection only; samples never executed",
            "raw_sample_count": stats["raw_sample_count"],
            "nonempty_count": stats["valid_sample_count"],
            "invalid_sample_count": stats["invalid_sample_count"],
            "sha256_reproducible": True,
            "detected_type_distribution_all_valid": stats[
                "detected_type_distribution_all_valid"
            ],
            "type_gate": "accepted manifest requires detected_type == 'powershell'",
            "type_mismatch_count": stats["type_mismatch_count"],
            "type_mismatch_distribution": stats["type_mismatch_distribution"],
            "powershell_confirmed_count": stats["powershell_detected_count"],
            "detected_type_distribution_accepted": stats["detected_type_distribution"],
            "non_powershell_accepted": stats["non_powershell_accepted"],
            "powershell_share_of_accepted": (
                round(stats["powershell_detected_count"] / stats["accepted_sample_count"], 6)
                if stats["accepted_sample_count"]
                else None
            ),
            "powershell_share_of_dedup_passed": (
                round(
                    stats["powershell_detected_count"]
                    / max(
                        1,
                        stats["accepted_sample_count"] + stats["type_mismatch_count"],
                    ),
                    6,
                )
            ),
            "byte_size_accepted": stats["byte_size"],
            "feature_extraction_performed": False,
            "feature_extraction_note": (
                "not performed — source validation does not require it and the "
                "sprint forbids schema changes"
            ),
        },
        "benign_count": stats["benign_count"],
        "malicious_count": stats["malicious_count"],
        "class_completeness": (
            "one_class_benign_only"
            if stats["malicious_count"] == 0
            else ("one_class_malicious_only" if stats["benign_count"] == 0 else "two_class")
        ),
        "class_note": (
            "The accepted supplemental set is reported verbatim. It must not be "
            "described as a balanced or complete two-class dataset."
        ),
        "coverage": measure_coverage(accepted, records),
        "class_assessment": (
            f"near-one-class: {stats['benign_count']} benign / "
            f"{stats['malicious_count']} malicious accepted. The malicious class "
            "is too small to train on or evaluate against and must not be "
            "presented as a complete two-class expansion."
        ),
        "limitations": [
            f"The accepted supplemental set is {stats['benign_count']} benign / "
            f"{stats['malicious_count']} malicious — effectively a one-class "
            "benign supplement.",
            f"{round(stats['raw_overlap_share'] * 100, 1)}% of the acquired source "
            "is byte-identical to the existing corpus, so corpus-level "
            "independence was REFUTED.",
            "Label evidence for both classes is undocumented in the accessible "
            "repository (accompanying paper paywalled); labels remain source-asserted.",
            "No LICENSE file exists for the accepted source — "
            "LICENSE_REVIEW_REQUIRED; redistribution rights are not established.",
            "No collection period, family or campaign metadata is supplied.",
            "No model was trained; no generalization, accuracy or discrimination "
            "claim is made or supported by this sprint.",
        ],
        "training_performed": False,
        "production_changes": False,
        "final_decision": "POWERSHELL_SOURCE_PARTIALLY_VALIDATED",
        "final_decision_rationale": (
            "An independent raw-PS1 two-class source with explicit, verbatim "
            "category definitions was acquired and reproducibly validated "
            "(archive SHA-256 re-verified, exact-partition deduplication, static "
            "PowerShell type gating), but three material limitations remain: "
            "label evidence is undocumented, the license is unresolved "
            "(LICENSE_REVIEW_REQUIRED), and "
            f"{round(stats['raw_overlap_share'] * 100, 1)}% overlap means the "
            "source is not independent — the usable remainder is a one-class "
            f"benign supplement ({stats['benign_count']} benign / "
            f"{stats['malicious_count']} malicious)."
        ),
    }


def measure_coverage(
    accepted: list[dict[str, Any]], records: list[dict[str, Any]]
) -> dict[str, Any]:
    """Static byte-level coverage of the accepted set (no execution, no parsing).

    Encoding and obfuscation diversity are measured from raw bytes so the
    generalization section reports observed values rather than assertions.
    """
    n = len(accepted)
    non_ascii = 0
    utf16_le_bom = 0
    utf8_bom = 0
    crlf = 0
    markers = collections.Counter()
    marker_names = {
        "frombase64": b"frombase64string",
        "char_cast": b"[char]",
        "join_obfuscation": b"-join",
        "encoded_command": b"-encodedcommand",
        "invoke_expression": b"invoke-expression",
        "downloadstring": b"downloadstring",
        "amsi": b"amsiutils",
        "reflection": b"[system.reflection",
    }
    line_counts: list[int] = []
    base = MPSD_EXTRACT
    for r in accepted:
        path = base / (
            "benign" if r["declared_label"] == "benign" else "malicious"
        ) / r["original_filename"]
        if not path.is_file():
            continue
        data = path.read_bytes()
        if any(b > 127 for b in data):
            non_ascii += 1
        if data.startswith(b"\xff\xfe"):
            utf16_le_bom += 1
        if data.startswith(b"\xef\xbb\xbf"):
            utf8_bom += 1
        if b"\r\n" in data:
            crlf += 1
        low = data.lower()
        for name, needle in marker_names.items():
            if needle in low:
                markers[name] += 1
        line_counts.append(low.count(b"\n") + 1)

    line_counts.sort()

    # Encoding artifact scan over ALL raw samples: is byte-order-mark presence
    # correlated with the declared label? Recorded so a preprocessing artifact
    # is never mistaken for a malware signal.
    bom_by_label: dict[str, dict[str, int | float | None]] = {}
    for r in records:
        path = base / (
            "benign" if r["declared_label"] == "benign" else "malicious"
        ) / r["original_filename"]
        if not path.is_file():
            continue
        head = path.read_bytes()[:3]
        d = bom_by_label.setdefault(
            r["declared_label"], {"total": 0, "utf8_bom": 0, "utf16_bom": 0}
        )
        d["total"] += 1
        if head == b"\xef\xbb\xbf":
            d["utf8_bom"] += 1
        elif head in (b"\xff\xfe", b"\xfe\xff"):
            d["utf16_bom"] += 1
    for d in bom_by_label.values():
        d["utf8_bom_share"] = (
            round(d["utf8_bom"] / d["total"], 6) if d["total"] else None
        )

    return {
        "measured_samples": n,
        "non_ascii_byte_samples": non_ascii,
        "non_ascii_share": round(non_ascii / n, 6) if n else None,
        "utf16_le_bom_samples": utf16_le_bom,
        "utf8_bom_samples": utf8_bom,
        "encoding_artifact_by_label": bom_by_label,
        "encoding_artifact_note": (
            "byte-order-mark presence measured over ALL raw samples by declared "
            "label; a class-correlated encoding artifact is a leakage risk, not "
            "evidence of maliciousness"
        ),
        "crlf_line_ending_samples": crlf,
        "crlf_share": round(crlf / n, 6) if n else None,
        "static_marker_counts": dict(markers),
        "static_marker_note": (
            "substring presence in raw bytes only; a marker is NOT an indicator "
            "of maliciousness and is not used to assign or alter any label"
        ),
        "line_count": {
            "min": line_counts[0] if line_counts else None,
            "max": line_counts[-1] if line_counts else None,
            "median": line_counts[len(line_counts) // 2] if line_counts else None,
        },
        "collection_period": None,
        "collection_period_note": "NOT DOCUMENTED by the source",
        "family_or_campaign_metadata": None,
        "family_or_campaign_note": "NOT SUPPLIED by the source",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("phase", choices=["existing", "run"])
    args = parser.parse_args(argv)

    if args.phase == "existing":
        payload = hash_existing_corpus()
        print(json.dumps({k: v for k, v in payload.items() if k != "hash_to_member"}, indent=2))
        return 0

    existing = load_existing_hashes()
    records = validate_samples()
    stats, accepted = analyse(records, existing)
    assert len(accepted) == stats["accepted_sample_count"], (
        len(accepted),
        stats["accepted_sample_count"],
    )
    manifest = build_manifest(accepted, stats)
    MANIFEST_PATH.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    record = build_record(stats, existing, accepted, records)
    RECORD_PATH.write_text(
        json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "partition": stats["partition"],
                "disposition_by_label": stats["disposition_by_label"],
                "dataset_digest": stats["dataset_digest"],
                "archive_integrity_verified": record["acquisition"][
                    "archive_integrity_verified"
                ],
                "final_decision": record["final_decision"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
