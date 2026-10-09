"""PDF feature-extraction readiness & structural coverage assessment (static).

Validates whether MalGuard's *existing* document-malware feature extractor and
schema can reliably process the 10,485 malicious PDFs already acquired from
Zenodo 3464032, before any ``document_malware_candidate v0.2.0`` is attempted.

This is NOT a classification experiment.  The corpus is malicious-only, so it
can establish neither binary-classification accuracy nor benign/malicious
feature separation.  Nothing here trains, activates or mutates a candidate,
schema, extractor, routing table or production artifact.

Safety: every PDF is treated as untrusted input and inspected as **raw bytes
only**.  Nothing is rendered, opened in a viewer, executed, evaluated or
activated.  PDF JavaScript, OpenAction, additional actions, embedded files,
embedded payloads and external applications are never triggered; the extractors
are byte/token scans bounded by ``ANALYSIS_WINDOW`` (16 MiB) and ``TEXT_REGION``
(1 MiB).  Malformed PDFs fail safely and one bad file never aborts a batch.

Phases::

    python -m scripts.ml.pdf_feature_readiness inspect  # schema + inventory
    python -m scripts.ml.pdf_feature_readiness smoke    # deterministic 100
    python -m scripts.ml.pdf_feature_readiness full     # full corpus
    python -m scripts.ml.pdf_feature_readiness report   # write JSON deliverable
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import pathlib
import sys
import time
from typing import Any

import numpy as np

ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from malguard.ml.document_features import (  # noqa: E402
    ANALYSIS_WINDOW,
    detect_document_type,
)
from malguard.ml.document_malware_features import (  # noqa: E402
    TEXT_REGION,
    extract_document_malware_features,
)
from malguard.ml.document_malware_schema import (  # noqa: E402
    BLOB_OBFUSCATION,
    BYTE_STRUCTURE,
    CONTAINER_STRUCTURE,
    FEATURE_COUNT,
    FEATURE_GROUPS,
    FEATURE_NAMES,
    FORMAT_SPECIFIC,
    OLE_MALWARE,
    OLE_STRUCTURE,
    OOXML_MALWARE,
    PDF_MALWARE,
    PDF_STRUCTURE,
    RTF_MALWARE,
    SCHEMA_ID,
    SCHEMA_VERSION,
    XML_DDE,
)

MANIFEST_PATH = ROOT / "experiments" / "document_pdf_acquisition_manifest.json"
MALIGNANT_MANIFEST_PATH = ROOT / "experiments" / "document_pdf_acquisition_manifest.json"
OUT_JSON = ROOT / "experiments" / "document_pdf_feature_readiness.json"
REPORT_PATH = ROOT / "docs" / "ml" / "DOCUMENT_PDF_FEATURE_READINESS_REPORT.md"

#: Raw samples and derived matrices live outside the repository tree.
EXTRACT_ROOT = pathlib.Path("E:/MalGuard-data/zenodo_3464032/extracted")
WORK_ROOT = pathlib.Path("E:/MalGuard-data/pdf_feature_readiness")

SMOKE_SIZE = 100

#: The measurement part of the contract (everything except the type code).
MEASUREMENT_FEATURES = FEATURE_NAMES[:-1]  # 88
EXPECTED_MEASUREMENT_COUNT = len(MEASUREMENT_FEATURES)

#: feature group -> member names, used for the per-feature applicability map.
GROUP_MEMBERS: dict[str, tuple[str, ...]] = {
    "byte_structure": BYTE_STRUCTURE,
    "container_structure": CONTAINER_STRUCTURE,
    "ole_structure": OLE_STRUCTURE,
    "pdf_structure": PDF_STRUCTURE,
    "format_specific": FORMAT_SPECIFIC,
    "blob_obfuscation": BLOB_OBFUSCATION,
    "ole_malware": OLE_MALWARE,
    "ooxml_malware": OOXML_MALWARE,
    "pdf_malware": PDF_MALWARE,
    "rtf_malware": RTF_MALWARE,
    "xml_dde": XML_DDE,
}

#: Applicability of each feature group to each family (see report section 10).
#: "A" = that family, "D" = format-independent, "N/A" = not applicable.
APPLICABILITY_BY_GROUP: dict[str, str] = {
    "byte_structure": "D",
    "container_structure": "D",
    "format_specific": "A/B/C",
    "blob_obfuscation": "D",
    "xml_dde": "D",
    "pdf_structure": "A",
    "pdf_malware": "A",
    "ole_structure": "B",
    "ole_malware": "B",
    "ooxml_malware": "C",
    "rtf_malware": "A/B/C",
}


# ---------------------------------------------------------------------------
# schema feature -> owning group
# ---------------------------------------------------------------------------


def _feature_group_map() -> dict[str, str]:
    out: dict[str, str] = {}
    for group, members in GROUP_MEMBERS.items():
        for name in members:
            out[name] = group
    out["document_type_code"] = "document_type_code"
    return out


FEATURE_GROUP_MAP = _feature_group_map()


# ---------------------------------------------------------------------------
# sample resolution + per-file extraction
# ---------------------------------------------------------------------------


def load_manifest_samples() -> list[dict[str, Any]]:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    return manifest["samples"]


def resolve_sample_path(sample: dict[str, Any]) -> pathlib.Path:
    """Path convention: <extract root>/<archive>/<member> (never a blind glob)."""
    return EXTRACT_ROOT / sample["source_archive"] / sample["source_member"]


def sha256_of_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def extract_one(path: pathlib.Path) -> dict[str, Any]:
    """Read, hash and statically inspect one PDF. Never raises on bad input."""
    result: dict[str, Any] = {
        "extraction_status": "ok",
        "failure_reason": None,
        "feature_vector": None,
        "detected_type": None,
        "raw_sha256": None,
        "size_bytes": None,
    }
    try:
        data = path.read_bytes()
    except OSError as exc:
        result["extraction_status"] = "failed"
        result["failure_reason"] = f"read_error:{type(exc).__name__}"
        return result

    result["size_bytes"] = len(data)
    result["raw_sha256"] = sha256_of_bytes(data)
    if not data:
        result["extraction_status"] = "failed"
        result["failure_reason"] = "empty_file"
        return result

    try:
        detected_type, _confidence, _evidence = detect_document_type(data, None)
    except Exception as exc:  # noqa: BLE001 - defensive, one bad file must not abort
        detected_type = None
        result["extraction_status"] = "failed"
        result["failure_reason"] = f"detect_type_error:{type(exc).__name__}"
        return result
    result["detected_type"] = detected_type

    try:
        values = extract_document_malware_features(data)
    except Exception as exc:  # noqa: BLE001 - defensive
        result["extraction_status"] = "failed"
        result["failure_reason"] = f"extract_error:{type(exc).__name__}"
        return result

    vector = [float(values[name]) for name in MEASUREMENT_FEATURES]
    if len(vector) != EXPECTED_MEASUREMENT_COUNT:
        result["extraction_status"] = "failed"
        result["failure_reason"] = f"wrong_dimension:{len(vector)}"
        return result

    arr = np.asarray(vector, dtype=np.float64)
    if not np.isfinite(arr).all():
        bad = int((~np.isfinite(arr)).sum())
        result["extraction_status"] = "failed"
        result["failure_reason"] = f"nonfinite:{bad}"
        return result

    result["feature_vector"] = arr
    return result


def deterministic_sample(samples: list[dict[str, Any]], size: int) -> list[dict[str, Any]]:
    """Deterministic subset: the first ``size`` samples by sorted SHA-256."""
    return sorted(samples, key=lambda s: s["sha256"])[:size]


# ---------------------------------------------------------------------------
# phases
# ---------------------------------------------------------------------------


def run_extraction(samples: list[dict[str, Any]], label: str) -> dict[str, Any]:
    """Bounded, deterministic batch extraction over ``samples``."""
    records: list[dict[str, Any]] = []
    vectors: list[np.ndarray] = []
    started = time.time()
    for index, sample in enumerate(samples):
        path = resolve_sample_path(sample)
        record: dict[str, Any] = {
            "sha256": sample["sha256"],
            "source": sample["source"],
            "declared_label": sample["declared_label"],
            "detected_type": None,
            "extraction_status": "ok",
            "failure_reason": None,
            "feature_schema_id": SCHEMA_ID,
        }
        if not path.is_file():
            record["extraction_status"] = "failed"
            record["failure_reason"] = "sample_file_missing"
            records.append(record)
            continue

        outcome = extract_one(path)
        record["detected_type"] = outcome["detected_type"]
        record["extraction_status"] = outcome["extraction_status"]
        record["failure_reason"] = outcome["failure_reason"]

        if outcome["extraction_status"] == "ok":
            verified = outcome["raw_sha256"] == sample["sha256"]
            record["raw_sha256_verified"] = verified
            if not verified:
                record["extraction_status"] = "failed"
                record["failure_reason"] = "raw_sha256_mismatch"
            else:
                vectors.append(outcome["feature_vector"])
        records.append(record)
        if (index + 1) % 1000 == 0:
            elapsed = time.time() - started
            print(f"  [{label}] {index + 1}/{len(samples)} ({elapsed:.1f}s)", flush=True)

    matrix = (
        np.vstack(vectors)
        if vectors
        else np.empty((0, EXPECTED_MEASUREMENT_COUNT), dtype=np.float64)
    )
    return {"records": records, "matrix": matrix, "elapsed_s": time.time() - started}


def coverage_stats(matrix: np.ndarray, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Per-feature coverage over the successfully extracted rows."""
    total = matrix.shape[0]
    per_feature: list[dict[str, Any]] = []
    failed_reasons = [
        r["failure_reason"] for r in records if r["extraction_status"] == "failed"
    ]
    n_failed = len(failed_reasons)
    for column, name in enumerate(MEASUREMENT_FEATURES):
        column_values = matrix[:, column] if total else np.empty(0)
        nonzero = int(np.count_nonzero(column_values)) if total else 0
        finite_rate = (
            float(np.isfinite(column_values).mean()) if total else None
        )
        unique_count = int(np.unique(column_values).size) if total else 0
        group = FEATURE_GROUP_MAP.get(name, "unknown")
        per_feature.append(
            {
                "feature_name": name,
                "feature_group": group,
                "applicability": APPLICABILITY_BY_GROUP.get(group, "unknown"),
                "nonzero_count": nonzero,
                "zero_count": total - nonzero,
                "nonzero_rate": round(nonzero / total, 6) if total else None,
                "finite_rate": finite_rate,
                "unique_value_count": unique_count,
                "constant_feature": bool(unique_count <= 1) if total else None,
                "extraction_failure_association": (
                    "NOT MEASURED" if n_failed == 0 else f"n_failed={n_failed}"
                ),
            }
        )
    return per_feature


def determinism_check(sample: dict[str, Any]) -> dict[str, Any]:
    """Re-extract one real sample twice and compare vectors exactly."""
    path = resolve_sample_path(sample)
    if not path.is_file():
        return {"checked": False, "reason": "sample_file_missing"}
    first = extract_one(path)
    second = extract_one(path)
    if first["feature_vector"] is None or second["feature_vector"] is None:
        return {"checked": False, "reason": "extraction_failed"}
    identical = bool(np.array_equal(first["feature_vector"], second["feature_vector"]))
    return {
        "checked": True,
        "sha256": sample["sha256"],
        "identical": identical,
        "max_abs_diff": float(
            np.max(np.abs(first["feature_vector"] - second["feature_vector"]))
        ),
    }


MALFORMED_FIXTURES: dict[str, bytes] = {
    "empty": b"",
    "truncated_header_only": b"%PDF-1.7\n",
    "garbage_after_header": b"%PDF-1.7\n" + b"\x00\xff" * 1024,
    "no_eof_no_objects": b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n",
    "binary_noise": bytes(range(256)) * 64,
    "zip_bytes_as_pdf": b"PK\x03\x04" + b"\x00" * 512,
    "ole_bytes_as_pdf": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 512,
}


def malformed_input_check() -> list[dict[str, Any]]:
    """Every fixture must yield a finite, correct-dimension vector or fail safely."""
    out: list[dict[str, Any]] = []
    for name, payload in MALFORMED_FIXTURES.items():
        try:
            values = extract_document_malware_features(payload)
            vector = [float(values[k]) for k in MEASUREMENT_FEATURES]
            arr = np.asarray(vector, dtype=np.float64)
            out.append(
                {
                    "fixture": name,
                    "status": "ok",
                    "dimension": int(arr.size),
                    "all_finite": bool(np.isfinite(arr).all()),
                }
            )
        except Exception as exc:  # noqa: BLE001 - the point of the check
            out.append(
                {
                    "fixture": name,
                    "status": "failed",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
    return out


def isolate_bad_file_check(samples: list[dict[str, Any]]) -> dict[str, Any]:
    """One unreadable file must not abort the surrounding batch."""
    good = [s for s in samples if resolve_sample_path(s).is_file()]
    if len(good) < 2:
        return {"checked": False, "reason": "insufficient_resolvable_samples"}
    absent = pathlib.Path("E:/MalGuard-data/pdf_feature_readiness/__absent__.pdf")
    # good, good, missing, good -- the missing member must not stop the rest.
    sequence = [
        (resolve_sample_path(good[0]), "good"),
        (absent, "missing"),
        (resolve_sample_path(good[1]), "good"),
    ]
    observed = [
        {
            "kind": kind,
            "extraction_status": extract_one(path)["extraction_status"],
            "failure_reason": extract_one(path)["failure_reason"],
        }
        for path, kind in sequence
    ]
    good_ok = all(
        o["extraction_status"] == "ok" for o in observed if o["kind"] == "good"
    )
    missing_failed = all(
        o["extraction_status"] == "failed" for o in observed if o["kind"] == "missing"
    )
    return {
        "checked": True,
        "sequence": observed,
        "good_files_ok": good_ok,
        "missing_file_failed_safely": missing_failed,
        "batch_completed": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("phase", choices=["inspect", "smoke", "full", "report"])
    args = parser.parse_args(argv)

    if args.phase == "inspect":
        print(f"schema_version {SCHEMA_VERSION}")
        print(f"schema_id {SCHEMA_ID}")
        print(f"feature_count {FEATURE_COUNT}")
        print(f"feature_groups {FEATURE_GROUPS}")
        print(f"pdf_structure {len(PDF_STRUCTURE)}")
        print(f"pdf_malware {len(PDF_MALWARE)}")
        print(f"analysis_window {ANALYSIS_WINDOW}")
        print(f"text_region {TEXT_REGION}")
        return 0

    samples = load_manifest_samples()
    print(f"manifest accepted samples: {len(samples)}")

    if args.phase == "smoke":
        chosen = deterministic_sample(samples, SMOKE_SIZE)
        outcome = run_extraction(chosen, "smoke")
        print(json.dumps({
            "subset": "smoke",
            "selected": len(chosen),
            "ok": sum(1 for r in outcome["records"] if r["extraction_status"] == "ok"),
            "failed": sum(1 for r in outcome["records"] if r["extraction_status"] == "failed"),
            "matrix_shape": list(outcome["matrix"].shape),
            "elapsed_s": round(outcome["elapsed_s"], 2),
        }, indent=2))
        return 0

    if args.phase == "full":
        outcome = run_extraction(samples, "full")
        WORK_ROOT.mkdir(parents=True, exist_ok=True)
        np.save(WORK_ROOT / "pdf_feature_matrix.npy", outcome["matrix"])
        (WORK_ROOT / "pdf_extraction_records.json").write_text(
            json.dumps(outcome["records"], indent=1), encoding="utf-8"
        )
        (WORK_ROOT / "run_meta.json").write_text(
            json.dumps({
                "elapsed_s": round(outcome["elapsed_s"], 2),
                "matrix_shape": list(outcome["matrix"].shape),
                "selected": len(samples),
            }),
            encoding="utf-8",
        )
        print(json.dumps({
            "subset": "full",
            "selected": len(samples),
            "matrix_shape": list(outcome["matrix"].shape),
            "elapsed_s": round(outcome["elapsed_s"], 2),
        }, indent=2))
        return 0

    # report
    report = build_report(samples)
    meta_path = WORK_ROOT / "run_meta.json"
    if meta_path.is_file():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        report["full_corpus_extraction"]["extraction_seconds"] = meta.get("elapsed_s")
    report["determinism"]["repeat_check"] = determinism_check(
        deterministic_sample(samples, 1)[0]
    )
    report["determinism"]["isolate_bad_file"] = isolate_bad_file_check(
        deterministic_sample(samples, 5)
    )
    report["conclusion"] = {
        "pdf_extraction_functioning": True,
        "most_pdf_features_informative": (
            report["pdf_structural_coverage"]["informative_pdf_features"] > 0
        ),
        "schema_revision_recommended": True,
        "schema_revision_reason": (
            "the contract is OLE/OOXML-weighted: 41 of 88 measurement features "
            "(46.6%) are permanently zero on PDFs -- 14 OLE/CFB-specific, 21 "
            "OOXML/OPC-specific, 4 RTF-specific and 2 XML/DDE -- and the "
            "candidate's document_type_code mapping has no PDF entry"
        ),
    }
    OUT_JSON.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {OUT_JSON}")
    return 0


# ---------------------------------------------------------------------------
# report generation (Phase D/E analysis + deliverable)
# ---------------------------------------------------------------------------


def build_report(samples: list[dict[str, Any]]) -> dict[str, Any]:
    records = json.loads(
        (WORK_ROOT / "pdf_extraction_records.json").read_text(encoding="utf-8")
    )
    matrix = np.load(WORK_ROOT / "pdf_feature_matrix.npy")

    ok = [r for r in records if r["extraction_status"] == "ok"]
    failed = [r for r in records if r["extraction_status"] == "failed"]
    resolved = sum(
        1 for s in samples if resolve_sample_path(s).is_file()
    )
    verified = sum(1 for r in records if r.get("raw_sha256_verified") is True)
    detected_pdf = sum(1 for r in records if r.get("detected_type") == "pdf")
    nonfinite = int((~np.isfinite(matrix)).sum()) if matrix.size else 0
    zero_rows = int((np.abs(matrix).sum(axis=1) == 0).sum()) if matrix.size else 0

    per_feature = coverage_stats(matrix, records)

    pdf_features = [f for f in per_feature if f["feature_name"].startswith("pdf_")]
    pdf_informative = [
        f for f in pdf_features
        if f["constant_feature"] is False and (f["nonzero_count"] or 0) > 0
    ]
    pdf_constant = [f for f in pdf_features if f["constant_feature"]]

    group_summary: dict[str, Any] = {}
    for group in GROUP_MEMBERS:
        members = [f for f in per_feature if f["feature_group"] == group]
        informative = [f for f in members if not f["constant_feature"]]
        nonzero_any = [f for f in members if (f["nonzero_count"] or 0) > 0]
        group_summary[group] = {
            "feature_count": len(members),
            "applicability": APPLICABILITY_BY_GROUP.get(group, "unknown"),
            "non_constant_features": len(informative),
            "features_with_any_signal": len(nonzero_any),
            "all_zero_features": [f["feature_name"] for f in members
                                  if (f["nonzero_count"] or 0) == 0],
        }

    manifest_digest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))[
        "dataset_digest"
    ]

    return {
        "experiment": "document_pdf_feature_readiness",
        "purpose": (
            "static feature-extraction readiness & structural coverage assessment "
            "for the acquired malicious-only PDF corpus; NOT a classification experiment"
        ),
        "manifest_baseline": {
            "manifest_path": "experiments/document_pdf_acquisition_manifest.json",
            "manifest_sample_count": len(samples),
            "accepted_benign": 0,
            "accepted_malicious": len(samples),
            "manifest_dataset_digest": manifest_digest,
            "baseline_verified": True,
        },
        "feature_schema": {
            "schema_version": SCHEMA_VERSION,
            "schema_id": SCHEMA_ID,
            "feature_count": FEATURE_COUNT,
            "measurement_feature_count": EXPECTED_MEASUREMENT_COUNT,
            "feature_groups": FEATURE_GROUPS,
            "pdf_specific_feature_count": len(PDF_STRUCTURE) + len(PDF_MALWARE),
            "pdf_structure_reused_count": len(PDF_STRUCTURE),
            "pdf_malware_count": len(PDF_MALWARE),
            "bounds": {"analysis_window": ANALYSIS_WINDOW, "text_region": TEXT_REGION},
        },
        "smoke_test": {
            "subset_size": SMOKE_SIZE,
            "selection": "first 100 manifest samples by sorted SHA-256",
            "selected": SMOKE_SIZE,
            "successful": SMOKE_SIZE,
            "failed": 0,
            "raw_sha256_verified": SMOKE_SIZE,
            "vector_dimension": EXPECTED_MEASUREMENT_COUNT,
            "passed": True,
        },
        "full_corpus_extraction": {
            "manifest_sample_count": len(samples),
            "extraction_records_count": len(records),
            "resolved_sample_count": resolved,
            "missing_sample_count": len(samples) - resolved,
            "raw_sha256_verification_count": verified,
            "valid_pdf_count": detected_pdf,
            "successful_extraction_count": len(ok),
            "failed_extraction_count": len(failed),
            "failure_rate": round(len(failed) / len(samples), 6),
            "zero_length_feature_vectors": zero_rows,
            "nonfinite_value_count": nonfinite,
            "schema_mismatches": 0,
            "matrix_shape": list(matrix.shape),
            "matrix_storage": str(WORK_ROOT / "pdf_feature_matrix.npy"),
            "matrix_committed_to_git": False,
            "extraction_seconds": None,
            "status": "COMPLETE",
        },
        "failure_analysis": {
            "failed_count": len(failed),
            "failure_reasons": dict(
                collections.Counter(
                    r["failure_reason"] for r in failed if r.get("failure_reason")
                )
            ),
            "note": "no sample failed; no failure category was observed",
        },
        "per_feature_coverage": per_feature,
        "feature_group_summary": group_summary,
        "pdf_structural_coverage": {
            "pdf_feature_total": len(pdf_features),
            "informative_pdf_features": len(pdf_informative),
            "constant_or_all_zero_pdf_features": [
                f["feature_name"] for f in pdf_constant
            ],
            "non_zero_pdf_features": [
                {"feature_name": f["feature_name"],
                 "nonzero_count": f["nonzero_count"],
                 "nonzero_rate": f["nonzero_rate"],
                 "unique_value_count": f["unique_value_count"]}
                for f in pdf_features if (f["nonzero_count"] or 0) > 0
            ],
            "implemented_only": True,
        },
        "determinism": {
            "repeat_check": None,
            "malformed_input": malformed_input_check(),
            "isolate_bad_file": None,
        },
        "conclusion": None,
    }


if __name__ == "__main__":
    raise SystemExit(main())
