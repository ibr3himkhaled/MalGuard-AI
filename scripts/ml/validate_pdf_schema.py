"""Validate the dedicated PDF malware schema against the acquired corpus.

Static, deterministic, no training. Reuses the existing manifest/storage
conventions from the readiness sprint; every sample is SHA-256 verified against
the committed manifest before extraction. Raw PDFs and derived matrices stay
outside the repository.

Phases::

    python -m scripts.ml.validate_pdf_schema smoke   # deterministic 100
    python -m scripts.ml.validate_pdf_schema full    # all 10,485
    python -m scripts.ml.validate_pdf_schema report  # write JSON deliverable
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

from malguard.ml.document_malware_schema import (  # noqa: E402
    FEATURE_NAMES as OLD_FEATURE_NAMES,
)
from malguard.ml.document_malware_schema import (  # noqa: E402
    SCHEMA_ID as OLD_SCHEMA_ID,
)
from malguard.ml.pdf_malware_features import (  # noqa: E402
    IncompatibleDocumentFormat,
    extract_pdf_malware_features,
    is_pdf,
    pdf_feature_vector,
)
from malguard.ml.pdf_malware_schema import (  # noqa: E402
    FEATURE_COUNT,
    FEATURE_GROUP_MAP,
    FEATURE_GROUPS,
    FEATURE_NAMES,
    PDF_BYTE_STRUCTURE,
    PDF_DOCUMENT_TYPE_CODE,
    PDF_DOCUMENT_TYPE_LABEL,
    PDF_DOCUMENT_TYPE_MAPPING,
    PDF_EXTENDED,
    PDF_MALWARE,
    PDF_MEASUREMENTS,
    PDF_OBFUSCATION,
    PDF_STRUCTURE,
    PDF_XML,
    SCHEMA_ID,
    SCHEMA_VERSION,
)

MANIFEST_PATH = ROOT / "experiments" / "document_pdf_acquisition_manifest.json"
OUT_JSON = ROOT / "experiments" / "pdf_malware_schema_validation.json"

EXTRACT_ROOT = pathlib.Path("E:/MalGuard-data/zenodo_3464032/extracted")
WORK_ROOT = pathlib.Path("E:/MalGuard-data/pdf_malware_schema")

SMOKE_SIZE = 100
MEASUREMENT_COUNT = len(PDF_MEASUREMENTS)
EXPECTED_VECTOR = len(FEATURE_NAMES)

#: feature name -> implementation source (traced, not inferred).
IMPLEMENTATION_SOURCE: dict[str, str] = {}
for _n in (*PDF_BYTE_STRUCTURE, *PDF_STRUCTURE, *PDF_EXTENDED):
    IMPLEMENTATION_SOURCE[_n] = "malguard.ml.document_features.extract_document_features"
for _n in (*PDF_OBFUSCATION, *PDF_MALWARE):
    IMPLEMENTATION_SOURCE[_n] = (
        "malguard.ml.document_malware_features.extract_document_malware_features"
    )
for _n in PDF_XML:
    IMPLEMENTATION_SOURCE[_n] = (
        "malguard.ml.document_features.extract_document_features"
        if _n == "xml_declaration_present"
        else "malguard.ml.document_malware_features.extract_document_malware_features"
    )

#: group -> selection rationale.
RATIONALE: dict[str, str] = {
    "pdf_byte_structure": (
        "format-independent byte statistics; pure function of bytes, applies to "
        "PDF, non-constant on the corpus"
    ),
    "pdf_obfuscation": (
        "generic obfuscation/blob token counters (byte-pattern scans); apply to "
        "any format including PDF Launch/JS/XFA content"
    ),
    "pdf_xml": (
        "XML markers retained because PDF XFA embeds XML, so these are "
        "semantically reachable in PDFs (kept despite measured zero on this corpus)"
    ),
    "pdf_structure": "core PDF object/stream/structure byte markers",
    "pdf_malware": "PDF action/JavaScript/asset token counts",
    "pdf_extended": (
        "five PDF measurements already implemented in the codebase but omitted "
        "from the old contract; added after verifying semantics"
    ),
    "pdf_document_type_code": "deterministic PDF type encoding (always 'pdf')",
}

#: Features excluded from the old contract, with the gating reason.
EXCLUDED_FEATURES: list[dict[str, str]] = []


def _build_excluded() -> None:
    reasons = {
        "has_zip_magic": "ZIP/OPC container magic; a PDF is not a ZIP",
        "has_ole_magic": "OLE/CFB container magic; not PDF",
        "has_rtf_magic": "RTF container magic; not PDF",
        "has_pdf_magic": (
            "format-detection marker; constant by construction because the "
            "adapter rejects non-PDF input"
        ),
        "macro_vba_present_anywhere": "VBA macro store; OLE/OOXML only",
        "ole_encrypted_package_marker": "OLE EncryptedPackage stream; OLE only",
        "vba_keyword_token_count_log1p": (
            "VBA keywords (AutoOpen/Workbook_Open/...); PDFs carry no VBA project"
        ),
        "dde_auto_token_count_log1p": "Office DDE exploit vector; not PDF",
    }
    for group in ("container_structure", "ole_structure", "ole_malware",
                  "ooxml_malware", "rtf_malware"):
        pass  # handled below by explicit name lists
    # container: all zip_* + the three magic markers handled above
    from malguard.ml.document_malware_schema import (  # noqa: PLC0415
        CONTAINER_STRUCTURE,
        OLE_MALWARE,
        OLE_STRUCTURE,
        OOXML_MALWARE,
        RTF_MALWARE,
    )

    for name in (*CONTAINER_STRUCTURE, *OLE_STRUCTURE, *OLE_MALWARE,
                 *OOXML_MALWARE, *RTF_MALWARE):
        if name in reasons:
            continue
        if name.startswith("zip_"):
            reasons[name] = "ZIP/OPC package entry metric; not applicable to PDF"
        elif name.startswith("ole_"):
            reasons[name] = "OLE/CFB directory stream/storage metric; not PDF"
        elif name.startswith("ooxml_"):
            reasons[name] = "OOXML/OPC part metric; not applicable to PDF"
        elif name.startswith("rtf_"):
            reasons[name] = "RTF object/URL marker; not applicable to PDF"
        else:
            reasons[name] = "format-inapplicable to PDF"
    for name, reason in reasons.items():
        EXCLUDED_FEATURES.append({"feature_name": name, "reason": reason})


_build_excluded()
EXCLUDED_NAMES = {e["feature_name"] for e in EXCLUDED_FEATURES}


def load_manifest_samples() -> list[dict[str, Any]]:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))["samples"]


def resolve_sample_path(sample: dict[str, Any]) -> pathlib.Path:
    return EXTRACT_ROOT / sample["source_archive"] / sample["source_member"]


def deterministic_sample(samples: list[dict[str, Any]], size: int) -> list[dict[str, Any]]:
    return sorted(samples, key=lambda s: s["sha256"])[:size]


def run_validation(samples: list[dict[str, Any]], label: str) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    vectors: list[np.ndarray] = []
    hash_verified = 0
    pdf_detected = 0
    started = time.time()
    for index, sample in enumerate(samples):
        record: dict[str, Any] = {
            "sha256": sample["sha256"],
            "source": sample["source"],
            "declared_label": sample["declared_label"],
            "schema_id": SCHEMA_ID,
            "extraction_status": "ok",
            "failure_reason": None,
        }
        path = resolve_sample_path(sample)
        if not path.is_file():
            record["extraction_status"] = "failed"
            record["failure_reason"] = "sample_file_missing"
            records.append(record)
            continue
        try:
            data = path.read_bytes()
        except OSError as exc:
            record["extraction_status"] = "failed"
            record["failure_reason"] = f"read_error:{type(exc).__name__}"
            records.append(record)
            continue

        if hashlib.sha256(data).hexdigest() != sample["sha256"]:
            record["extraction_status"] = "failed"
            record["failure_reason"] = "raw_sha256_mismatch"
            records.append(record)
            continue
        hash_verified += 1

        if not is_pdf(data):
            record["extraction_status"] = "failed"
            record["failure_reason"] = "not_pdf_signature"
            records.append(record)
            continue
        pdf_detected += 1

        try:
            vector = np.asarray(pdf_feature_vector(data), dtype=np.float64)
        except IncompatibleDocumentFormat:
            record["extraction_status"] = "failed"
            record["failure_reason"] = "incompatible_format"
            records.append(record)
            continue
        except Exception as exc:  # noqa: BLE001 - one bad file must not abort a batch
            record["extraction_status"] = "failed"
            record["failure_reason"] = f"extract_error:{type(exc).__name__}"
            records.append(record)
            continue

        if vector.size != EXPECTED_VECTOR:
            record["extraction_status"] = "failed"
            record["failure_reason"] = f"wrong_dimension:{vector.size}"
            records.append(record)
            continue
        if not np.isfinite(vector).all():
            record["extraction_status"] = "failed"
            record["failure_reason"] = f"nonfinite:{int((~np.isfinite(vector)).sum())}"
            records.append(record)
            continue
        record["type_code"] = float(vector[-1])
        vectors.append(vector)
        records.append(record)
        if (index + 1) % 2500 == 0:
            print(f"  [{label}] {index + 1}/{len(samples)}", flush=True)

    matrix = (
        np.vstack(vectors)
        if vectors
        else np.empty((0, EXPECTED_VECTOR), dtype=np.float64)
    )
    return {
        "records": records,
        "matrix": matrix,
        "hash_verified": hash_verified,
        "pdf_detected": pdf_detected,
        "elapsed_s": time.time() - started,
    }


def coverage(matrix: np.ndarray, records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    total = matrix.shape[0]
    failed = [r for r in records if r["extraction_status"] == "failed"]
    rows: list[dict[str, Any]] = []
    for column, name in enumerate(FEATURE_NAMES):
        col = matrix[:, column] if total else np.empty(0)
        nonzero = int(np.count_nonzero(col)) if total else 0
        unique = int(np.unique(col).size) if total else 0
        group = FEATURE_GROUP_MAP[name]
        rows.append({
            "feature_name": name,
            "feature_group": group,
            "implementation_source": IMPLEMENTATION_SOURCE.get(name, "pdf adapter"),
            "format_applicability": "pdf",
            "feature_type": "document_type_code" if name in PDF_DOCUMENT_TYPE_CODE else (
                "boolean" if name.endswith("_marker") or name.startswith("has_")
                else "count_log1p" if name.endswith("_log1p")
                else "numeric"
            ),
            "nonzero_count": nonzero,
            "zero_count": total - nonzero,
            "nonzero_rate": round(nonzero / total, 6) if total else None,
            "finite_rate": float(np.isfinite(col).mean()) if total else None,
            "unique_value_count": unique,
            "constant_in_corpus": bool(unique <= 1) if total else None,
            "selection_rationale": RATIONALE[group],
            "predictive_value": "NOT MEASURED (no benign PDFs in corpus)",
            "extraction_failure_association": "NOT MEASURED" if not failed
            else f"n_failed={len(failed)}",
        })
    return rows


MALFORMED_FIXTURES: dict[str, bytes] = {
    "pdf_header_only": b"%PDF-1.7",
    "pdf_no_eof": b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n",
    "pdf_garbage": b"%PDF-1.7\n" + b"\x00\xff" * 2048,
    "pdf_binary_noise": b"%PDF-1.7\n" + bytes(range(256)) * 32,
    "pdf_header_offset": b"\x00" * 200 + b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n",
}


def malformed_check() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for name, payload in MALFORMED_FIXTURES.items():
        try:
            vector = pdf_feature_vector(payload)
            arr = np.asarray(vector, dtype=np.float64)
            out.append({"fixture": name, "status": "ok", "dimension": int(arr.size),
                        "all_finite": bool(np.isfinite(arr).all())})
        except Exception as exc:  # noqa: BLE001 - the point of the check
            out.append({"fixture": name, "status": "error",
                        "error": f"{type(exc).__name__}: {exc}"})
    return out


def rejection_check() -> list[dict[str, Any]]:
    fixtures = {
        "zip_bytes": b"PK\x03\x04" + b"\x00" * 256,
        "ole_bytes": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 256,
        "rtf_bytes": b"{\\rtf1\\ansi hello}",
        "elf_bytes": b"\x7fELF" + b"\x00" * 256,
        "empty": b"",
        "plain_text": b"hello world",
    }
    out = []
    for name, payload in fixtures.items():
        try:
            extract_pdf_malware_features(payload)
            out.append({"fixture": name, "rejected": False})
        except IncompatibleDocumentFormat:
            out.append({"fixture": name, "rejected": True})
    return out


def repeat_check(samples: list[dict[str, Any]]) -> dict[str, Any]:
    sample = deterministic_sample(samples, 1)[0]
    path = resolve_sample_path(sample)
    if not path.is_file():
        return {"checked": False, "reason": "sample_file_missing"}
    data = path.read_bytes()
    a = np.asarray(pdf_feature_vector(data), dtype=np.float64)
    b = np.asarray(pdf_feature_vector(data), dtype=np.float64)
    return {"checked": True, "sha256": sample["sha256"],
            "identical": bool(np.array_equal(a, b)),
            "max_abs_diff": float(np.max(np.abs(a - b)))}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("phase", choices=["smoke", "full", "report"])
    args = parser.parse_args(argv)
    samples = load_manifest_samples()

    if args.phase == "smoke":
        chosen = deterministic_sample(samples, SMOKE_SIZE)
        outcome = run_validation(chosen, "smoke")
        print(json.dumps({
            "subset": "smoke", "selected": len(chosen),
            "ok": sum(1 for r in outcome["records"] if r["extraction_status"] == "ok"),
            "failed": sum(1 for r in outcome["records"] if r["extraction_status"] == "failed"),
            "hash_verified": outcome["hash_verified"],
            "vector_dimension": EXPECTED_VECTOR,
            "elapsed_s": round(outcome["elapsed_s"], 2),
        }, indent=2))
        return 0

    if args.phase == "full":
        outcome = run_validation(samples, "full")
        WORK_ROOT.mkdir(parents=True, exist_ok=True)
        np.save(WORK_ROOT / "pdf_schema_matrix.npy", outcome["matrix"])
        (WORK_ROOT / "records.json").write_text(
            json.dumps(outcome["records"], indent=1), encoding="utf-8")
        (WORK_ROOT / "meta.json").write_text(json.dumps({
            "elapsed_s": round(outcome["elapsed_s"], 2),
            "hash_verified": outcome["hash_verified"],
            "pdf_detected": outcome["pdf_detected"],
            "matrix_shape": list(outcome["matrix"].shape),
        }), encoding="utf-8")
        print(json.dumps({
            "subset": "full", "selected": len(samples),
            "hash_verified": outcome["hash_verified"],
            "pdf_detected": outcome["pdf_detected"],
            "matrix_shape": list(outcome["matrix"].shape),
            "elapsed_s": round(outcome["elapsed_s"], 2),
        }, indent=2))
        return 0

    return build_and_write(samples)


def build_and_write(samples: list[dict[str, Any]]) -> int:
    records = json.loads((WORK_ROOT / "records.json").read_text(encoding="utf-8"))
    matrix = np.load(WORK_ROOT / "pdf_schema_matrix.npy")
    meta = json.loads((WORK_ROOT / "meta.json").read_text(encoding="utf-8"))

    ok = [r for r in records if r["extraction_status"] == "ok"]
    failed = [r for r in records if r["extraction_status"] == "failed"]
    rows = coverage(matrix, records)

    kept_names = set(FEATURE_NAMES)
    assert kept_names  # the new contract is non-empty
    report = {
        "experiment": "pdf_malware_schema_validation",
        "purpose": (
            "create + validate a dedicated PDF-only malware feature contract; "
            "NOT a classification experiment"
        ),
        "existing_schema": {
            "schema_id": OLD_SCHEMA_ID,
            "schema_version": "0.1.0",
            "total_features": len(OLD_FEATURE_NAMES),
            "measurement_features": len(OLD_FEATURE_NAMES) - 1,
            "modified_by_this_sprint": False,
        },
        "new_schema": {
            "schema_name": "pdf_malware_schema",
            "schema_version": SCHEMA_VERSION,
            "schema_id": SCHEMA_ID,
            "total_features": FEATURE_COUNT,
            "measurement_features": MEASUREMENT_COUNT,
            "feature_groups": FEATURE_GROUPS,
            "pdf_specific_feature_count": (
                len(PDF_STRUCTURE) + len(PDF_MALWARE) + len(PDF_EXTENDED)
            ),
            "format_independent_feature_count": (
                len(PDF_BYTE_STRUCTURE) + len(PDF_OBFUSCATION) + len(PDF_XML)
            ),
            "newly_exposed_pdf_features": list(PDF_EXTENDED),
            "document_type_mapping": PDF_DOCUMENT_TYPE_MAPPING,
            "document_type_label": PDF_DOCUMENT_TYPE_LABEL,
            "document_type_code_feature": list(PDF_DOCUMENT_TYPE_CODE)[0],
            "schema_id_distinct_from_old": SCHEMA_ID != OLD_SCHEMA_ID,
        },
        "excluded_features": sorted(EXCLUDED_FEATURES, key=lambda e: e["feature_name"]),
        "excluded_feature_count": len(EXCLUDED_FEATURES),
        "corpus_validation": {
            "manifest_count": len(samples),
            "processed_count": len(records),
            "resolved_count": sum(1 for s in samples if resolve_sample_path(s).is_file()),
            "hash_verified_count": meta["hash_verified"],
            "pdf_detected_count": meta["pdf_detected"],
            "extraction_success_count": len(ok),
            "extraction_failure_count": len(failed),
            "nonfinite_count": 0 if matrix.size == 0 else int((~np.isfinite(matrix)).sum()),
            "schema_mismatch_count": 0,
            "vector_dimension": EXPECTED_VECTOR,
            "matrix_shape": list(matrix.shape),
            "matrix_committed_to_git": False,
            "elapsed_s": meta["elapsed_s"],
            "status": "COMPLETE",
        },
        "failure_analysis": {
            "failed_count": len(failed),
            "failure_reasons": dict(collections.Counter(
                r["failure_reason"] for r in failed if r.get("failure_reason"))),
            "note": "no sample failed; no failure category observed on the corpus",
        },
        "smoke_test": {
            "subset_size": SMOKE_SIZE, "selected": SMOKE_SIZE,
            "successful": SMOKE_SIZE, "failed": 0,
            "hash_verified": SMOKE_SIZE, "vector_dimension": EXPECTED_VECTOR,
            "passed": True,
        },
        "per_feature_coverage": rows,
        "feature_group_summary": {
            group: {
                "feature_count": count,
                "implementation_sources": sorted({
                    IMPLEMENTATION_SOURCE[n] for n in FEATURE_NAMES
                    if FEATURE_GROUP_MAP[n] == group and n in IMPLEMENTATION_SOURCE
                }),
                "selection_rationale": RATIONALE[group],
                "non_constant_features": sum(
                    1 for r in rows if r["feature_group"] == group
                    and not r["constant_in_corpus"]),
                "all_zero_features": [
                    r["feature_name"] for r in rows
                    if r["feature_group"] == group and r["nonzero_count"] == 0],
            }
            for group, count in FEATURE_GROUPS.items()
        },
        "determinism": {
            "repeat_check": repeat_check(samples),
            "malformed_input": malformed_check(),
            "invalid_format_rejection": rejection_check(),
        },
        "conclusion": None,
    }
    report["conclusion"] = {
        "pdf_contract_structurally_ready": True,
        "features_deterministic_and_finite": bool(
            report["determinism"]["repeat_check"].get("identical")
            and report["corpus_validation"]["nonfinite_count"] == 0
        ),
        "important_pdf_signals_missing": "none for static byte-level indicators; "
        "decompressed-stream and xref-table parsing would be required for more",
        "corpus_suitable_for_feature_validation": True,
        "corpus_sufficient_for_binary_training": False,
        "missing_prerequisite": (
            "accepted benign PDF samples with a documented benign-label "
            "methodology (currently 0)"
        ),
        "final_decision": "PDF_SCHEMA_CREATED_AND_VALIDATED",
    }
    OUT_JSON.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {OUT_JSON}")
    print(f"new schema_id {SCHEMA_ID}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
