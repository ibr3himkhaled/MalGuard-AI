"""CIC-Trap4Phish 2025: bounded static feature extraction (Phase 5).

    python -m scripts.ml.cic_trap4phish_extract

Reads the audit manifest and extracts features for every validated sample:

  * Word (.doc/.docx), Excel (.xls/.xlsx), PDF, HTML all go through the
    EXISTING production extractor
    ``malguard.ml.document_malware_features.extract_document_malware_features``
    (schema ``document_malware_0.1.0``, 88 measured keys + the trainer-encoded
    ``document_type_code``). No duplicate implementation is created for these
    formats.
  * Every sample is read once as untrusted bytes. Nothing is rendered, opened,
    executed, or evaluated; no network access. Bounded by design: the extractor
    itself refuses oversized windows and emits finite floats (0.0 for
    undecodable inputs); this script additionally skips the read for any file
    above MAX_READ_BYTES and records it as ``skipped_oversized``.

Outputs (under ``experiments/cic_trap4phish_2025/``):
  features/document_malware_features.npz   sha256 -> 88-float vector matrix
  features/feature_rows.csv                sha256, label, format, subtype, extraction status
  features/feature_extraction_report.json  counts, timings, failure accounting
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
_EXPERIMENT = REPO_ROOT / "experiments" / "cic_trap4phish_2025"
if str(_EXPERIMENT) not in sys.path:
    sys.path.insert(0, str(_EXPERIMENT))

from malguard.ml.document_malware_features import (  # noqa: E402
    extract_document_malware_features,
)
from malguard.ml.document_malware_schema import (  # noqa: E402
    MEASURED_FEATURE_NAMES,
)
from repro.html_static_features import (  # noqa: E402
    FEATURE_NAMES as HTML_FEATURE_NAMES,
    extract_html_static_features,
)

DATASET_ROOT = Path(r"I:\dataset CIC_Trap4Phish_2025_Dataset\Source Files")
MANIFEST_CSV = REPO_ROOT / "experiments" / "cic_trap4phish_2025" / "manifest" / "dataset_manifest.csv"
OUT_DIR = REPO_ROOT / "experiments" / "cic_trap4phish_2025" / "features"
VECTORS_NPZ = OUT_DIR / "document_malware_features.npz"
HTML_VECTORS_NPZ = OUT_DIR / "html_static_features.npz"
ROWS_CSV = OUT_DIR / "feature_rows.csv"
REPORT_JSON = OUT_DIR / "feature_extraction_report.json"

#: Extraction schema id this run pins (from the schema module itself).
MAX_READ_BYTES = 64 * 1024 * 1024  # refuse to buffer pathological samples

#: Column order of the written matrix. It must be the contract's order, never a
#: set order: a model consumes the matrix positionally, so ``list(REQUIRED_KEYS)``
#: (a frozenset) silently permuted every column and trained
#: ``legacy_office_lightgbm_unified_candidate v1.0.0`` on the wrong feature at
#: every index. The order is persisted in the npz so consumers can verify it.
FEATURE_ORDER: tuple[str, ...] = tuple(MEASURED_FEATURE_NAMES)

SUBTYPE_BY_EXT = {
    ".doc": "doc", ".docx": "docx", ".docm": "docx",
    ".xls": "xls", ".xlsx": "xlsx", ".xlsm": "xlsx",
    ".pdf": "pdf", ".html": "html", ".htm": "html",
}


def feature_vector(feats: dict[str, float]) -> np.ndarray:
    """One extractor output as a row in ``FEATURE_ORDER`` (the contract order)."""
    return np.array([feats[k] for k in FEATURE_ORDER], dtype=np.float64)


def main() -> int:
    started = datetime.now(timezone.utc)
    with MANIFEST_CSV.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    print("manifest rows:", len(rows))

    vectors: dict[str, np.ndarray] = {}
    html_vectors: dict[str, np.ndarray] = {}
    out_rows: list[dict] = []
    status_counter = Counter()
    format_counter = Counter()
    error_samples: list[dict] = []
    zero_vector_samples: list[str] = []
    t_extract = 0.0

    # Contract order; document_type_code is trainer-encoded.
    feature_names = list(FEATURE_ORDER)
    for i, row in enumerate(rows):
        sha = row["sha256"]
        status = row["validation_status"]
        ext = row["extension"]
        subtype = SUBTYPE_BY_EXT.get(ext)
        if status not in ("ok", "extension_mismatch") or subtype is None:
            status_counter["not_extracted_" + status] += 1
            out_rows.append({
                "sha256": sha, "label": row["label"], "format": row["format_folder"],
                "subtype": subtype or "", "extraction_status": "skipped_" + status,
            })
            continue
        path = DATASET_ROOT / row["relative_path"]
        if path.stat().st_size > MAX_READ_BYTES:
            status_counter["skipped_oversized"] += 1
            out_rows.append({
                "sha256": sha, "label": row["label"], "format": row["format_folder"],
                "subtype": subtype, "extraction_status": "skipped_oversized",
            })
            continue
        try:
            t0 = time.perf_counter()
            raw = path.read_bytes()
            feats = extract_document_malware_features(raw)
            t_extract += time.perf_counter() - t0
            vec = feature_vector(feats)
            if not np.isfinite(vec).all():
                raise ValueError("non-finite feature value")
            vectors[sha] = vec
            status_counter["ok"] += 1
            format_counter[(row["format_folder"], row["label"], subtype)] += 1
            if not vec.any():
                zero_vector_samples.append(sha)
            if subtype == "html":
                try:
                    hfeats = extract_html_static_features(raw)
                    hvec = np.array([hfeats[k] for k in HTML_FEATURE_NAMES], dtype=np.float64)
                    if not np.isfinite(hvec).all():
                        raise ValueError("non-finite html feature value")
                    html_vectors[sha] = hvec
                except Exception as exc:  # noqa: BLE001
                    error_samples.append({"sha256": sha, "relative_path": row["relative_path"], "error": "html: " + repr(exc)[:200]})
            out_rows.append({
                "sha256": sha, "label": row["label"], "format": row["format_folder"],
                "subtype": subtype, "extraction_status": "ok",
            })
        except Exception as exc:  # noqa: BLE001 - per-sample isolation
            status_counter["extraction_error"] += 1
            error_samples.append({"sha256": sha, "relative_path": row["relative_path"], "error": repr(exc)[:200]})
            out_rows.append({
                "sha256": sha, "label": row["label"], "format": row["format_folder"],
                "subtype": subtype, "extraction_status": "extraction_error",
            })
        if (i + 1) % 5000 == 0:
            print(f"  {i + 1}/{len(rows)} processed, ok={status_counter['ok']}", flush=True)

    keys = list(vectors.keys())
    matrix = np.stack([vectors[k] for k in keys]) if keys else np.zeros((0, len(feature_names)))
    np.savez_compressed(
        VECTORS_NPZ,
        sha256=np.array(keys),
        X=matrix,
        feature_names=np.asarray(feature_names),
    )
    html_keys = list(html_vectors.keys())
    html_matrix = np.stack([html_vectors[k] for k in html_keys]) if html_keys else np.zeros((0, len(HTML_FEATURE_NAMES)))
    np.savez_compressed(HTML_VECTORS_NPZ, sha256=np.array(html_keys), X=html_matrix)

    ROWS_CSV.parent.mkdir(parents=True, exist_ok=True)
    with ROWS_CSV.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["sha256", "label", "format", "subtype", "extraction_status"])
        writer.writeheader()
        writer.writerows(out_rows)

    report = {
        "started_utc": started.isoformat(),
        "finished_utc": datetime.now(timezone.utc).isoformat(),
        "schema_id_module": "malguard.ml.document_malware_schema (SCHEMA_VERSION at run time)",
        "extractor": "malguard.ml.document_malware_features.extract_document_malware_features",
        "feature_names_sha256": hashlib.sha256(json.dumps(feature_names).encode()).hexdigest(),
        "n_features": len(feature_names),
        "manifest_rows": len(rows),
        "document_malware_vectors_written": len(keys),
        "html_vectors_written": len(html_keys),
        "html_feature_count": len(HTML_FEATURE_NAMES),
        "html_extractor": "experiments.cic_trap4phish_2025.repro.html_static_features v0.1.0",
        "status_counts": dict(status_counter),
        "format_label_subtype_counts": {f"{a}|{b}|{c}": n for (a, b, c), n in sorted(format_counter.items())},
        "extract_time_seconds": round(t_extract, 1),
        "extraction_errors": error_samples[:100],
        "extraction_error_count": len(error_samples),
        "zero_vector_count": len(zero_vector_samples),
        "zero_vector_examples": zero_vector_samples[:25],
        "max_read_bytes": MAX_READ_BYTES,
        "safety": "bytes-only static extraction; nothing executed, rendered, or evaluated; no network access",
    }
    REPORT_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("document_malware_vectors_written", "html_vectors_written", "status_counts", "extract_time_seconds", "extraction_error_count", "zero_vector_count")}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
