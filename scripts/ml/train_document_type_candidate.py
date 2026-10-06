"""Train the first document-type classification candidate (foundation sprint).

    python -m scripts.ml.train_document_type_candidate

The pipeline mirrors the script sprint's protocol, generalised to a 9-class
document-type problem:

    stage 0  pre-training gate: static-only extractor proof + tiny fixtures
    stage 1  bounded static feature extraction from the NapierOne archives
    stage 2  quality check and SHA-256 deduplication (before any split)
    stage 3  deterministic stratified 70/15/15 split (fixed seed)
    stage 4  fit 3 fixed configurations, select on VALIDATION macro F1
    stage 5  single read of the held-out TEST split
    stage 6  candidate artifact, sidecar, round-trip smoke check

Splits and the test read go through the same structural guards as the script
sprint: the test rows are only reachable by naming a purpose, every selection
decision is written to a ledger, and ``assert_test_untouched`` refuses a second
read.

Nothing is ever executed: the extractor is AST-checked before a corpus byte is
read, and ZIP members are opened in memory only (never extracted to a path).

The candidate is ``document_type_candidate`` v0.1.0, status
``experimental_candidate``, ``is_active: false``. Activation is disabled
explicitly and is not a parameter anywhere in this file.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import platform
import sys
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

import joblib
import numpy as np
from numpy.typing import NDArray
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    confusion_matrix,
    matthews_corrcoef,
    precision_recall_fscore_support,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.document_features import (  # noqa: E402
    detect_document_type,
    extract_document_features,
    feature_vector,
    sample_identity,
)
from malguard.ml.document_schema import (  # noqa: E402
    CLASS_CODE,
    DOCUMENT_TYPE_CLASSES,
    FEATURE_COUNT,
    FEATURE_NAMES,
    SCHEMA_ID,
    SCHEMA_VERSION,
)
from malguard.ml.provenance import sha256_file  # noqa: E402
from malguard.ml.training.experiment import (  # noqa: E402
    _feature_importance,
    model_payload_digest,
    wrote_production_model_dir,
)
from malguard.ml.training.selection import (  # noqa: E402
    SelectionLedger,
    SplitBundle,
    TestPurpose,
    assert_test_untouched,
)
from scripts.datasets.fetch_napierone_documents import (  # noqa: E402
    DATASET_NAME,
    DATASET_README,
    DEFAULT_DEST,
    SUBSETS,
)

SEED = 20261007
DATASET_LICENSE = (
    "Edinburgh Napier University License Agreement (MIT-style, permissive) with "
    "per-subset license and attribution requirements in each subset's "
    "accompanying description pdf; attribution required per the dataset README"
)
SPLIT_FRACTIONS = {"train": 0.70, "validation": 0.15, "test": 0.15}
RUN_NAME = "exp-010-document-model"
EXPERIMENT_ID = "document-type-classification-v0.1.0"
CANDIDATE_NAME = "document_type_candidate"
CANDIDATE_VERSION = "0.1.0"
CAPABILITY = "document_type_classification"
SELECTION_METRIC = "validation macro F1"
SELECTION_TIE_BREAK = "validation balanced accuracy, then multiclass MCC"
PREDICTION_RULE = "argmax over per-class probabilities"
DEFAULT_RECORD = REPO_ROOT / "experiments" / "document_type_classification.json"

CLASS_NAMES = DOCUMENT_TYPE_CLASSES
LABEL_SOURCE = (
    "the declared type of every member is the NapierOne archive it came from "
    "(subset-directory label), carried verbatim; no label was created, edited "
    "or inferred by this sprint, and content-based detection is recorded "
    "separately and compared against it"
)

#: The three fixed configurations. No grid, random or Bayesian search: each
#: config is fixed hyperparameters, one per family, using only validation for
#: early stopping and for selection.
CANDIDATES: tuple[dict[str, Any], ...] = (
    {
        "name": "xgboost_multiclass",
        "model_type": "xgboost",
        "role": "baseline",
        "rationale": (
            "conventional gradient boosting on the structural vector; the "
            "honest starting point every later configuration is compared against"
        ),
        "params": {
            "n_estimators": 300,
            "max_depth": 6,
            "learning_rate": 0.10,
            "min_child_weight": 1,
            "subsample": 0.9,
            "colsample_bytree": 0.9,
            "reg_lambda": 1.0,
            "tree_method": "hist",
        },
        "early_stopping_rounds": 50,
    },
    {
        "name": "lightgbm_multiclass",
        "model_type": "lightgbm",
        "role": "candidate",
        "rationale": (
            "leaf-wise growth from a different implementation, so a result "
            "shared with the XGBoost candidate is a property of the features "
            "and the data rather than of one library"
        ),
        "params": {
            "n_estimators": 300,
            "num_leaves": 31,
            "learning_rate": 0.10,
            "min_child_samples": 20,
            "subsample": 0.9,
            "colsample_bytree": 0.9,
            "reg_lambda": 1.0,
        },
        "early_stopping_rounds": 50,
    },
    {
        "name": "random_forest_multiclass",
        "model_type": "random_forest",
        "role": "candidate",
        "rationale": (
            "bagged trees, no boosting path at all; the deluxe-family "
            "cross-check whose success 'classifies by structure' and whose "
            "failure means a candidate family is being relied on that the "
            "features do not actually justify. Sized to stay a compact, "
            "auditable artifact while remaining a real forest: depth-capped, "
            "sqrt feature subsampling, 4-sample leaves."
        ),
        "params": {
            "n_estimators": 200,
            "max_depth": 14,
            "min_samples_leaf": 4,
            "max_features": "sqrt",
        },
        "early_stopping_rounds": None,
    },
)

#: Module names whose import would give the extractor a way to run something.
FORBIDDEN_MODULES = frozenset(
    {"subprocess", "os", "pty", "ctypes", "importlib", "shutil", "webbrowser", "runpy"}
)
#: Builtins that evaluate or compile. ``re.compile`` is an Attribute and is
#: deliberately not listed.
FORBIDDEN_CALLS = frozenset({"eval", "exec", "compile", "__import__", "breakpoint"})


def log(message: str) -> None:
    print(message, flush=True)


def repo_relative(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def synthetic_fixtures() -> dict[str, bytes]:
    """Tiny in-memory document fixtures. Bytes only, never written or run."""

    def zip_bytes(entries: Sequence[tuple[str, bytes]]) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
            for name, content in entries:
                zf.writestr(name, content)
        return buffer.getvalue()

    return {
        "minimal_pdf.pdf": (
            b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\nxref\n0 1\n"
            b"trailer\n<< /Root 1 0 R >>\n%%EOF"
        ),
        "minimal_ods.ods": zip_bytes(
            [
                ("mimetype", b"application/vnd.oasis.opendocument.spreadsheet"),
                ("content.xml", b"<office:document-content/>"),
            ]
        ),
        "minimal_docx.docx": zip_bytes(
            [
                (
                    "[Content_Types].xml",
                    b'<Types><Override PartName="/word/document.xml" '
                    b'ContentType="application/vnd.openxmlformats-officedocument.'
                    b'wordprocessingml.document.main+xml"/></Types>',
                ),
                ("word/document.xml", b"<w:document/>"),
            ]
        ),
        "minimal_ole_doc.doc": (
            b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
            + b"\x00" * 64
            + b"WordDocument"
            + b"\x00" * 128
        ),
        "minimal_rtf.rtf": b"{\\rtf1\\ansi hello world",
        "empty.docx": b"",
        "binary_blob.dat": b"\x00\x01\x02\xff\xfe binary garbage",
        "zip_without_markers.zip": zip_bytes(
            [("docProps/core.xml", b'<cp:coreProperties xmlns:cp="x"/>')]
        ),
    }


# --------------------------------------------------------------------------
# Stage 0 -- prove the extractor is static before using it on the corpus
# --------------------------------------------------------------------------


def assert_static_extractor() -> dict[str, Any]:
    """Parse the document extractor's AST and refuse it if it can execute anything.

    The sprint's security promise is that every document is read as untrusted
    bytes and never rendered, opened, evaluated or executed. A docstring is not
    evidence; parsing the module's own imports and calls turns the claim into
    something a reader can re-run instead of re-read.
    """
    path = REPO_ROOT / "malguard" / "ml" / "document_features.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))

    imported: set[str] = set()
    called: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                imported.add(node.module.split(".")[0])
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in FORBIDDEN_CALLS:
                called.append(func.id)
            elif (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id in FORBIDDEN_MODULES
            ):
                called.append(f"{func.value.id}.{func.attr}")

    bad_modules = sorted(imported & FORBIDDEN_MODULES)
    if bad_modules or called:
        raise SystemExit(
            "the document feature extractor is not static-only: "
            f"imports={bad_modules} calls={called}. Refusing to process the "
            "dataset with it."
        )
    return {
        "extractor": repo_relative(path),
        "imports_checked": sorted(imported),
        "forbidden_modules": sorted(FORBIDDEN_MODULES),
        "forbidden_calls": sorted(FORBIDDEN_CALLS),
        "forbidden_imports_found": bad_modules,
        "forbidden_calls_found": called,
        "static_only": True,
    }


def self_check() -> dict[str, Any]:
    """The pre-processing gate (sprint verification step): determinism,
    contract shape, finiteness, no crash, no execution primitive.

    Runs before a single corpus byte is read. A failure here means the
    extractor is wrong, not that the data is hard.
    """
    fixtures = synthetic_fixtures()
    checked: list[dict[str, Any]] = []
    for name, raw in fixtures.items():
        first = extract_document_features(raw, name)
        second = extract_document_features(raw, name)
        if first != second:
            raise SystemExit(f"extractor is non-deterministic on {name!r}")
        if list(first) != list(FEATURE_NAMES):
            raise SystemExit(
                f"extractor keys for {name!r} are not the contract: "
                f"{len(first)} keys vs {FEATURE_COUNT} declared"
            )
        vector = feature_vector(raw, name)
        if len(vector) != FEATURE_COUNT:
            raise SystemExit(
                f"vector for {name!r} has {len(vector)} values, contract says "
                f"{FEATURE_COUNT}"
            )
        non_finite = [
            key
            for key, value in first.items()
            if value != value or abs(value) == float("inf")
        ]
        if non_finite:
            raise SystemExit(f"non-finite features on {name!r}: {non_finite}")
        detected, score, evidence = detect_document_type(raw, name)
        checked.append(
            {
                "fixture": name,
                "bytes": len(raw),
                "detected_type": detected,
                "detection_score": score,
                "detection_evidence": evidence,
                "deterministic": True,
                "finite": True,
            }
        )

    static = assert_static_extractor()
    by_name = {row["fixture"]: row for row in checked}
    if by_name["minimal_pdf.pdf"]["detected_type"] != "pdf":
        raise SystemExit("fixture gate: minimal PDF was not detected as pdf")
    if by_name["minimal_ods.ods"]["detected_type"] != "ods":
        raise SystemExit("fixture gate: minimal ODS was not detected as ods")
    if by_name["minimal_docx.docx"]["detected_type"] != "docx":
        raise SystemExit("fixture gate: minimal DOCX was not detected as docx")
    if by_name["minimal_ole_doc.doc"]["detected_type"] != "doc":
        raise SystemExit("fixture gate: minimal OLE Word file was not detected as doc")
    if by_name["minimal_rtf.rtf"]["detected_type"] != "rtf":
        raise SystemExit("fixture gate: minimal RTF was not detected as rtf")
    if by_name["empty.docx"]["detected_type"] != "unknown":
        raise SystemExit(
            "an empty file must be reported as unknown; the extension alone is "
            "not detection"
        )
    if by_name["binary_blob.dat"]["detected_type"] != "unknown":
        raise SystemExit("a signatureless binary blob must be reported as unknown")
    return {
        "fixtures": checked,
        "feature_count": FEATURE_COUNT,
        "schema_id": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "deterministic": True,
        "all_finite": True,
        "no_execution": static,
        "passed": True,
    }


# --------------------------------------------------------------------------
# Stage 1 -- stream the archives and extract features once
# --------------------------------------------------------------------------


def _extract_one(task: tuple[str, str, bytes]) -> tuple[list[float], dict[str, Any]]:
    """Extract one member into (feature_vector, cache row).

    Pure and deterministic: the result depends only on the bytes and the
    declared type, the two things the archive supplies.
    """
    declared_type, filename, raw = task
    features = feature_vector(raw, declared_type)
    detected, score, _ = detect_document_type(raw, declared_type)
    row = {
        "sha256": sample_identity(raw),
        "declared_type": declared_type,
        "label": CLASS_CODE.get(declared_type, -1),
        "filename": filename,
        "bytes": len(raw),
        "detected_type": detected,
        "detection_score": score,
        "structure_valid": _structure_valid(declared_type, raw),
    }
    return features, row


def _structure_valid(declared_type: str, raw: bytes) -> bool:
    """Whether the member carries the primary container signature its declared
    type requires. A member may still be retained -- it is a real sample -- but
    the count distinguishes 'declared X without X's container signature' from
    a healthy member, which is exactly the corruption signal Phase 2 asks for.
    """
    window = raw[:1024]
    if declared_type == "pdf":
        return window.startswith(b"%PDF-")
    if declared_type in ("doc", "xls", "ppt"):
        return raw.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
    if declared_type in ("docx", "ods", "oxps", "pptx", "xlsx"):
        return raw.startswith(b"PK\x03\x04")
    return True


def iter_archive(
    archive: Path, declared_type: str
) -> Iterator[tuple[str, str, bytes]]:
    """Yield ``(declared_type, filename, raw_bytes)`` for every member.

    Read-only and in-memory: members are opened one at a time and their bytes
    handed to the caller, then dropped. Nothing is ever extracted to a path.
    """
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            name = (info.filename or "").replace("\\", "/")
            if info.is_dir() or not name:
                continue
            if name.startswith("__MACOSX") or "/__MACOSX" in name or name.startswith("."):
                continue
            parts = [p for p in name.split("/") if p]
            if not parts:
                continue
            base = parts[-1]
            buffer = zf.open(info)
            try:
                raw = buffer.read()
            finally:
                buffer.close()
            yield declared_type, base, raw


def _dataset_digest(member_digests: Sequence[str]) -> str:
    """Canonical digest over the retained member set: sorted
    ``type:content-sha256`` lines. Two corpora with the same members produce
    the same digest regardless of archive packaging order."""
    return hashlib.sha256(
        "\n".join(sorted(member_digests)).encode("utf-8")
    ).hexdigest()


def build_cache(
    raw_dir: Path,
    provenance: Mapping[str, Any],
    cache_dir: Path,
    *,
    limit: int | None = None,
    force: bool = False,
) -> tuple[NDArray[np.float64], list[dict[str, Any]], dict[str, Any]]:
    """Extract every member once and cache the matrix.

    The matrix, the per-row records and a manifest are written under
    ``cache_dir`` (gitignored). Deterministic: same archives, same cache.
    """
    cache_dir.mkdir(parents=True, exist_ok=True)
    matrix_path = cache_dir / "features.npy"
    rows_path = cache_dir / "rows.json"
    manifest_path = cache_dir / "manifest.json"

    archive_records = dict(provenance.get("archives") or {})
    expected_types = [t for t, _, _ in SUBSETS]
    missing = [t for t in expected_types if t not in archive_records]
    if missing:
        raise SystemExit(
            f"provenance record is missing archives: {missing}; re-fetch the dataset"
        )

    archived_bytes = 0
    for type_name in expected_types:
        record = archive_records[type_name]
        archive = raw_dir / str(record["name"])
        if not archive.exists():
            raise SystemExit(
                f"archive missing: {archive}; run "
                "python -m scripts.datasets.fetch_napierone_documents"
            )
        if int(record["bytes"]) != archive.stat().st_size:
            raise SystemExit(
                f"archive size mismatch for {type_name}: {archive.stat().st_size} "
                f"bytes on disk vs {record['bytes']} recorded; re-fetch it"
            )
        archived_bytes += int(record["bytes"])

    dataset_digest = str(provenance.get("dataset_digest") or "")
    expected = {
        "schema_id": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "n_features": FEATURE_COUNT,
        "extractor": "malguard.ml.document_features.extract_document_features",
    }
    if not force and matrix_path.exists() and rows_path.exists() and manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if all(manifest.get(k) == v for k, v in expected.items()):
            matrix = np.load(matrix_path)
            rows = json.loads(rows_path.read_text(encoding="utf-8"))
            dataset_digest = str(manifest.get("dataset_digest") or "")
            log(f"   cache hit ({matrix.shape[0]:,} rows)")
            return matrix, rows, manifest

    rows: list[dict[str, Any]] = []
    member_digests: list[str] = []
    features: list[list[float]] = []
    tally: dict[str, int] = {t: 0 for t in expected_types}
    member_errors: dict[str, int] = {}
    total = 0
    for type_name, member_record in (
        (t, archive_records[t]) for t in expected_types
    ):
        archive = raw_dir / str(member_record["name"])
        log(f"   extracting {type_name} from {archive.name}")
        for declared_type, base, raw in iter_archive(archive, type_name):
            if limit is not None and total >= limit:
                break
            try:
                vector, row = _extract_one((declared_type, base, raw))
            except (
                zipfile.BadZipFile,
                RuntimeError,
                OSError,
                ValueError,
            ) as exc:
                # A real-world archive can contain a single unreadable member.
                # It is recorded and skipped, not allowed to kill the run.
                member_errors[type_name] = member_errors.get(type_name, 0) + 1
                log(
                    f"     member {base!r} skipped ({exc.__class__.__name__}: "
                    f"{exc})"
                )
                continue
            features.append(vector)
            rows.append(row)
            member_digests.append(f"{type_name}:{row['sha256']}")
            tally[type_name] += 1
            total += 1
        if limit is not None and total >= limit:
            break

    if sum(tally.values()) == 0:
        raise SystemExit("no members extracted from any archive; refusing to proceed")

    # The real dataset digest is over the members; a record stamped before this
    # run existed only to verify the archive files themselves.
    dataset_digest = _dataset_digest(member_digests)
    manifest = {
        "schema_id": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "n_features": FEATURE_COUNT,
        "dataset_digest": dataset_digest,
        "extractor": "malguard.ml.document_features.extract_document_features",
        "full_corpus": limit is None,
        "rows": len(rows),
        "members_per_type": tally,
        "member_errors": member_errors,
        "archives_verified_bytes": archived_bytes,
        "member_source": "memory-only zip reads; nothing extracted to disk",
    }
    matrix = np.asarray(features, dtype=np.float64)
    np.save(matrix_path, matrix)
    rows_path.write_text(json.dumps(rows), encoding="utf-8")
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    log(f"   cache written: {matrix.shape[0]:,} x {matrix.shape[1]}")
    return matrix, rows, manifest


# --------------------------------------------------------------------------
# Stage 2 -- quality, deduplication, declared-vs-detected agreement
# --------------------------------------------------------------------------


def dataset_quality(
    rows: Sequence[Mapping[str, Any]], kept: NDArray[np.int64]
) -> dict[str, Any]:
    sizes = np.asarray([int(row["bytes"]) for row in rows], dtype=np.int64)
    declared_counts: dict[str, int] = {}
    detected_counts: dict[str, int] = {}
    extension_counts: dict[str, int] = {}
    for row in rows:
        declared_counts[str(row["declared_type"])] = (
            declared_counts.get(str(row["declared_type"]), 0) + 1
        )
        detected_counts[str(row["detected_type"])] = detected_counts.get(
            str(row["detected_type"]), 0
        ) + 1
        name = str(row["filename"]).lower()
        dot = name.rfind(".")
        extension_counts[name[dot:] if dot > 0 else "(none)"] = (
            extension_counts.get(name[dot:] if dot > 0 else "(none)", 0) + 1
        )

    sizes_kept = sizes[kept] if kept.size else sizes

    def share(counts: Mapping[str, int]) -> dict[str, dict[str, Any]]:
        total = sum(counts.values()) or 1
        return {
            k: {"n": v, "share": v / total} for k, v in sorted(counts.items())
        }

    missing_labels = sum(
        1 for r in rows if str(r["declared_type"]) not in CLASS_CODE
    )
    return {
        "samples_total": len(rows),
        "distinct_sha256": len({str(r["sha256"]) for r in rows}),
        "class_balance": share(declared_counts),
        "detected_type_distribution": share(detected_counts),
        "byte_size": {
            "min": int(sizes_kept.min()) if sizes_kept.size else 0,
            "max": int(sizes_kept.max()) if sizes_kept.size else 0,
            "mean": float(sizes_kept.mean()) if sizes_kept.size else 0.0,
            "median": float(np.median(sizes_kept)) if sizes_kept.size else 0.0,
        },
        "invalid_or_empty_samples": int(np.sum(sizes == 0)),
        "invalid_or_corrupt_samples": int(
            sum(1 for r in rows if not bool(r.get("structure_valid", True)))
        ),
        "invalid_or_corrupt_by_class": {
            type_name: sum(
                1
                for r in rows
                if str(r.get("declared_type")) == type_name
                and not bool(r.get("structure_valid", True))
            )
            for type_name in DOCUMENT_TYPE_CLASSES
        },
        "missing_labels": missing_labels,
        "filename_extension_distribution": dict(sorted(extension_counts.items())),
        "temporal_coverage": (
            "not available: the dataset carries no collection timestamps, so no "
            "temporal split or coverage statement is possible and the split is "
            "stratified random after deduplication"
        ),
        "rows_used_for_training": int(kept.size),
    }


def deduplicate(
    rows: Sequence[Mapping[str, Any]],
) -> tuple[NDArray[np.int64], dict[str, Any]]:
    """Content-hash deduplication, before the split, never mutating the source.

    Identity is SHA-256 of the raw bytes -- the same convention PE, APK and
    script samples use. A hash whose rows disagree on the declared type is
    excluded wholesale: keeping one of two contradictory declarations would be
    silently inventing a label, and keeping both would put the same bytes on
    both sides of the split.
    """
    by_hash: dict[str, list[int]] = {}
    for index, row in enumerate(rows):
        by_hash.setdefault(str(row["sha256"]), []).append(index)

    missing_label = [
        i for i, r in enumerate(rows) if str(r["declared_type"]) not in CLASS_CODE
    ]
    empty = [i for i, r in enumerate(rows) if int(r["bytes"]) == 0]

    conflicts: list[int] = []
    duplicates_removed = 0
    kept: list[int] = []
    for indexes in by_hash.values():
        types = {str(rows[i]["declared_type"]) for i in indexes}
        if len(types) > 1:
            conflicts.extend(indexes)
            continue
        kept.append(indexes[0])
        duplicates_removed += len(indexes) - 1

    excluded = set(missing_label) | set(empty) | set(conflicts)
    kept_sorted = np.asarray(sorted(set(kept) - excluded), dtype=np.int64)

    accounting = {
        "rows_before_deduplication": len(rows),
        "distinct_sha256": len(by_hash),
        "duplicates_removed": duplicates_removed,
        "label_conflict_rows_excluded": len(conflicts),
        "label_conflict_hashes": len({str(rows[i]["sha256"]) for i in conflicts}),
        "missing_label_rows_excluded": len(missing_label),
        "empty_rows_excluded": len(empty),
        "rows_after_deduplication": int(kept_sorted.size),
        "identity": "SHA-256 of raw file bytes",
        "policy": (
            "deduplicated before splitting; the first row of each hash group is "
            "kept; hashes with conflicting declared types are excluded entirely "
            "and counted, never relabelled"
        ),
        "source_dataset_modified": False,
    }
    return kept_sorted, accounting


def type_agreement(
    rows: Sequence[Mapping[str, Any]], kept: NDArray[np.int64]
) -> dict[str, Any]:
    """Compare content-based detection with the archive-declared type.

    Disagreements are reported rather than suppressed: the declared type says
    what the dataset says the file is, the detected type says what the bytes
    say, and the classifier is trained on the declared type while the detector
    is an independent content judgement.
    """
    per_class: dict[str, dict[str, Any]] = {}
    for type_name in CLASS_NAMES:
        per_class[type_name] = {"agreements": 0, "disagreements": 0}
    disagreements: list[dict[str, Any]] = []
    for index in kept:
        row = rows[int(index)]
        declared = str(row["declared_type"])
        detected = str(row["detected_type"])
        per_class[declared]["agreements" if declared == detected else "disagreements"] += 1
        if declared != detected and len(disagreements) < 25:
            disagreements.append(
                {
                    "filename": str(row["filename"]),
                    "declared_type": declared,
                    "detected_type": detected,
                    "detection_score": float(row["detection_score"]),
                    "bytes": int(row["bytes"]),
                }
            )
    agreements = sum(v["agreements"] for v in per_class.values())
    total = int(kept.size) or 1
    return {
        "expected_type_from": (
            "archive subset directory: each NapierOne archive is a single "
            "declared file type"
        ),
        "per_class": per_class,
        "agreements": agreements,
        "disagreements": total - agreements,
        "agreement_rate": agreements / total,
        "disagreement_examples": disagreements,
        "note": (
            "detection reads bytes only; the declared/file name contributes "
            "nothing to a verdict, so a disagreement is a content judgement"
        ),
    }


def assert_all_classes(
    y: NDArray[np.int64], bundle: SplitBundle, class_names: Sequence[str]
) -> None:
    """Refuse a partition missing a class the model must be able to emit.

    A 9-class problem whose validation split contains 8 classes ranks its
    candidates on a measure that cannot describe the 9th class's error, which
    is how a candidate that never emits one format could still win.
    """
    for name, rows in (
        ("train", bundle.train),
        ("validation", bundle.validation),
        ("test", bundle.test),
    ):
        if rows.size == 0:
            raise SystemExit(f"the {name!r} split is empty; refusing to continue")
        present = set(np.unique(y[rows]).tolist())
        expected = set(range(len(class_names)))
        if present != expected:
            raise SystemExit(
                f"the {name!r} split contains classes {sorted(present)} but the "
                f"contract requires {sorted(expected)}; refusing to continue"
            )


# --------------------------------------------------------------------------
# Development aid -- exercise stages 3-6 without reading the archives
# --------------------------------------------------------------------------


def synthetic_corpus(limit: int = 900) -> tuple[Any, ...]:
    """A balanced in-memory multiclass corpus for exercising the pipeline.

    The real archives are ordered by type archive, so a prefix is a single
    class and cannot produce a valid stratified split; the development path
    uses synthetic rows instead: identical code paths, obviously not real data,
    and the record says which was used.
    """
    rng = np.random.default_rng(SEED)
    n_classes = len(CLASS_NAMES)
    labels = np.tile(np.arange(n_classes, dtype=np.int64), limit // n_classes)
    rng.shuffle(labels)
    features = rng.normal(size=(limit, FEATURE_COUNT))
    for cls in range(n_classes):
        features[labels == cls] += np.linspace(
            -2.0, 2.0, FEATURE_COUNT
        ) * (cls / max(n_classes - 1, 1) * 4.0 - 2.0)

    rows: list[dict[str, Any]] = [
        {
            "sha256": hashlib.sha256(f"synthetic-{i}".encode()).hexdigest(),
            "declared_type": CLASS_NAMES[int(labels[i])],
            "label": int(labels[i]),
            "filename": f"synthetic_{i}.{CLASS_NAMES[int(labels[i])]}",
            "bytes": 128,
            "detected_type": CLASS_NAMES[int(labels[i])],
            "detection_score": 1.0,
        }
        for i in range(limit)
    ]
    accounting = {
        "rows_before_deduplication": limit,
        "distinct_sha256": limit,
        "duplicates_removed": 0,
        "label_conflict_rows_excluded": 0,
        "label_conflict_hashes": 0,
        "missing_label_rows_excluded": 0,
        "empty_rows_excluded": 0,
        "rows_after_deduplication": limit,
        "identity": "SHA-256 of raw file bytes",
        "policy": "synthetic smoke corpus: byte-distinct by construction",
        "source_dataset_modified": False,
    }
    return (
        rows,
        np.asarray(features, dtype=np.float64),
        np.arange(limit, dtype=np.int64),
        accounting,
    )


# --------------------------------------------------------------------------
# Stage 3 -- split
# --------------------------------------------------------------------------


def make_multiclass_split(
    y: NDArray[np.int64],
    *,
    seed: int,
    fractions: Mapping[str, float],
) -> tuple[NDArray[np.int64], NDArray[np.int64], NDArray[np.int64], dict[str, Any]]:
    """Stratified train/validation/test split after deduplication.

    There are no timestamps in this corpus, so a temporal split is impossible
    and claiming one would be a lie. The split is a deterministic function of
    ``(seed, fractions, labels)``: one RNG, class-stratified, positional over
    the deduplicated rows.
    """
    rng = np.random.default_rng(seed)
    train_parts: list[NDArray[np.int64]] = []
    validation_parts: list[NDArray[np.int64]] = []
    test_parts: list[NDArray[np.int64]] = []
    per_class: dict[str, dict[str, int]] = {}

    for cls in np.unique(y):
        pool = np.flatnonzero(y == cls)
        pool = pool[rng.permutation(pool.size)]
        n_train = int(round(pool.size * fractions["train"]))
        n_validation = int(round(pool.size * fractions["validation"]))
        train_parts.append(pool[:n_train])
        validation_parts.append(pool[n_train : n_train + n_validation])
        test_parts.append(pool[n_train + n_validation :])
        per_class[str(cls)] = {
            "train": int(n_train),
            "validation": int(n_validation),
            "test": int(pool.size - n_train - n_validation),
        }

    train = np.sort(np.concatenate(train_parts)).astype(np.int64)
    validation = np.sort(np.concatenate(validation_parts)).astype(np.int64)
    test = np.sort(np.concatenate(test_parts)).astype(np.int64)
    report = {
        "strategy": "stratified_random_after_deduplication",
        "seed": seed,
        "fractions": dict(fractions),
        "stratified_by": "declared document type",
        "temporal_available": False,
        "temporal_reason": "the dataset carries no collection timestamps",
        "rows_per_class": {
            CLASS_NAMES[int(k)]: v for k, v in per_class.items()
        },
        "rows_total": int(train.size + validation.size + test.size),
    }
    return train, validation, test, report


def build_bundle(
    y: NDArray[np.int64], *, seed: int, accounting: Mapping[str, Any]
) -> SplitBundle:
    train, validation, test, report = make_multiclass_split(
        y, seed=seed, fractions=SPLIT_FRACTIONS
    )
    bundle = SplitBundle(
        train=train,
        validation=validation,
        test=test,
        challenge=np.zeros(0, dtype=np.int64),
        description=(
            "TRAIN = 70% of the deduplicated corpus, stratified by document "
            "type; VALIDATION = 15%, stratified, the only split any selection "
            "decision may read; TEST = 15%, held out until the candidate is "
            "fixed; CHALLENGE = unused in this sprint"
        ),
        ledger=SelectionLedger(),
        extra={**dict(report), "deduplication": dict(accounting)},
    )
    bundle.assert_disjoint()
    bundle.ledger.record(
        decision="deduplication",
        split="train",
        detail=(
            f"{accounting['rows_after_deduplication']} of "
            f"{accounting['rows_before_deduplication']} rows retained before splitting"
        ),
    )
    return bundle


# --------------------------------------------------------------------------
# Stage 4 -- fit and select on validation only
# --------------------------------------------------------------------------


def build_multiclass_model(
    model_type: str, params: Mapping[str, Any], seed: int
) -> Any:
    """Instantiate one candidate estimator by name; unknown names raise."""
    if model_type == "xgboost":
        from xgboost import XGBClassifier

        return XGBClassifier(
            **{
                "random_state": seed,
                "n_jobs": -1,
                "eval_metric": "mlogloss",
                "verbosity": 0,
                "objective": "multi:softprob",
                "num_class": len(CLASS_NAMES),
                **dict(params),
            }
        )
    if model_type == "lightgbm":
        from lightgbm import LGBMClassifier

        return LGBMClassifier(
            **{
                "random_state": seed,
                "n_jobs": -1,
                "verbose": -1,
                "objective": "multiclass",
                "num_class": len(CLASS_NAMES),
                **dict(params),
            }
        )
    if model_type == "random_forest":
        from sklearn.ensemble import RandomForestClassifier

        return RandomForestClassifier(
            **{"random_state": seed, "n_jobs": -1, **dict(params)}
        )
    raise ValueError(
        f"unknown model_type {model_type!r}; expected one of "
        "'xgboost', 'lightgbm', 'random_forest'"
    )


def multiclass_metrics(
    y_true: NDArray[np.int64],
    y_pred: NDArray[np.int64],
    class_names: Sequence[str],
) -> dict[str, Any]:
    """The multiclass metrics the sprint's phases 7-8 require, all in one dict."""
    y_true = np.asarray(y_true, dtype=np.int64)
    y_pred = np.asarray(y_pred, dtype=np.int64)
    classes = np.arange(len(class_names))
    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, labels=classes, average=None, zero_division=0
    )
    macro_precision = float(precision.mean())
    macro_recall = float(recall.mean())
    macro_f1 = float(f1.mean())
    per_class: list[dict[str, Any]] = []
    for index in range(len(class_names)):
        per_class.append(
            {
                "class": class_names[index],
                "precision": float(precision[index]),
                "recall": float(recall[index]),
                "f1": float(f1[index]),
                "support": int(support[index]),
            }
        )
    return {
        "sample_count": int(y_true.size),
        "n_classes": len(class_names),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y_true, y_pred)),
        "macro_precision": macro_precision,
        "macro_recall": macro_recall,
        "macro_f1": macro_f1,
        "multiclass_mcc": float(matthews_corrcoef(y_true, y_pred)),
        "confusion_matrix": confusion_matrix(y_true, y_pred, labels=classes).tolist(),
        "per_class": per_class,
    }


def fit_candidate(
    spec: Mapping[str, Any],
    X_train: NDArray[np.float64],
    y_train: NDArray[np.int64],
    X_validation: NDArray[np.float64],
    y_validation: NDArray[np.int64],
    *,
    seed: int,
) -> tuple[Any, dict[str, Any], float, int]:
    """Fit one fixed configuration. Early stopping reads validation, never test."""
    model_type = str(spec["model_type"])
    params = dict(spec["params"])
    rounds = spec.get("early_stopping_rounds")
    fit_kwargs: dict[str, Any] = {}

    if rounds:
        if model_type == "xgboost":
            params["early_stopping_rounds"] = int(rounds)
            fit_kwargs = {"eval_set": [(X_validation, y_validation)], "verbose": False}
        elif model_type == "lightgbm":
            from lightgbm import early_stopping

            fit_kwargs = {
                "eval_X": X_validation,
                "eval_y": y_validation,
                "callbacks": [early_stopping(int(rounds), verbose=False)],
            }
        else:
            raise ValueError(
                f"early stopping is not wired for {model_type!r}; refusing to "
                "train without it rather than silently ignoring it"
            )

    model = build_multiclass_model(model_type, params, seed)
    started = time.time()
    model.fit(X_train, y_train, **fit_kwargs)
    elapsed = time.time() - started

    best_iteration = getattr(model, "best_iteration", None) or getattr(
        model, "n_estimators", None
    )
    return model, params, elapsed, int(best_iteration or 0)


# --------------------------------------------------------------------------
# Stage 5/6 -- artifact, sidecar, smoke test
# --------------------------------------------------------------------------


def build_sidecar(payload: Mapping[str, Any]) -> dict[str, Any]:
    """The sidecar for the candidate, built from the artifact payload.

    ``is_active`` is not a parameter: no caller can ask for an active candidate.
    """
    provenance = payload["provenance"]
    return {
        "name": CANDIDATE_NAME,
        "version": CANDIDATE_VERSION,
        "capability": CAPABILITY,
        "supported_formats": list(CLASS_NAMES),
        "class_mapping": {str(k): v for v, k in CLASS_CODE.items()},
        "is_active": False,
        "experimental": True,
        "status": "experimental_candidate",
        "feature_names": list(payload["feature_names"]),
        "schema_id": payload["schema_id"],
        "schema_version": payload["schema_version"],
        "feature_count": len(payload["feature_names"]),
        "dataset_identity": provenance["dataset_identity"],
        "dataset_digest": payload["dataset_digest"],
        "dataset_digest_kind": provenance["dataset_digest_kind"],
        "model_type": payload["model_type"],
        "model_params": dict(payload["params"]),
        "random_seed": payload["seed"],
        "split_strategy": provenance["split_strategy"],
        "split_fingerprint": provenance["split_fingerprint"],
        "prediction_rule": PREDICTION_RULE,
        "selection_metric": SELECTION_METRIC,
        "selection_tie_break": SELECTION_TIE_BREAK,
        "validation_metrics": payload["validation_metrics"],
        "test_metrics": payload["test_metrics"],
        "trained_at": payload["trained_at"],
        "activation": {
            "eligible": False,
            "is_active": False,
            "auto_activate": False,
            "reason": (
                "This sprint establishes a dataset, a dedicated document "
                "feature schema and a first evaluated type-classification "
                "candidate. Activation is a separate decision with its own "
                "authority, its own routing impact and its own rollback plan, "
                "and the brief withholds it. No production model or routing "
                "path was touched."
            ),
        },
        "provenance": provenance,
    }


def smoke_check(
    payload: Mapping[str, Any],
    rows: NDArray[np.float64],
    artifact_path: Path,
) -> dict[str, Any]:
    """Load the artifact back from disk and re-score training rows.

    A candidate that unpickles but cannot classify fails at first inference in
    someone else's process, which is the worst possible time to find out. This
    exercises the real path -- estimator, feature order, class order -- on rows
    the model was allowed to see, and confirms it never wrote itself anywhere a
    production model lives.
    """
    reloaded = joblib.load(artifact_path)
    names = list(reloaded["feature_names"])
    if names != list(FEATURE_NAMES):
        raise SystemExit(
            "artifact feature_names do not match the schema contract on reload"
        )
    if reloaded["schema_id"] != SCHEMA_ID:
        raise SystemExit("artifact schema_id does not match the document schema")
    if list(reloaded["class_names"]) != list(CLASS_NAMES):
        raise SystemExit("artifact class_names do not match the document classes")

    fresh = np.asarray(payload["estimator"].predict(rows), dtype=np.int64)
    again = np.asarray(reloaded["estimator"].predict(rows), dtype=np.int64)
    identical = bool(np.array_equal(fresh, again))
    if not identical:
        raise SystemExit("reloaded artifact classified differently from the in-memory model")
    classes_seen = sorted(np.unique(again).tolist())
    return {
        "artifact": repo_relative(artifact_path),
        "feature_names_match_contract": names == list(FEATURE_NAMES),
        "schema_id_match": reloaded["schema_id"] == SCHEMA_ID,
        "class_names_match": list(reloaded["class_names"]) == list(CLASS_NAMES),
        "predictions_identical": identical,
        "classes_seen": classes_seen,
        "rows_scored": int(rows.shape[0]),
        "feature_count": int(rows.shape[1]),
        "activated_flag": bool(reloaded.get("activated", False)),
        "production_dir_hit": wrote_production_model_dir(artifact_path),
    }


def software_versions() -> dict[str, str]:
    from importlib.metadata import PackageNotFoundError, version

    out = {"python": platform.python_version()}
    for package in ("numpy", "scikit-learn", "xgboost", "lightgbm", "joblib"):
        try:
            out[package] = version(package)
        except PackageNotFoundError:
            out[package] = "not installed"
    return out


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.ml.train_document_type_candidate",
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--raw-dir", type=Path, default=DEFAULT_DEST)
    parser.add_argument("--run-name", default=RUN_NAME)
    parser.add_argument("--output-root", type=Path, default=REPO_ROOT / "experiments")
    parser.add_argument("--record", type=Path, default=DEFAULT_RECORD)
    parser.add_argument(
        "--rebuild-cache",
        action="store_true",
        help="ignore the cached feature matrix and re-extract from the archives",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="development only: stop after N samples; the record reports full_corpus=false",
    )
    parser.add_argument(
        "--synthetic-smoke",
        action="store_true",
        help=(
            "development only: replace stages 1-2 with a balanced synthetic "
            "matrix and exercise split/selection/test/artifact unchanged. No "
            "archive is read and no real document is classified."
        ),
    )
    parser.add_argument(
        "--self-check-only",
        action="store_true",
        help="run the pre-training gate and exit without touching the dataset",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    log("== stage 0: pre-training gate (static-only extractor, tiny fixtures)")
    check = self_check()
    log(f"   {len(check['fixtures'])} fixtures, {FEATURE_COUNT} features, static-only proven")
    if args.self_check_only:
        log(json.dumps(check, indent=2))
        return 0

    output_dir = args.output_root / args.run_name
    if wrote_production_model_dir(output_dir):
        raise SystemExit(
            f"refusing output directory inside the production model dir: {output_dir}"
        )
    output_dir.mkdir(parents=True, exist_ok=True)
    cache_dir = output_dir / "cache"

    synthetic_smoke = bool(args.synthetic_smoke)
    provenance: dict[str, Any] = {}
    dataset_identity = DATASET_NAME
    archive_bytes = 0

    if synthetic_smoke:
        log("== stage 1-2: synthetic smoke corpus (the archives are not read)")
        rows, matrix, kept, accounting = synthetic_corpus()
        dataset_digest = "synthetic-smoke"
        cache_manifest: dict[str, Any] = {
            "synthetic": True,
            "full_corpus": False,
            "rows": len(rows),
        }
    else:
        provenance_path = args.raw_dir / "PROVENANCE.json"
        if not provenance_path.exists():
            raise SystemExit(
                f"provenance not found: {provenance_path}\n"
                "run: python -m scripts.datasets.fetch_napierone_documents"
            )
        provenance = json.loads(provenance_path.read_text(encoding="utf-8"))
        dataset_identity = str(provenance.get("dataset") or DATASET_NAME)
        archive_records = dict(provenance.get("archives") or {})
        archive_bytes = sum(
            int(r.get("bytes", 0)) for r in archive_records.values()
        )

        log("== stage 1: feature extraction")
        matrix, rows, cache_manifest = build_cache(
            args.raw_dir,
            provenance,
            cache_dir,
            limit=args.limit,
            force=args.rebuild_cache,
        )

        log("== stage 2: quality check and deduplication")
        kept, accounting = deduplicate(rows)
        quality = dataset_quality(rows, kept)
        agreement = type_agreement(rows, kept)
        log(
            f"   {accounting['rows_before_deduplication']:,} rows -> "
            f"{accounting['rows_after_deduplication']:,} after dedup "
            f"({accounting['duplicates_removed']:,} duplicates, "
            f"{accounting['label_conflict_rows_excluded']:,} label conflicts)"
        )
        log(
            "   declared-vs-detected type agreement: "
            f"{agreement['agreement_rate']:.4f}"
        )
        dataset_digest = str(cache_manifest.get("dataset_digest") or "")

    X = np.asarray(matrix[kept], dtype=np.float64)
    y = np.asarray([int(rows[int(i)]["label"]) for i in kept], dtype=np.int64)
    if X.shape != (kept.size, FEATURE_COUNT):
        raise SystemExit(f"matrix shape {X.shape} disagrees with {kept.size} kept rows")
    for cls in CLASS_NAMES:
        if cls not in (str(rows[int(i)]["declared_type"]) for i in kept):
            raise SystemExit(
                f"class {cls!r} has no rows after dedup; the class set is not "
                "statistically usable and the candidate must not be built"
            )

    log("== stage 3: split")
    bundle = build_bundle(y, seed=SEED, accounting=accounting)
    assert_all_classes(y, bundle, CLASS_NAMES)
    sizes = bundle.sizes()
    log(f"   {sizes} fingerprint={bundle.fingerprint()}")

    X_train, X_validation = X[bundle.train], X[bundle.validation]
    y_train, y_validation = y[bundle.train], y[bundle.validation]

    log("== stage 4: fit 3 fixed configurations (selection on validation only)")
    ledger = bundle.ledger
    candidate_results: list[dict[str, Any]] = []
    fitted: dict[str, Any] = {}
    params_by_name: dict[str, dict[str, Any]] = {}
    for spec in CANDIDATES:
        name = str(spec["name"])
        log(f"   fitting {name} ...")
        model, params, elapsed, best_iteration = fit_candidate(
            spec, X_train, y_train, X_validation, y_validation, seed=SEED
        )
        validation_metrics = multiclass_metrics(
            y_validation, np.asarray(model.predict(X_validation), dtype=np.int64),
            CLASS_NAMES,
        )
        train_metrics = multiclass_metrics(
            y_train, np.asarray(model.predict(X_train), dtype=np.int64),
            CLASS_NAMES,
        )
        ledger.record(
            decision="model_selection",
            split="validation",
            detail=(
                f"scored candidate {name}; macro F1 "
                f"{validation_metrics['macro_f1']:.6f}, MCC "
                f"{validation_metrics['multiclass_mcc']:.6f} on validation only"
            ),
        )
        candidate_results.append(
            {
                "name": name,
                "model_type": str(spec["model_type"]),
                "role": str(spec["role"]),
                "rationale": str(spec["rationale"]),
                "params": params,
                "early_stopping_rounds": spec.get("early_stopping_rounds"),
                "best_iteration": best_iteration,
                "train_seconds": round(elapsed, 3),
                "validation_metrics": validation_metrics,
                "train_metrics": train_metrics,
                "feature_importance": _feature_importance(
                    model, list(FEATURE_NAMES)
                ),
            }
        )
        fitted[name] = model
        params_by_name[name] = params
        log(
            f"     val macro F1 {validation_metrics['macro_f1']:.6f}  "
            f"bal_acc {validation_metrics['balanced_accuracy']:.6f}  "
            f"MCC {validation_metrics['multiclass_mcc']:.6f}  "
            f"acc {validation_metrics['accuracy']:.6f}  {elapsed:.1f}s"
        )

    ranked = sorted(
        candidate_results,
        key=lambda c: (
            c["validation_metrics"]["macro_f1"],
            c["validation_metrics"]["balanced_accuracy"],
            c["validation_metrics"]["multiclass_mcc"],
        ),
        reverse=True,
    )
    winner = ranked[0]
    ledger.record(
        decision="model_selection",
        split="validation",
        detail=(
            f"selected {winner['name']!r} on {SELECTION_METRIC} "
            f"(val macro F1 {winner['validation_metrics']['macro_f1']:.6f}); "
            f"runner-up {ranked[1]['name'] if len(ranked) > 1 else 'n/a'}"
        ),
    )
    model = fitted[winner["name"]]
    log(f"   selected: {winner['name']}")

    log("== stage 5: single read of the held-out test split")
    X_test = X[bundle.test]
    y_test = y[bundle.test]
    bundle.test_rows(
        purpose=TestPurpose.FINAL_EVALUATION,
        decision="final_evaluation",
        detail=(
            "single read of the held-out document test split for the selected "
            "candidate; no parameter, feature or candidate was chosen with "
            "knowledge of these rows"
        ),
    )
    test_pred = np.asarray(model.predict(X_test), dtype=np.int64)
    test_metrics = multiclass_metrics(y_test, test_pred, CLASS_NAMES)
    assert_test_untouched(ledger, allow=1)
    log(
        f"   test macro F1 {test_metrics['macro_f1']:.6f}  "
        f"acc {test_metrics['accuracy']:.6f}  "
        f"bal_acc {test_metrics['balanced_accuracy']:.6f}  "
        f"MCC {test_metrics['multiclass_mcc']:.6f}"
    )

    trained_at = datetime.now(timezone.utc).isoformat()
    provenance_block = {
        "experiment_id": EXPERIMENT_ID,
        "run_name": args.run_name,
        "dataset_identity": dataset_identity,
        "dataset_readme": DATASET_README,
        "dataset_license": DATASET_LICENSE,
        "dataset_digest": dataset_digest,
        "dataset_digest_kind": (
            "sha256 over sorted 'type:content-sha256' lines of every retained member"
            if not synthetic_smoke
            else "synthetic smoke corpus"
        ),
        "dataset_archive_bytes": archive_bytes,
        "dataset_archives": {
            str(k): {
                "name": str(v.get("name")),
                "bytes": int(v.get("bytes", 0)),
                "sha256": str(v.get("sha256")),
                "publisher_sha256_match": v.get("publisher_sha256_match"),
            }
            for k, v in dict(provenance.get("archives") or {}).items()
        }
        if not synthetic_smoke
        else {},
        "raw_dir": str(args.raw_dir) if not synthetic_smoke else None,
        "full_corpus": bool(cache_manifest.get("full_corpus", True)),
        "rows_total": len(rows),
        "schema_id": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "n_features": FEATURE_COUNT,
        "split_strategy": "stratified_random_after_deduplication",
        "split_description": bundle.description,
        "split_sizes": sizes,
        "split_fingerprint": bundle.fingerprint(),
        "random_seed": SEED,
        "selection_metric": SELECTION_METRIC,
        "selection_tie_break": SELECTION_TIE_BREAK,
        "prediction_rule": PREDICTION_RULE,
        "row_accounting": dict(accounting),
        "trained_at": trained_at,
        "activated": False,
        "production_dir_hit": False,
        "synthetic_smoke": synthetic_smoke,
        "held_out_test_read_count": 1,
        "test_used_for_selection": False,
        "ledger": ledger.to_dict(),
        "feature_importance_top": dict(
            sorted(
                winner["feature_importance"].items(), key=lambda kv: -kv[1]
            )[:20]
        ),
        "software": software_versions(),
    }

    payload = {
        "estimator": model,
        "class_names": list(CLASS_NAMES),
        "feature_names": list(FEATURE_NAMES),
        "schema_id": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "model_type": winner["model_type"],
        "params": params_by_name[winner["name"]],
        "seed": SEED,
        "dataset_digest": dataset_digest,
        "validation_metrics": winner["validation_metrics"],
        "test_metrics": test_metrics,
        "trained_at": trained_at,
        "activated": False,
        "provenance": provenance_block,
    }
    artifact_path = output_dir / f"{args.run_name}.joblib"
    artifact_model_sha256 = model_payload_digest(payload)
    joblib.dump(payload, artifact_path)
    artifact_sha256 = sha256_file(artifact_path)
    log(f"   artifact: {repo_relative(artifact_path)}")

    sidecar = build_sidecar(payload)
    sidecar_path = output_dir / f"{CANDIDATE_NAME}.sidecar.json"
    sidecar_path.write_text(json.dumps(sidecar, indent=2) + "\n", encoding="utf-8")

    log("== stage 6: round-trip smoke check")
    smoke = smoke_check(payload, X_train[:256], artifact_path)
    log(
        f"   predictions_identical={smoke['predictions_identical']} "
        f"schema_id_match={smoke['schema_id_match']} "
        f"activated={smoke['activated_flag']} "
        f"production_dir_hit={smoke['production_dir_hit']}"
    )

    groups = {
        "byte_structure": 10,
        "container_structure": 18,
        "ole_structure": 6,
        "pdf_structure": 11,
        "format_specific": 8,
    }
    if sum(groups.values()) != FEATURE_COUNT:
        raise SystemExit(
            f"feature groups total {sum(groups.values())} but the contract "
            f"declares {FEATURE_COUNT}; the record would describe a schema the "
            "extractor does not produce"
        )

    provenance_block["artifact_sha256"] = artifact_sha256
    provenance_block["artifact_model_sha256"] = artifact_model_sha256
    (output_dir / "provenance.json").write_text(
        json.dumps(provenance_block, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "self_check.json").write_text(
        json.dumps(check, indent=2) + "\n", encoding="utf-8"
    )

    agreement = (
        type_agreement(rows, kept) if not synthetic_smoke else {
            "expected_type_from": "synthetic smoke corpus",
            "per_class": {
                t: {"agreements": int((y == c).sum()), "disagreements": 0}
                for t, c in CLASS_CODE.items()
            },
            "agreements": int(kept.size),
            "disagreements": 0,
            "agreement_rate": 1.0,
            "disagreement_examples": [],
            "note": "synthetic smoke corpus; no real document was classified",
        }
    )
    quality = (
        dataset_quality(rows, kept)
        if not synthetic_smoke
        else {
            "samples_total": len(rows),
            "class_balance": {
                t: {"n": int((y == c).sum()), "share": 1.0 / len(CLASS_NAMES)}
                for t, c in CLASS_CODE.items()
            },
            "note": "synthetic smoke corpus",
        }
    )

    record = {
        "experiment_id": EXPERIMENT_ID,
        "run_name": args.run_name,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "synthetic_smoke": synthetic_smoke,
        "objective": (
            "establish the first defensible multi-format document-type "
            "classification capability: dataset, dedicated static feature "
            "schema, and a first evaluated 9-class candidate, with the "
            "two-label (document_type / malicious) architecture prepared but "
            "no malicious/benign model trained"
        ),
        "dataset": {
            "name": dataset_identity,
            "readme": DATASET_README,
            "license": DATASET_LICENSE,
            "archives": (
                provenance.get("archives") if not synthetic_smoke else {}
            ),
            "archive_bytes": archive_bytes,
            "digest": dataset_digest,
            "digest_algorithm": "sha256",
            "digest_kind": provenance_block["dataset_digest_kind"],
            "label_convention": {
                str(CLASS_CODE[t]): t for t in CLASS_NAMES
            },
            "label_source": LABEL_SOURCE,
            "supported_formats": list(CLASS_NAMES),
            "excluded_formats": {
                "docm": "not shipped by NapierOne",
                "xlsm": "not shipped by NapierOne",
                "pptm": "not shipped by NapierOne",
                "rtf": "not shipped by NapierOne",
                "odt": "not shipped by NapierOne",
                "odp": "not shipped by NapierOne",
            },
            "provenance_record": provenance,
            "cache_manifest": cache_manifest,
        },
        "dataset_quality": quality,
        "deduplication": accounting,
        "type_detection": agreement,
        "two_label_design": {
            "label1": "document_type",
            "label2": "malicious",
            "trained": {"document_type": True, "malicious": False},
            "architecture": (
                "document_type and malicious are separate labels. A future "
                "document-malware dataset can assign malicious per row and train "
                "per-format benign/malicious classifiers (PDF->benign/malicious, "
                "DOC->benign/malicious, ...) without touching the type model, so "
                "type accuracy and malware accuracy are never conflated. This "
                "sprint only trains document_type."
            ),
        },
        "split": {
            "strategy": "stratified_random_after_deduplication",
            "seed": SEED,
            "fractions": dict(SPLIT_FRACTIONS),
            "sizes": sizes,
            "fingerprint": bundle.fingerprint(),
            "description": bundle.description,
            "report": bundle.extra,
        },
        "features": {
            "schema_id": SCHEMA_ID,
            "schema_version": SCHEMA_VERSION,
            "feature_count": FEATURE_COUNT,
            "feature_names": list(FEATURE_NAMES),
            "dtype": "float64",
            "extractor": "malguard.ml.document_features.extract_document_features",
            "groups": groups,
            "missing_value_policy": (
                "every key is always present and finite; an empty input yields "
                "0.0 for every measurement rather than an absent key"
            ),
            "reused_pe_apk_or_script_schema": False,
        },
        "training": {
            "seed": SEED,
            "max_candidates": len(CANDIDATES),
            "search": (
                "none: three fixed configurations (xgboost, lightgbm, random "
                "forest), one per family, early-stopped on validation; no grid, "
                "random or Bayesian search was performed"
            ),
            "candidates": candidate_results,
            "selection_metric": SELECTION_METRIC,
            "selection_tie_break": SELECTION_TIE_BREAK,
            "selected": winner["name"],
            "selection_split": "validation",
        },
        "validation_metrics": winner["validation_metrics"],
        "test_metrics": test_metrics,
        "candidate": {
            "name": CANDIDATE_NAME,
            "version": CANDIDATE_VERSION,
            "artifact": repo_relative(artifact_path),
            "artifact_sha256": artifact_sha256,
            "artifact_model_sha256": artifact_model_sha256,
            "sidecar": repo_relative(sidecar_path),
            "capability": CAPABILITY,
            "supported_formats": list(CLASS_NAMES),
            "status": "experimental_candidate",
            "is_active": False,
            "activation": sidecar["activation"],
            "routing_changed": False,
            "prediction_rule": PREDICTION_RULE,
        },
        "security": {
            "all_analysis_static": True,
            "documents_rendered": 0,
            "documents_executed": 0,
            "subprocess_calls": 0,
            "members_extracted_to_disk": 0,
            "extractor_static_only_proof": check["no_execution"],
            "self_check": check,
        },
        "smoke_test": smoke,
        "provenance": provenance_block,
    }
    args.record.parent.mkdir(parents=True, exist_ok=True)
    args.record.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    log(f"   record: {repo_relative(args.record)}")
    log("== DOCUMENT_TYPE_CANDIDATE_CREATED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
