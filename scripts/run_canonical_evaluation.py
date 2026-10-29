#!/usr/bin/env python3
"""Canonical evaluation script for MalGuard AI.

Supports:
- Raw M42 reproduction (no deduplication)
- Canonical deduplicated evaluation (sha256-based)
- Per-format evaluation (Win32, Win64, Dot_Net)
- Fail-closed feature-contract compatibility checks before inference
- Deterministic record selection and ordering
- Machine-readable JSON results
- Human-readable Markdown reports

Scope rules enforced here:
- Only PE formats are evaluated. APK/PDF are reported as ``out_of_scope``
  for this PE-only canonical run, even though the universal contract can
  represent them; no metrics are produced for them here.
- Labels must be present and binary. Conflicting labels for the same sha256
  cause a refusal instead of an arbitrary pick.
- Undefined metrics (single-class ROC-AUC / PR-AUC / MCC) are reported as
  ``None``/``undefined``, never as zero.
"""

import argparse
import glob
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    matthews_corrcoef,
    precision_score,
    recall_score,
    roc_auc_score,
)

from malguard.ml.compatibility import get_compatibility
from malguard.ml.registry.model_registry import ModelRegistry
from malguard.ml.training_entrypoint import (
    TrainingSchemaContract,
    build_feature_row,
)
from malguard.ml.universal_schema import FEATURE_NAMES

# Dataset configuration. ``format`` names the input format, not the model.
DATASET_CONFIGS = {
    "Win32": {
        "path": "datasets/ember2024/pe_win32_test/raw/*_Win32_test.jsonl",
        "format": "pe",
        "heldout_weeks": 6,
    },
    "Win64": {
        "path": "datasets/ember2024/pe/raw/*_Win64_test.jsonl",
        "format": "pe",
        "heldout_weeks": 6,
    },
    "Dot_Net": {
        "path": "datasets/ember2024/pe/raw/*_Dot_Net_test.jsonl",
        "format": "pe",
        "heldout_weeks": 6,
    },
    "APK": {
        "path": "datasets/ember2024/apk/raw/*_APK_test.jsonl",
        "format": "apk",
        "heldout_weeks": 6,
    },
    "PDF": {
        "path": "datasets/ember2024/pdf/raw/*_PDF_test.jsonl",
        "format": "pdf",
        "heldout_weeks": 6,
    },
    # The following formats have static analyzers but no compatible AI models
    # or labeled evaluation data in the current dataset. They are included
    # for completeness but will report appropriate blocked/unavailable status.
    "SCRIPT": {
        "path": "datasets/powershell/raw/*.jsonl",
        "format": "script",
        "heldout_weeks": 0,
    },
    "ARCHIVE": {
        "path": "datasets/ember2024/pe/raw/*_archive_test.jsonl",
        "format": "archive",
        "heldout_weeks": 0,
    },
    "OOXML": {
        "path": "datasets/napierone_documents/raw/*.jsonl",
        "format": "ooxml",
        "heldout_weeks": 0,
    },
    "LEGACY_OFFICE": {
        "path": "datasets/dike_ole/files/*.jsonl",
        "format": "legacy_office",
        "heldout_weeks": 0,
    },
    "RTF": {
        "path": "datasets/contagio_documents/raw/*.jsonl",
        "format": "rtf",
        "heldout_weeks": 0,
    },
    "ODF": {
        "path": "datasets/contagio_documents/raw/*.jsonl",
        "format": "odf",
        "heldout_weeks": 0,
    },
    "ELF": {
        "path": "datasets/elf_labeled/*.jsonl",
        "format": "elf",
        "heldout_weeks": 0,
    },
    "MSI": {
        "path": "datasets/ember2024/pe/raw/*_msi_test.jsonl",
        "format": "msi",
        "heldout_weeks": 0,
    },
}

# The model's feature contract (thrember-0.1.0-flat-v1, 231 features) supports
# PE, APK, and PDF by zero-filling the 38 PE-only structural features for
# non-PE formats. Compatibility is determined by contract validation, not by
# a hardcoded allowlist.
FEATURE_CONTRACT_VERSION = "thrember-0.1.0-flat-v1"
FEATURE_CONTRACT = TrainingSchemaContract.current()

THRESHOLD = 0.46  # Rebaseline threshold; fixed on purpose, not tuned here.
BATCH_SIZE = 1000
MIN_FAMILY_SAMPLES = 10
#: The markdown report shows only the largest families by sample count. The
#: full breakdown stays in the JSON payload.
MAX_FAMILIES_IN_REPORT = 50

# Allowed per-format evaluation states (M43.1).
STATUS_EVALUATED = "evaluated"
STATUS_COMPATIBLE_DATA_UNAVAILABLE = "compatible_data_unavailable"
STATUS_BLOCKED_BY_LABEL_VALIDATION = "blocked_by_label_validation"
STATUS_BLOCKED_BY_SPLIT_VALIDATION = "blocked_by_split_validation"
STATUS_BLOCKED_BY_FEATURE_CONTRACT = "blocked_by_feature_contract"
STATUS_OUT_OF_SCOPE = "out_of_scope"
STATUS_UNAVAILABLE = "unavailable"

# Legacy status retained for backward compatibility in tests.
STATUS_BLOCKED_INCOMPATIBLE = "blocked_incompatible"
STATUS_BLOCKED_INVALID_LABELS = "blocked_invalid_labels"
STATUS_BLOCKED_LABEL_CONFLICT = "blocked_label_conflict"

BLOCKED_STATUSES = frozenset(
    {
        STATUS_BLOCKED_INCOMPATIBLE,
        STATUS_BLOCKED_INVALID_LABELS,
        STATUS_BLOCKED_LABEL_CONFLICT,
        STATUS_BLOCKED_BY_LABEL_VALIDATION,
        STATUS_BLOCKED_BY_SPLIT_VALIDATION,
        STATUS_BLOCKED_BY_FEATURE_CONTRACT,
        STATUS_OUT_OF_SCOPE,
        STATUS_UNAVAILABLE,
    }
)


def get_test_files(format_name: str, heldout_only: bool = True) -> List[str]:
    """Get test files for a format, optionally filtered to heldout weeks.

    The list is sorted so record selection and deduplication are
    deterministic regardless of filesystem enumeration order.
    """
    config = DATASET_CONFIGS[format_name]
    files = sorted(glob.glob(config["path"]))
    if heldout_only and config["heldout_weeks"] < len(files):
        return files[: config["heldout_weeks"]]
    return files


def iter_records(format_name: str, heldout_only: bool = True) -> Iterator[Dict[str, Any]]:
    """Yield records from the selected files in deterministic order."""
    for filepath in get_test_files(format_name, heldout_only):
        with open(filepath, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                yield json.loads(line)


def load_model() -> Tuple[Any, ModelRegistry]:
    """Load the production model via registry."""
    registry = ModelRegistry()
    record = registry.load("xgboost", version="1.0")
    if record is None:
        raise RuntimeError("Model xgboost v1.0 not found in registry")
    return record.model, registry


def extract_sha256(record: Dict[str, Any]) -> Optional[str]:
    """Extract SHA256 from record."""
    return record.get("sha256")


def extract_features(record: Dict[str, Any]) -> np.ndarray:
    """Flatten a record through the authoritative training-path builder.

    ``build_feature_row`` checks that the record can actually fill the
    contract and raises instead of silently zero-filling a malformed record.
    """
    return np.asarray(build_feature_row(record, FEATURE_CONTRACT), dtype=np.float64)


def _blocked_result(
    format_name: str,
    status: str,
    reason: str,
    message: str,
    **details: Any,
) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "format": format_name,
        "status": status,
        "reason": reason,
        "message": message,
        "input_format": DATASET_CONFIGS[format_name]["format"],
        "feature_contract": FEATURE_CONTRACT_VERSION,
        "samples_raw": details.pop("samples_raw", 0),
        "samples_evaluated": 0,
    }
    result.update(details)
    return result


def _check_compatibility(format_name: str) -> Dict[str, Any] | None:
    """Check if the format has a compatible model.

    Returns None if compatible, or a blocked result dict if not compatible.
    """
    config = DATASET_CONFIGS[format_name]
    input_format = config["format"]
    compat = get_compatibility("universal")
    if compat is None or not compat.supports(input_format):
        supported = (
            ", ".join(compat.supported_file_types)
            if compat
            else "none"
        )
        return _blocked_result(
            format_name,
            "no_compatible_model",
            "model_refusal",
            (
                f"{input_format} is not supported by the universal model. "
                f"Supported formats: {supported}. "
                "Static analysis is available but ML scoring is not supported."
            ),
            input_format=input_format,
            feature_contract=FEATURE_CONTRACT_VERSION,
        )
    return None


def _validate_label(record: Dict[str, Any]) -> Optional[int]:
    """Return a binary label, or None when missing/invalid."""
    label = record.get("label")
    if isinstance(label, bool):
        return None
    if isinstance(label, (int, np.integer)) and int(label) in (0, 1):
        return int(label)
    return None


def _collect_dataset(
    format_name: str,
    deduplicate: bool,
    heldout_only: bool,
) -> Dict[str, Any]:
    """Collect features, labels, and family metadata with integrity checks.

    Identity is the record ``sha256``. Duplicate rows with the same identity
    must agree on their label; conflicts are reported, never silently
    resolved. Family metadata is merged across duplicates because one copy
    may omit it, but metrics always use exactly one row per identity.
    """
    if deduplicate:
        order: List[str] = []
        features: Dict[str, np.ndarray] = {}
        labels: Dict[str, int] = {}
        families: Dict[str, Optional[str]] = {}
        label_sets: Dict[str, set] = {}
        failed_shas: set = set()
        duplicate_count = 0
        missing_sha_count = 0
    else:
        feature_vectors: List[np.ndarray] = []
        label_list: List[int] = []
        family_list: List[Optional[str]] = []

    sample_count = 0
    invalid_label_count = 0
    invalid_label_examples: List[str] = []
    extraction_failures = 0
    extraction_failure_examples: List[str] = []

    def _note_extraction_failure(record: Dict[str, Any], error: Exception) -> None:
        nonlocal extraction_failures
        extraction_failures += 1
        if len(extraction_failure_examples) < 5:
            extraction_failure_examples.append(
                f"{record.get('sha256')}: {type(error).__name__}: {error}"[:200]
            )

    for record in iter_records(format_name, heldout_only):
        sample_count += 1
        label = _validate_label(record)
        if label is None:
            invalid_label_count += 1
            if len(invalid_label_examples) < 5:
                invalid_label_examples.append(str(record.get("sha256")))
            continue

        if deduplicate:
            sha = extract_sha256(record)
            if not sha:
                missing_sha_count += 1
                continue
            if sha in failed_shas:
                # A repeat of an identity that already failed extraction is a
                # dropped duplicate row, not a second failure.
                duplicate_count += 1
                continue
            if sha in labels:
                duplicate_count += 1
                label_sets[sha].add(label)
                if families.get(sha) is None:
                    family = record.get("family")
                    if family is not None:
                        families[sha] = family
                continue
            try:
                vector = extract_features(record)
            except Exception as error:  # noqa: BLE001 - excluded with a reason
                failed_shas.add(sha)
                _note_extraction_failure(record, error)
                continue
            order.append(sha)
            features[sha] = vector
            labels[sha] = label
            label_sets[sha] = {label}
            family = record.get("family")
            families[sha] = family if family is not None else None
        else:
            try:
                vector = extract_features(record)
            except Exception as error:  # noqa: BLE001 - excluded with a reason
                _note_extraction_failure(record, error)
                continue
            feature_vectors.append(vector)
            label_list.append(label)
            family = record.get("family")
            family_list.append(family if family is not None else None)

    if invalid_label_count:
        return {
            "status": STATUS_BLOCKED_BY_LABEL_VALIDATION,
            "reason": "invalid_or_missing_labels",
            "message": (
                f"{invalid_label_count} of {sample_count} records have a missing or "
                "non-binary label; refusing to evaluate."
            ),
            "invalid_label_count": invalid_label_count,
            "invalid_label_examples": invalid_label_examples,
            "samples_raw": sample_count,
        }

    if deduplicate:
        conflicts = {sha: vals for sha, vals in label_sets.items() if len(vals) > 1}
        if conflicts:
            examples = [
                {"sha256": sha, "labels": sorted(vals)}
                for sha, vals in sorted(conflicts.items())[:5]
            ]
            return {
                "status": STATUS_BLOCKED_LABEL_CONFLICT,
                "reason": "conflicting_labels",
                "message": (
                    f"{len(conflicts)} sha256 identities have conflicting labels; "
                    "refusing to pick one arbitrarily."
                ),
                "conflicting_identities": len(conflicts),
                "conflict_examples": examples,
                "samples_raw": sample_count,
            }
        feature_vectors = [features[sha] for sha in order]
        label_list = [labels[sha] for sha in order]
        family_list = [families[sha] for sha in order]
    else:
        duplicate_count = 0
        missing_sha_count = 0

    attributed = sum(1 for family in family_list if family is not None)
    return {
        "status": STATUS_EVALUATED,
        "feature_vectors": feature_vectors,
        "labels": np.array(label_list, dtype=int),
        "families": np.array(
            [family if family is not None else "unknown" for family in family_list],
            dtype=object,
        ),
        "family_attribution": {
            "attributed": attributed,
            "unknown": len(family_list) - attributed,
        },
        "samples_raw": sample_count,
        "samples_evaluated": len(feature_vectors),
        "duplicates_removed": duplicate_count,
        "missing_sha_count": missing_sha_count,
        "feature_extraction_failures": extraction_failures,
        "feature_extraction_failure_examples": extraction_failure_examples,
    }


def _optional_auc(
    labels: np.ndarray, scores: np.ndarray
) -> Tuple[Optional[float], Optional[float]]:
    """Return (ROC-AUC, PR-AUC), both None when only one class is present."""
    if len(np.unique(labels)) < 2:
        return None, None
    return float(roc_auc_score(labels, scores)), float(average_precision_score(labels, scores))


def _optional_mcc(labels: np.ndarray, predictions: np.ndarray) -> Optional[float]:
    """Return MCC, or None when a single class makes it undefined.

    A group in which every sample has the same true label has no negative
    (or no positive) examples, so MCC's denominator is zero and any number
    would be a convention rather than a measurement.
    """
    if len(np.unique(labels)) < 2:
        return None
    return float(matthews_corrcoef(labels, predictions))


def _format_metric(value: Optional[float]) -> str:
    return "undefined" if value is None else f"{value:.4f}"


def evaluate_format(
    format_name: str,
    model: Any,
    threshold: float = THRESHOLD,
    deduplicate: bool = False,
    heldout_only: bool = True,
    per_family: bool = False,
) -> Dict[str, Any]:
    """Evaluate the model on one format, validating contract compatibility."""
    config = DATASET_CONFIGS[format_name]

    # Check model compatibility first
    compat_result = _check_compatibility(format_name)
    if compat_result is not None:
        return compat_result

    if not get_test_files(format_name, heldout_only):
        return _blocked_result(
            format_name,
            STATUS_UNAVAILABLE,
            "dataset_files_missing",
            "No dataset files matched the configured pattern.",
        )

    collected = _collect_dataset(format_name, deduplicate, heldout_only)
    if collected["status"] != STATUS_EVALUATED:
        return _blocked_result(
            format_name,
            collected["status"],
            collected["reason"],
            collected["message"],
            **{k: v for k, v in collected.items() if k not in ("status", "reason", "message")},
        )

    if not collected["feature_vectors"]:
        return _blocked_result(
            format_name,
            STATUS_UNAVAILABLE,
            "no_evaluable_records",
            "Dataset files exist but contained no evaluable records.",
            samples_raw=collected["samples_raw"],
            feature_extraction_failures=collected["feature_extraction_failures"],
            feature_extraction_failure_examples=collected["feature_extraction_failure_examples"],
        )

    features = np.vstack(collected["feature_vectors"])
    labels = collected["labels"]
    families = collected["families"]

    if features.ndim != 2 or features.shape[1] != len(FEATURE_NAMES):
        return _blocked_result(
            format_name,
            STATUS_BLOCKED_BY_FEATURE_CONTRACT,
            "feature_contract_dimension_mismatch",
            (
                f"Extracted feature width {features.shape[1]} does not match "
                f"contract width {len(FEATURE_NAMES)}."
            ),
            samples_raw=collected["samples_raw"],
        )

    # Batch inference. predict_proba[:, 1] is the malicious probability.
    probabilities: List[float] = []
    for start in range(0, len(features), BATCH_SIZE):
        batch = features[start : start + BATCH_SIZE]
        batch_proba = np.asarray(model.predict_proba(batch))[:, 1]
        probabilities.extend(float(value) for value in batch_proba)

    probas = np.array(probabilities, dtype=np.float64)
    predictions = (probas >= threshold).astype(int)

    roc_auc, pr_auc = _optional_auc(labels, probas)
    cm = confusion_matrix(labels, predictions, labels=[0, 1])

    result: Dict[str, Any] = {
        "format": format_name,
        "status": STATUS_EVALUATED,
        "input_format": config["format"],
        "feature_contract": FEATURE_CONTRACT_VERSION,
        "samples_raw": collected["samples_raw"],
        "samples_evaluated": collected["samples_evaluated"],
        "duplicates_removed": collected["duplicates_removed"],
        "missing_sha_count": collected["missing_sha_count"],
        "feature_extraction_failures": collected["feature_extraction_failures"],
        "feature_extraction_failure_examples": collected["feature_extraction_failure_examples"],
        "row_accounting_balanced": (
            collected["samples_evaluated"]
            + collected["duplicates_removed"]
            + collected["feature_extraction_failures"]
            + collected["missing_sha_count"]
            == collected["samples_raw"]
        ),
        "deduplicated": deduplicate,
        "heldout_only": heldout_only,
        "labels": {
            "malicious": int(np.sum(labels)),
            "benign": int(len(labels) - np.sum(labels)),
        },
        "metrics": {
            "accuracy": float(accuracy_score(labels, predictions)),
            "precision": float(precision_score(labels, predictions, zero_division=0)),
            "recall": float(recall_score(labels, predictions, zero_division=0)),
            "f1": float(f1_score(labels, predictions, zero_division=0)),
            "roc_auc": roc_auc,
            "pr_auc": pr_auc,
            "mcc": _optional_mcc(labels, predictions),
        },
        "confusion_matrix": {
            "tp": int(cm[1, 1]),
            "tn": int(cm[0, 0]),
            "fp": int(cm[0, 1]),
            "fn": int(cm[1, 0]),
        },
        "threshold": threshold,
        "family_attribution": collected["family_attribution"],
    }

    if per_family:
        family_results = {}
        skipped_small = 0
        for family in sorted(np.unique(families)):
            mask = families == family
            if int(np.sum(mask)) < MIN_FAMILY_SAMPLES:
                skipped_small += 1
                continue
            family_labels = labels[mask]
            family_probas = probas[mask]
            family_predictions = predictions[mask]
            family_roc_auc, family_pr_auc = _optional_auc(family_labels, family_probas)
            family_cm = confusion_matrix(family_labels, family_predictions, labels=[0, 1])
            family_results[str(family)] = {
                "samples": int(np.sum(mask)),
                "labels": {
                    "malicious": int(np.sum(family_labels)),
                    "benign": int(np.sum(~family_labels.astype(bool))),
                },
                "metrics": {
                    "accuracy": float(accuracy_score(family_labels, family_predictions)),
                    "precision": float(
                        precision_score(family_labels, family_predictions, zero_division=0)
                    ),
                    "recall": float(
                        recall_score(family_labels, family_predictions, zero_division=0)
                    ),
                    "f1": float(f1_score(family_labels, family_predictions, zero_division=0)),
                    "roc_auc": family_roc_auc,
                    "pr_auc": family_pr_auc,
                    "mcc": _optional_mcc(family_labels, family_predictions),
                },
                "confusion_matrix": {
                    "tp": int(family_cm[1, 1]),
                    "tn": int(family_cm[0, 0]),
                    "fp": int(family_cm[0, 1]),
                    "fn": int(family_cm[1, 0]),
                },
            }
        result["per_family"] = family_results
        result["families_below_min_samples"] = skipped_small

    return result


def compute_model_info(registry: ModelRegistry) -> Dict[str, Any]:
    """Extract model identification and contract information."""
    record = registry.load("xgboost", version="1.0")
    if not record:
        return {}

    model_path = Path("models/xgboost_v1.0.joblib")
    sidecar_path = Path("models/xgboost_v1.0.json")

    model_sha256 = (
        hashlib.sha256(model_path.read_bytes()).hexdigest() if model_path.exists() else None
    )
    sidecar_sha256 = (
        hashlib.sha256(sidecar_path.read_bytes()).hexdigest() if sidecar_path.exists() else None
    )

    return {
        "model_name": record.name,
        "model_version": record.version,
        "model_type": record.model_type,
        "model_sha256": model_sha256,
        "sidecar_sha256": sidecar_sha256,
        "feature_names_count": len(record.feature_names),
        "target_analyzer": record.target_analyzer,
        "provenance": record.provenance,
    }


def _overall_status(format_results: Dict[str, Dict[str, Any]], deduplicate: bool) -> str:
    if not format_results:
        return "unavailable"
    statuses = [result["status"] for result in format_results.values()]
    evaluated = [status for status in statuses if status == STATUS_EVALUATED]
    if not evaluated:
        if all(status == STATUS_UNAVAILABLE for status in statuses):
            return "unavailable"
        return "blocked"
    if len(evaluated) != len(statuses):
        return "complete_with_limitations"
    return "canonical_complete" if deduplicate else "raw_reproduced"


def run_evaluation(
    formats: List[str],
    deduplicate: bool,
    heldout_only: bool,
    output_dir: Path,
    per_family: bool = False,
) -> Dict[str, Any]:
    """Run evaluation on specified formats."""
    model, registry = load_model()
    model_info = compute_model_info(registry)

    format_results: Dict[str, Dict[str, Any]] = {}
    for format_name in formats:
        if format_name not in DATASET_CONFIGS:
            print(f"WARNING: Unknown format '{format_name}', skipping")
            continue

        print(f"\nEvaluating {format_name}...")
        result = evaluate_format(
            format_name, model, THRESHOLD, deduplicate, heldout_only, per_family
        )
        format_results[format_name] = result

        if result["status"] != STATUS_EVALUATED:
            print(f"  {result['status']}: {result['message']}")
            continue

        metrics = result["metrics"]
        print(
            f"  Accuracy: {metrics['accuracy']:.4f}, "
            f"Precision: {metrics['precision']:.4f}, "
            f"Recall: {metrics['recall']:.4f}, F1: {metrics['f1']:.4f}, "
            f"ROC-AUC: {_format_metric(metrics['roc_auc'])}, "
            f"MCC: {_format_metric(metrics['mcc'])}"
        )
        cm = result["confusion_matrix"]
        print(f"  CM: TP={cm['tp']}, TN={cm['tn']}, FP={cm['fp']}, FN={cm['fn']}")

    return {
        "evaluation_timestamp": datetime.now(timezone.utc).isoformat(),
        "status": _overall_status(format_results, deduplicate),
        "evaluation_mode": "synthetic_public_benchmark",
        "authorized_real": False,
        "model": model_info,
        "threshold": THRESHOLD,
        "deduplicated": deduplicate,
        "heldout_only": heldout_only,
        "formats": format_results,
    }


def _write_format_markdown(handle: Any, fmt: str, result: Dict[str, Any]) -> None:
    handle.write(f"### {fmt}\n\n")
    if result["status"] != STATUS_EVALUATED:
        handle.write(f"**Status:** `{result['status']}`\n\n")
        handle.write(f"**Reason:** `{result['reason']}`\n\n")
        handle.write(f"{result['message']}\n\n")
        return

    handle.write(f"- **Status:** `{result['status']}`\n")
    handle.write(f"- **Samples (raw):** {result['samples_raw']:,}\n")
    handle.write(f"- **Samples (evaluated):** {result['samples_evaluated']:,}\n")
    handle.write(f"- **Duplicates removed:** {result['duplicates_removed']:,}\n")
    handle.write(f"- **Missing sha256:** {result['missing_sha_count']:,}\n")
    handle.write(f"- **Feature extraction failures:** {result['feature_extraction_failures']:,}\n")
    handle.write(
        "- **Row accounting:** raw = evaluated + duplicates + extraction failures "
        f"+ missing sha256 "
        f"({'balanced' if result.get('row_accounting_balanced') else 'MISMATCH'})\n"
    )
    handle.write(f"- **Deduplicated:** {result['deduplicated']}\n")
    handle.write(f"- **Heldout Only:** {result['heldout_only']}\n")
    handle.write(
        f"- **Labels:** Malicious={result['labels']['malicious']:,}, "
        f"Benign={result['labels']['benign']:,}\n"
    )
    attribution = result["family_attribution"]
    handle.write(
        f"- **Family attribution:** attributed={attribution['attributed']:,}, "
        f"unknown={attribution['unknown']:,}\n\n"
    )

    metrics = result["metrics"]
    handle.write("| Metric | Value |\n|--------|-------|\n")
    for key in ("accuracy", "precision", "recall", "f1", "roc_auc", "pr_auc", "mcc"):
        handle.write(f"| {key} | {_format_metric(metrics[key])} |\n")
    handle.write("\n")

    cm = result["confusion_matrix"]
    handle.write("**Confusion Matrix**\n\n")
    handle.write("| | Predicted Benign | Predicted Malicious |\n")
    handle.write("|---|---|---|\n")
    handle.write(f"| Actual Benign | {cm['tn']:,} | {cm['fp']:,} |\n")
    handle.write(f"| Actual Malicious | {cm['fn']:,} | {cm['tp']:,} |\n\n")

    if result.get("per_family"):
        families_by_size = sorted(
            result["per_family"].items(),
            key=lambda item: (-item[1]["samples"], item[0]),
        )
        shown = families_by_size[:MAX_FAMILIES_IN_REPORT]
        omitted = len(families_by_size) - len(shown)

        handle.write("**Per-Family Breakdown**\n\n")
        handle.write(
            "EMBER2024 family metadata is attached to malware submissions "
            "only, so benign rows and rows without metadata fall into "
            "`unknown`. Groups with a single class have undefined ROC-AUC "
            "and MCC.\n\n"
        )
        handle.write("| Family | Samples | Accuracy | Precision | Recall | F1 | ROC-AUC | MCC |\n")
        handle.write("|--------|---------|----------|-----------|--------|-----|---------|-----|\n")
        for family, family_result in shown:
            family_metrics = family_result["metrics"]
            handle.write(
                f"| {family} | {family_result['samples']:,} | "
                f"{family_metrics['accuracy']:.4f} | "
                f"{family_metrics['precision']:.4f} | "
                f"{family_metrics['recall']:.4f} | "
                f"{family_metrics['f1']:.4f} | "
                f"{_format_metric(family_metrics['roc_auc'])} | "
                f"{_format_metric(family_metrics['mcc'])} |\n"
            )
        handle.write(
            f"\nShowing the {len(shown)} largest families by sample count; "
            f"{omitted} further families are omitted here and remain in the "
            "JSON payload.\n"
        )
        handle.write(
            f"Families below {MIN_FAMILY_SAMPLES} samples omitted: "
            f"{result.get('families_below_min_samples', 0)}\n\n"
        )


def write_results(results: Dict[str, Any], output_dir: Path) -> Tuple[Path, Path]:
    """Write JSON and Markdown reports."""
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    json_path = output_dir / f"evaluation_{timestamp}.json"
    md_path = output_dir / f"evaluation_{timestamp}.md"

    with open(json_path, "w", encoding="utf-8") as handle:
        json.dump(results, handle, indent=2, allow_nan=False)

    with open(md_path, "w", encoding="utf-8") as handle:
        handle.write("# MalGuard AI Evaluation Report\n\n")
        handle.write(f"**Generated:** {results['evaluation_timestamp']}\n\n")
        handle.write(f"**Overall status:** `{results['status']}`\n\n")
        handle.write(
            f"**Evaluation mode:** `{results['evaluation_mode']}` "
            f"(authorized_real={results['authorized_real']})\n\n"
        )

        model = results["model"]
        handle.write("## Model\n\n")
        handle.write(f"- **Name:** {model.get('model_name', 'unknown')}\n")
        handle.write(f"- **Version:** {model.get('model_version', 'unknown')}\n")
        handle.write(f"- **Type:** {model.get('model_type', 'unknown')}\n")
        handle.write(f"- **SHA256:** {model.get('model_sha256', 'unknown')}\n")
        handle.write(
            f"- **Feature Contract:** {FEATURE_CONTRACT_VERSION} ({len(FEATURE_NAMES)} features)\n"
        )
        handle.write(f"- **Threshold:** {results['threshold']}\n\n")

        handle.write("## Evaluation Configuration\n\n")
        handle.write(f"- **Deduplicated:** {results['deduplicated']}\n")
        handle.write(f"- **Heldout Only:** {results['heldout_only']}\n")
        handle.write(f"- **Threshold:** {results['threshold']}\n\n")

        handle.write("## Results by Format\n\n")
        for fmt, result in results["formats"].items():
            _write_format_markdown(handle, fmt, result)

        handle.write("## Scope and Limitations\n\n")
        handle.write(
            f"- Formats implementing the {FEATURE_CONTRACT_VERSION} feature "
            "contract are evaluated; formats that cannot fill the contract are "
            "refused with a specific blocked status.\n"
        )
        handle.write(
            "- APK and PDF are supported by the universal contract (PE-only "
            "structural features are zero-filled for non-PE formats) and are "
            "evaluated when dataset validation passes.\n"
        )
        handle.write(
            "- Metrics describe this public benchmark population; they are not a "
            "claim about any private or production corpus.\n"
        )
        handle.write(
            "- Threshold is fixed at the rebaseline value and was not tuned on "
            "these evaluation records.\n"
        )
        handle.write(
            "- Training-split identities are not available locally, so leakage "
            "freedom relative to the original training set is unverified.\n"
        )
        handle.write(
            "- Duplicate rows are collapsed by sha256 only when deduplication is "
            "enabled; label conflicts are refused, not resolved.\n"
        )
        handle.write(
            "- Undefined metrics (single-class ROC-AUC / PR-AUC / MCC) are "
            "reported as `undefined`, never as zero.\n"
        )
        handle.write(
            "- Malformed records that cannot fill the feature contract are "
            "excluded and counted, not zero-filled.\n"
        )
        handle.write(f"- Model: xgboost v1.0 (SHA256: {model.get('model_sha256', 'unknown')})\n")

    return json_path, md_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Canonical MalGuard AI evaluation")
    parser.add_argument(
        "--formats",
        nargs="+",
        default=["Win32", "Win64", "Dot_Net", "APK", "PDF"],
        choices=list(DATASET_CONFIGS.keys()),
        help="Formats to evaluate",
    )
    parser.add_argument(
        "--deduplicate",
        action="store_true",
        help="Enable SHA256-based deduplication",
    )
    parser.add_argument(
        "--heldout-only",
        action="store_true",
        default=True,
        help="Evaluate only heldout test split (weeks 1-6 for PE)",
    )
    parser.add_argument(
        "--no-heldout-only",
        action="store_false",
        dest="heldout_only",
        help="Evaluate all weeks",
    )
    parser.add_argument(
        "--per-family",
        action="store_true",
        help="Enable per-family breakdown",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("evaluation_results"),
        help="Output directory for reports",
    )
    parser.add_argument(
        "--format",
        choices=["json", "markdown", "both"],
        default="both",
        help="Output format",
    )

    args = parser.parse_args()

    results = run_evaluation(
        formats=args.formats,
        deduplicate=args.deduplicate,
        heldout_only=args.heldout_only,
        output_dir=args.output_dir,
        per_family=args.per_family,
    )

    if args.format in ("json", "both"):
        json_path, md_path = write_results(results, args.output_dir)
        print(f"\nResults written to {json_path} and {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
