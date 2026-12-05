"""Train, register and activate the four dedicated Word/Excel OOXML candidates.

Each format gets its own artifact, schema contract, threshold, evaluation report
and target analyzer. Nothing here shares a model across formats, and no threshold
is invented: every number in a sidecar comes from the recorded split the dataset
builder wrote.

Activation policy (recorded, not assumed)
-----------------------------------------
A candidate is served with full enforcement only when its held-out test split has
at least 100 benign and 20 malicious rows, MCC >= 0.50 and FPR <= 0.05. Otherwise
it is still activated, but in ``report_only`` mode: the real inference path runs,
the score and would-be verdict are recorded, and nothing is enforced. Weak support
does not block activation; it blocks pretending the evidence is stronger than it
is.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from experiments.office_dedicated_candidates.common import EXPERIMENT, FORMATS  # noqa: E402
from malguard.ml.ooxml_document_schema import SCHEMA_BY_SUBTYPE  # noqa: E402
from malguard.ml.registry.model_registry import (  # noqa: E402
    ModelIdentity,
    ModelRegistry,
)

SEED = 20261118
VERSION = "0.1.0"
DATASETS = EXPERIMENT / "datasets"
MANIFESTS = EXPERIMENT / "manifests"
REPORTS = EXPERIMENT / "reports"
ARTIFACTS = EXPERIMENT / "artifacts"

SUPPORTED_EXTENSIONS = {
    "docx": [".docx"],
    "docm": [".docm"],
    "xlsx": [".xlsx"],
    "xlsm": [".xlsm"],
}

TARGET = {fmt: f"{fmt}_ooxml" for fmt in FORMATS}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _json_safe(value: Any) -> Any:
    """Replace NaN/inf with None so the sidecar stays valid JSON."""
    if isinstance(value, dict):
        return {k: _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, (np.floating, float)):
        return None if not math.isfinite(float(value)) else float(value)
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, np.bool_):
        return bool(value)
    return value


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(_json_safe(payload), handle, indent=2)
    os.replace(tmp, path)


def _binary_metrics(y_true: np.ndarray, scores: np.ndarray, threshold: float) -> dict[str, Any]:
    from sklearn.metrics import (
        average_precision_score,
        brier_score_loss,
        confusion_matrix,
        matthews_corrcoef,
        roc_auc_score,
    )

    y_pred = (scores >= threshold).astype(np.int8)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    n = int(len(y_true))
    positives = int(y_true.sum())
    negatives = n - positives
    accuracy = (tp + tn) / n if n else None
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / positives if positives else None
    specificity = tn / negatives if negatives else None
    fpr = fp / negatives if negatives else None
    fnr = fn / positives if positives else None
    f1 = 2 * precision * recall / (precision + recall) if precision and recall else None
    npv = tn / (tn + fn) if (tn + fn) else None
    balanced = (recall + specificity) / 2 if recall is not None and specificity is not None else None
    mcc = float(matthews_corrcoef(y_true, y_pred)) if len(set(y_true.tolist())) > 1 else None
    try:
        roc_auc = float(roc_auc_score(y_true, scores)) if len(set(y_true.tolist())) > 1 else None
    except ValueError:
        roc_auc = None
    try:
        avg_precision = (
            float(average_precision_score(y_true, scores))
            if len(set(y_true.tolist())) > 1
            else None
        )
    except ValueError:
        avg_precision = None
    brier = float(brier_score_loss(y_true, scores)) if n else None
    return {
        "threshold": float(threshold),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "roc_auc": roc_auc,
        "average_precision": avg_precision,
        "brier_score": brier,
        "mcc": mcc,
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "specificity": specificity,
        "balanced_accuracy": balanced,
        "negative_predictive_value": npv,
        "confusion_matrix": {"tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn)},
        "sample_count": n,
        "malicious_count": positives,
        "benign_count": negatives,
    }


def _select_threshold(y_true: np.ndarray, scores: np.ndarray) -> tuple[float, dict[str, Any]]:
    """Validation MCC, with deterministic tie-breaking toward lower FPR."""
    from sklearn.metrics import matthews_corrcoef

    if len(set(y_true.tolist())) < 2:
        return 0.5, {
            "objective": "fallback_0.5",
            "reason": "validation split contains a single class",
            "val_mcc": None,
        }
    candidates = sorted({float(v) for v in np.unique(np.round(scores, 10))} | {1.0})
    best_threshold = 0.5
    best_key = (-2.0, 0.0, 0.0)
    for threshold in candidates:
        predicted = (scores >= threshold).astype(np.int8)
        mcc = float(matthews_corrcoef(y_true, predicted))
        negatives = int((y_true == 0).sum())
        fp = int(((predicted == 1) & (y_true == 0)).sum())
        fpr = fp / negatives if negatives else 0.0
        # Higher MCC wins; equal MCC prefers lower FPR; then the higher threshold.
        key = (mcc, -fpr, threshold)
        if key > best_key:
            best_key = key
            best_threshold = threshold
    if best_key[0] <= 0.0:
        # No threshold separated the validation classes. Returning the highest
        # candidate (often exactly 1.0) would look like a conservative operating
        # point while actually guaranteeing zero positive predictions -- a
        # degenerate rule disguised as calibration. Fall back to 0.5 and record
        # that the model has no measured discrimination.
        return 0.5, {
            "objective": "fallback_0.5",
            "reason": (
                "validation MCC did not exceed 0 at any threshold; the model has no "
                "measured discrimination and a 1.0 threshold would hide that behind "
                "a no-positive rule"
            ),
            "val_mcc": best_key[0],
            "val_fpr_at_choice": -best_key[1],
            "candidate_thresholds": len(candidates),
        }
    return best_threshold, {
        "objective": "validation_mcc",
        "val_mcc": best_key[0],
        "val_fpr_at_choice": -best_key[1],
        "candidate_thresholds": len(candidates),
    }


def _evaluate_auxiliary(
    fmt: str, threshold: float, model, names: list[str]
) -> dict[str, Any]:
    path = DATASETS / f"{fmt}_auxiliary.npz"
    if not path.exists():
        return {}
    data = np.load(path, allow_pickle=False)
    X = data["X"]
    classes = data["label_class"].astype(str)
    if not len(X):
        return {}
    scores = model.predict_proba(X)[:, 1]
    result: dict[str, Any] = {}
    for label_class in sorted(set(classes.tolist())):
        mask = classes == label_class
        flagged = int((scores[mask] >= threshold).sum())
        result[label_class] = {
            "n": int(mask.sum()),
            "flagged_at_threshold": flagged,
            "flag_rate": float(flagged / mask.sum()) if mask.sum() else None,
            "mean_score": float(scores[mask].mean()),
            "max_score": float(scores[mask].max()),
        }
    return result


def _policy(
    fmt: str, test: dict[str, Any]
) -> tuple[bool, dict[str, Any]]:
    """Return ``report_only`` and the evidence used to decide."""
    n_benign = int(test.get("benign_count") or 0)
    n_malicious = int(test.get("malicious_count") or 0)
    mcc = test.get("mcc")
    fpr = test.get("false_positive_rate")
    recall = test.get("recall")
    reasons: list[str] = []
    if n_benign < 100:
        reasons.append(f"held-out benign support is {n_benign}, below the 100-row enforcement floor")
    if n_malicious < 20:
        reasons.append(
            f"held-out malicious support is {n_malicious}, below the 20-row enforcement floor"
        )
    if mcc is None or mcc < 0.50:
        reasons.append(f"held-out MCC is {mcc}, below the 0.50 enforcement floor")
    if fpr is None or fpr > 0.05:
        reasons.append(f"held-out FPR is {fpr}, above the 0.05 enforcement ceiling")
    if recall is None or recall < 0.70:
        reasons.append(f"held-out recall is {recall}, below the 0.70 enforcement floor")
    report_only = bool(reasons)
    return report_only, {
        "report_only": report_only,
        "mode": "report_only" if report_only else "full_enforcement",
        "criteria": {
            "min_benign": 100,
            "min_malicious": 20,
            "min_mcc": 0.50,
            "max_fpr": 0.05,
            "min_recall": 0.70,
        },
        "observed": {
            "benign": n_benign,
            "malicious": n_malicious,
            "mcc": mcc,
            "fpr": fpr,
            "recall": recall,
        },
        "reasons": reasons,
    }


def _dataset_identity(fmt: str, manifest: dict[str, Any]) -> str:
    counts = manifest["counts"]
    return (
        f"Dedicated {fmt.upper()} OOXML corpus from local project datasets "
        f"(CIC-Trap4Phish 2025, MalwareBazaar OOXML, Govdocs1/Follow-up, "
        f"NapierOne, DikeDataset); SHA-256 deduplicated, family-aware split, "
        f"trainable benign={counts['benign']} malicious={counts['high_malicious']}; "
        f"manifest digest {manifest['dataset_manifest_digest']}"
    )


def _defects(fmt: str, manifest: dict[str, Any]) -> list[str]:
    defects = [
        "metrics are training-time measurements on the recorded split; not independently reproduced",
        "source labels are corpus/directory derived, not per-sample AV ground truth",
    ]
    if fmt == "docx":
        defects.append(
            "benign population is dominated by CIC template families and synthetic NapierOne documents; real-world benign diversity is limited"
        )
        defects.append("held-out malicious support is small (4 rows), so recall has a wide confidence interval")
    elif fmt == "docm":
        defects.append("only 3 benign DOCM files exist locally; benign false-positive rate is not estimable")
        defects.append("macro-enabled Word files that declare no macros are structurally DOCX and are routed there")
    elif fmt == "xlsx":
        defects.append("benign population is dominated by CIC spreadsheet templates; real-world benign diversity is limited")
    elif fmt == "xlsm":
        defects.append("only 20 benign XLSM files exist locally; benign false-positive rate has a wide confidence interval")
        defects.append("XLM-only macro sheets are routed here by structural macro evidence, not by extension")
    return defects


def _train_one(fmt: str, registry: ModelRegistry, overwrite: bool) -> dict[str, Any]:
    import joblib
    import xgboost as xgb

    schema = SCHEMA_BY_SUBTYPE[fmt]
    names = list(schema.feature_names)
    manifest = json.loads((MANIFESTS / f"{fmt}_manifest.json").read_text(encoding="utf-8"))
    data = np.load(DATASETS / f"{fmt}_features.npz", allow_pickle=False)
    X = data["X"]
    y = data["y"].astype(np.int8)
    split = data["split"].astype(str)

    train = split == "train"
    val = split == "val"
    test = split == "test"
    if not train.any() or not val.any() or not test.any():
        raise RuntimeError(f"{fmt}: split is empty (train={train.sum()} val={val.sum()} test={test.sum()})")

    positives = int(y[train].sum())
    negatives = int(len(y[train]) - positives)
    scale_pos_weight = min(max(negatives / positives, 1.0), 10.0) if positives else 1.0

    params = {
        "n_estimators": 400,
        "max_depth": 4,
        "learning_rate": 0.06,
        "min_child_weight": 2,
        "subsample": 0.9,
        "colsample_bytree": 0.85,
        "reg_lambda": 1.0,
        "tree_method": "hist",
        "eval_metric": "logloss",
        "early_stopping_rounds": 50,
        "random_state": SEED,
        "n_jobs": 4,
        "scale_pos_weight": scale_pos_weight,
    }
    model = xgb.XGBClassifier(**params)
    model.fit(X[train], y[train], eval_set=[(X[val], y[val])], verbose=False)

    val_scores = model.predict_proba(X[val])[:, 1]
    threshold, threshold_meta = _select_threshold(y[val], val_scores)
    val_metrics = _binary_metrics(y[val], val_scores, threshold)
    test_scores = model.predict_proba(X[test])[:, 1]
    test_metrics = _binary_metrics(y[test], test_scores, threshold)
    auxiliary = _evaluate_auxiliary(fmt, threshold, model, names)
    report_only, policy = _policy(fmt, test_metrics)

    by_source_test: dict[str, dict[str, Any]] = {}
    test_rows = manifest["samples"]
    test_hashes = set(map(str, data["sha256"][test]))
    for row in test_rows:
        if row["sha256"] not in test_hashes:
            continue
        bucket = by_source_test.setdefault(
            f"{row['dataset']}:{row['label_class']}",
            {"n": 0, "malicious": 0, "benign": 0, "scores": []},
        )
        bucket["n"] += 1
        bucket["malicious" if row["label_class"] == "high_malicious" else "benign"] += 1
    # Map test scores back by hash order for per-source summaries.
    score_by_hash = {
        str(h): float(s) for h, s in zip(data["sha256"][test], test_scores)
    }
    for row in test_rows:
        if row["sha256"] not in score_by_hash:
            continue
        by_source_test[
            f"{row['dataset']}:{row['label_class']}"
        ].setdefault("_scores", []).append(score_by_hash[row["sha256"]])
    for bucket in by_source_test.values():
        scores = bucket.pop("_scores", [])
        flagged = sum(1 for s in scores if s >= threshold)
        bucket["flagged_at_threshold"] = int(flagged)
        bucket["flag_rate"] = float(flagged / len(scores)) if scores else None

    feature_schema_sha256 = _sha256_text("\n".join(names))
    trained_at = _now()
    artifact_filename = f"{fmt}_candidate_v{VERSION}.joblib"
    artifact_path = ARTIFACTS / artifact_filename
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    payload = {
        "estimator": model,
        "feature_names": names,
        "threshold": threshold,
        "seed": SEED,
        "format": fmt,
        "schema_id": schema.schema_id,
        "trained_at": trained_at,
    }
    joblib.dump(payload, str(artifact_path))
    artifact_sha = hashlib.sha256(artifact_path.read_bytes()).hexdigest()

    report = {
        "format": fmt,
        "candidate": f"{fmt}_candidate",
        "version": VERSION,
        "target_analyzer": TARGET[fmt],
        "schema_label": schema.label,
        "schema_id": schema.schema_id,
        "feature_schema_sha256": feature_schema_sha256,
        "feature_count": len(names),
        "feature_names": names,
        "dataset_manifest_digest": manifest["dataset_manifest_digest"],
        "dataset_identity": _dataset_identity(fmt, manifest),
        "split": {
            "strategy": "family-aware, class-stratified 70/15/15",
            "seed": SEED,
            "counts": {
                "train": int(train.sum()),
                "val": int(val.sum()),
                "test": int(test.sum()),
            },
            "by_class": manifest["by_split_class"],
            "groups": manifest["counts"]["groups"],
        },
        "training": {
            "model_type": "xgboost",
            "params": params,
            "selected_rounds": int(getattr(model, "best_iteration", 0) or 0),
            "scale_pos_weight": scale_pos_weight,
            "trained_at": trained_at,
        },
        "threshold": threshold,
        "threshold_selection": threshold_meta,
        "calibration": {
            "method": "none",
            "probabilities": "raw XGBoost margin transformed by the logistic link",
            "note": (
                "no post-hoc calibrator is fitted; the validation split is used to "
                "select a decision threshold, so fitting a calibrator on the same "
                "split would leak selection into the score. Probabilities are "
                "decision scores, not calibrated risk estimates."
            ),
        },
        "validation_metrics": val_metrics,
        "test_metrics": test_metrics,
        "auxiliary_metrics": auxiliary,
        "test_by_source": by_source_test,
        "activation_policy": policy,
        "artifact": {
            "path": str(artifact_path),
            "sha256": artifact_sha,
        },
        "label_policy": manifest["label_policy"],
        "label_distribution": {
            "benign": manifest["counts"]["benign"],
            "high_malicious": manifest["counts"]["high_malicious"],
            "auxiliary_by_class": manifest["counts"]["auxiliary_by_class"],
        },
        "defects": _defects(fmt, manifest),
    }
    _atomic_write_json(REPORTS / f"{fmt}_training_report.json", report)

    provenance = {
        "dataset_manifest_digest": manifest["dataset_manifest_digest"],
        "dataset_identity": report["dataset_identity"],
        "training_config": {
            "model_type": "xgboost",
            "selected_candidate": "xgboost_binary",
            "params": params,
            "seed": SEED,
            "split": "family-aware, class-stratified 70/15/15",
            "threshold": threshold,
            "threshold_policy": threshold_meta["objective"],
            "early_stopping_rounds": 50,
            "selected_rounds": int(getattr(model, "best_iteration", 0) or 0),
        },
        "evaluation_report": {
            "dataset_identity": report["dataset_identity"],
            "test_metrics": test_metrics,
            "validation_metrics": val_metrics,
            "auxiliary_metrics": auxiliary,
            "held_out_test_read_count": 1,
            "test_used_for_selection": False,
            "split_manifest": f"experiments/office_dedicated_candidates/split_manifests/{fmt}_split.json",
        },
        "trained_at": trained_at,
        "random_seed": SEED,
        "feature_schema_sha256": feature_schema_sha256,
        "contract_schema_id": schema.schema_id,
        "schema_id": schema.schema_id,
        "feature_extractor": schema.extractor,
        "label_sources": {
            "benign": manifest["counts"]["benign"],
            "high_malicious": manifest["counts"]["high_malicious"],
            "auxiliary_by_class": manifest["counts"]["auxiliary_by_class"],
        },
        "security": "static-only bounded OPC inspection; no member executed",
        "split_description": "family-aware, class-stratified 70/15/15; groups never cross splits",
        "test_row_count": int(test.sum()),
        "worst_evidence_class": "C",
        "defects": report["defects"],
        "to_reach_a": [
            "reproduce the recorded split manifest in a clean environment",
            "obtain independent, AV-confirmed benign and malicious samples outside the source corpora",
        ],
        "metrics": {
            **{
                key: {
                    "value": test_metrics[key],
                    "evidence_class": "C",
                    "scope": "held-out test split recorded in split_manifests",
                    "evidence": f"experiments/office_dedicated_candidates/reports/{fmt}_training_report.json",
                    "note": "training-time evaluation; not independently reproduced",
                }
                for key in ("mcc", "false_positive_rate", "recall", "f1", "roc_auc")
            },
            # The capability reader derives per-format evidence from
            # ``<permitted-format>_test_<metric>`` keys. The permitted format for
            # this contract is ``ooxml``, so these are the keys that make the
            # sidecar's evaluated-on axis a measurement rather than a claim.
            **{
                f"ooxml_test_{key}": {
                    "value": test_metrics[key],
                    "evidence_class": "C",
                    "scope": f"held-out {fmt} structural-subtype test split",
                    "evidence": f"experiments/office_dedicated_candidates/reports/{fmt}_training_report.json",
                    "note": "training-time evaluation; not independently reproduced",
                }
                for key in ("mcc", "false_positive_rate", "recall", "f1", "roc_auc")
            },
        },
    }

    record = registry.register(
        payload,
        name=f"{fmt}_candidate",
        version=VERSION,
        model_type="xgboost",
        target_analyzer=TARGET[fmt],
        feature_names=names,
        metrics={
            "test_mcc": test_metrics["mcc"],
            "test_fpr": test_metrics["false_positive_rate"],
            "test_recall": test_metrics["recall"],
            "test_f1": test_metrics["f1"],
            "test_roc_auc": test_metrics["roc_auc"],
        },
        provenance=provenance,
        overwrite=overwrite,
    )

    sidecar_path = Path(record.file_path).with_suffix(".json")
    meta = json.loads(sidecar_path.read_text(encoding="utf-8-sig"))
    meta.update(
        {
            "capability": f"{fmt}_ooxml_malware_detection",
            "feature_schema": schema.label,
            "feature_schema_id": schema.schema_id,
            "contract_schema_id": schema.schema_id,
            "n_features": len(names),
            "threshold": threshold,
            "threshold_objective": threshold_meta["objective"],
            "threshold_selection": threshold_meta,
            "calibration": report["calibration"],
            "validation_metrics": val_metrics,
            "test_metrics": test_metrics,
            "auxiliary_metrics": auxiliary,
            "class_names": ["benign", "malicious"],
            "label_mapping": {"benign": 0, "malicious": 1},
            "experimental": True,
            "status": "active_report_only" if report_only else "active",
            "report_only": report_only,
            "activation_policy": policy,
            "supported_extensions": SUPPORTED_EXTENSIONS[fmt],
            "routing_contract": {
                "file_type": "ooxml",
                "structural_subtype": fmt,
                "target_analyzer": TARGET[fmt],
                "exclusive": True,
            },
            "note": (
                f"Dedicated {fmt.upper()} OOXML candidate. Scores only packages whose "
                f"structure resolves to the {fmt} subtype; extension alone does not "
                f"select this model. "
                + (
                    "Report-only: evidence floors not met, so the score is recorded "
                    "without enforcement."
                    if report_only
                    else "Full enforcement: held-out evidence floors met."
                )
            ),
        }
    )
    _atomic_write_json(sidecar_path, meta)

    # Activation is a separate explicit decision, per register()'s contract.
    registry.activate_exact(
        ModelIdentity(
            name=f"{fmt}_candidate",
            version=VERSION,
            target_analyzer=TARGET[fmt],
        )
    )
    registry.refresh()
    active = registry.get_active_for_analyzer(TARGET[fmt])
    if active is None or active.name != f"{fmt}_candidate":
        raise RuntimeError(f"{fmt}: activation did not make the candidate the sole active model")

    # Stamp the activation record after the registry has written is_active=true.
    meta = json.loads(sidecar_path.read_text(encoding="utf-8-sig"))
    meta["activation"] = {
        "activated_at": _now(),
        "mode": "report_only" if report_only else "full_enforcement",
        "artifact_sha256": meta["provenance"]["artifact_sha256"],
        "previous_mode": None,
        "reason": (
            "weak-support activation policy: candidate is active and scored on real "
            "uploads, but enforcement is withheld until evidence floors are met"
            if report_only
            else "held-out evidence floors met; full enforcement"
        ),
    }
    _atomic_write_json(sidecar_path, meta)
    registry.refresh()

    final = registry.load(f"{fmt}_candidate", VERSION)
    if final is None:
        raise RuntimeError(f"{fmt}: cannot read back the registered candidate")
    report["registration"] = {
        "artifact_path": final.file_path,
        "sidecar_path": str(sidecar_path),
        "artifact_sha256": json.loads(
            sidecar_path.read_text(encoding="utf-8-sig")
        )["provenance"]["artifact_sha256"],
        "sidecar_sha256": hashlib.sha256(sidecar_path.read_bytes()).hexdigest(),
        "is_active": bool(
            json.loads(sidecar_path.read_text(encoding="utf-8-sig")).get("is_active")
        ),
        "report_only": report_only,
        "mode": "report_only" if report_only else "full_enforcement",
    }
    _atomic_write_json(REPORTS / f"{fmt}_training_report.json", report)

    print(
        f"{fmt}: trained {len(names)} features; threshold={threshold:.6f}; "
        f"test MCC={test_metrics['mcc']} FPR={test_metrics['false_positive_rate']} "
        f"recall={test_metrics['recall']}; "
        f"{'REPORT-ONLY' if report_only else 'FULL ENFORCEMENT'}"
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--formats", nargs="*", default=list(FORMATS))
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args()
    registry = ModelRegistry()
    REPORTS.mkdir(parents=True, exist_ok=True)
    summary: dict[str, Any] = {}
    for fmt in args.formats:
        if fmt not in FORMATS:
            raise SystemExit(f"unknown format: {fmt}")
        summary[fmt] = _train_one(fmt, registry, overwrite=args.overwrite)
    _atomic_write_json(
        REPORTS / "training_summary.json",
        {
            "generated_utc": _now(),
            "formats": {
                fmt: {
                    "candidate": report["candidate"],
                    "version": report["version"],
                    "target_analyzer": report["target_analyzer"],
                    "schema_id": report["schema_id"],
                    "threshold": report["threshold"],
                    "test_metrics": report["test_metrics"],
                    "activation_policy": report["activation_policy"],
                    "registration": report["registration"],
                }
                for fmt, report in summary.items()
            },
        },
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
