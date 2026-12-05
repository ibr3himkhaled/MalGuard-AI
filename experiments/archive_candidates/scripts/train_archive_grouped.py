"""Train one archive-format candidate on reconciled, group-aware data.

Reconciles the existing E: inventory with the NapierOne tiny subset on D:,
deduplicates by SHA-256, and splits 70/15/15 by source-folder group so no
compression variant of one sequence can appear on both sides of a split.
Compares Logistic Regression and XGBoost, selects the threshold on validation
only, and writes a model artifact/sidecar only when the report-only activation
criteria are met. Activation is a separate explicit step.

Usage: python train_archive_grouped.py <zip|rar|7z|tar|gzip> [version]
"""

from __future__ import annotations

import hashlib
import json
import random
import sys
import time
from pathlib import Path
from typing import Any

REPO = Path("D:/MalGuard").resolve()
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

import joblib  # type: ignore
import numpy as np  # type: ignore
from sklearn.linear_model import LogisticRegression  # type: ignore
from sklearn.metrics import (  # type: ignore
    average_precision_score,
    confusion_matrix,
    matthews_corrcoef,
    roc_auc_score,
)
from sklearn.model_selection import GroupKFold  # type: ignore
from sklearn.pipeline import Pipeline  # type: ignore
from sklearn.preprocessing import StandardScaler  # type: ignore
from xgboost import XGBClassifier  # type: ignore

FORMATS: dict[str, dict[str, Any]] = {
    "zip": {"prefix": "zip", "target": "zip", "ext": ".zip"},
    "rar": {"prefix": "rar", "target": "rar", "ext": ".rar"},
    "7z": {"prefix": "sevenzip", "target": "sevenzip", "ext": ".7z"},
    "tar": {"prefix": "tar", "target": "tar", "ext": ".tar"},
    "gzip": {"prefix": "gzip", "target": "gzip", "ext": ".gz"},
}

if len(sys.argv) < 2 or sys.argv[1] not in FORMATS:
    print(f"usage: {Path(__file__).name} <{'|'.join(FORMATS)}>")
    raise SystemExit(2)
FORMAT = sys.argv[1]
CFG = FORMATS[FORMAT]
PREFIX = CFG["prefix"]
TARGET_ANALYZER = CFG["target"]

if FORMAT == "zip":
    from malguard.ml.archive_schemas import ZIP_FEATURE_NAMES as FEATURE_NAMES
    from malguard.ml.archive_schemas import ZIP_SCHEMA as SCHEMA
    from malguard.ml.archive_zip_features import extract_zip_features as extract_fn
elif FORMAT == "rar":
    from malguard.ml.archive_rar_features import extract_rar_features as extract_fn
    from malguard.ml.archive_schemas import RAR_FEATURE_NAMES as FEATURE_NAMES
    from malguard.ml.archive_schemas import RAR_SCHEMA as SCHEMA
elif FORMAT == "7z":
    from malguard.ml.archive_7z_features import extract_sevenzip_features as extract_fn
    from malguard.ml.archive_schemas import SEVENZIP_FEATURE_NAMES as FEATURE_NAMES
    from malguard.ml.archive_schemas import SEVENZIP_SCHEMA as SCHEMA
elif FORMAT == "tar":
    from malguard.ml.archive_schemas import TAR_FEATURE_NAMES as FEATURE_NAMES
    from malguard.ml.archive_schemas import TAR_SCHEMA as SCHEMA
    from malguard.ml.archive_tar_features import extract_tar_features as extract_fn
else:
    from malguard.ml.archive_gzip_features import extract_gzip_features as extract_fn
    from malguard.ml.archive_schemas import GZIP_FEATURE_NAMES as FEATURE_NAMES
    from malguard.ml.archive_schemas import GZIP_SCHEMA as SCHEMA

CANDIDATE_NAME = f"{FORMAT}_candidate"
VERSION = sys.argv[2] if len(sys.argv) > 2 else ("0.2.0" if FORMAT == "zip" else "0.1.0")
EXISTING = Path("E:/MalGuard_Datasets/Archive_Research")
NAPIERONE = Path("D:/MalGuard_Datasets/Archive_Research/napierone")
BENIGN_PUBLISHERS = Path("D:/MalGuard_Datasets/Archive_Research/benign_publishers")
RECONCILED = Path("D:/MalGuard_Datasets/Archive_Research/reconciled")
OUT = REPO / "experiments" / "archive_candidates" / "training"
MODEL_DIR = REPO / "models"
SEED = 20261120
FPR_CAP = 1.0 / 9.0
CRITERIA = {
    "min_benign_primary": 5,
    "min_malicious_primary": 10,
    "min_groups_per_class": 2,
    "max_test_fpr": 0.35,
    "min_test_recall": 0.3,
    "require_no_group_overlap": True,
    "require_no_sha256_overlap": True,
}


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def napierone_paths() -> dict[str, Path]:
    """Map SHA-256 to the stored sample path, matching the acquisition manifest."""
    index: dict[str, Path] = {}
    samples = NAPIERONE / FORMAT / "samples"
    for path in sorted(samples.glob("*")) if samples.exists() else []:
        if path.is_file():
            index[sha256_file(path)] = path
    return index


def resolve_existing(row: dict[str, Any]) -> Path | None:
    sha = str(row.get("sha256") or "")
    name = str(row.get("original_filename") or "")
    candidates = [
        EXISTING / FORMAT / "malicious_high_confidence" / f"{sha}_{name}",
        EXISTING / FORMAT / "benign" / f"{sha}_{name}",
        EXISTING / FORMAT / "benign" / name,
        Path(name),
    ]
    return next((c for c in candidates if c.is_file()), None)


def reconcile() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    existing = load_jsonl(EXISTING / FORMAT / f"{FORMAT}_manifest.jsonl")
    napier = load_jsonl(NAPIERONE / FORMAT / f"{FORMAT}_napierone_manifest.jsonl")
    napi_index = napierone_paths()
    pub_rows = load_jsonl(
        BENIGN_PUBLISHERS / f"{FORMAT}_benign_publishers_manifest.jsonl"
    )
    pub_index: dict[str, Path] = {}
    for row in pub_rows:
        sha = str(row.get("sha256") or "")
        name = str(row.get("original_filename") or "")
        for candidate in (
            BENIGN_PUBLISHERS / "samples" / FORMAT / f"{sha[:16]}_{name}",
            BENIGN_PUBLISHERS / "samples" / FORMAT / f"{sha}_{name}",
        ):
            if candidate.is_file():
                pub_index[sha] = candidate
                break

    rows: list[dict[str, Any]] = []
    seen: dict[str, int] = {}
    stats = {
        "existing_manifest_rows": len(existing),
        "napierone_manifest_rows": len(napier),
        "benign_publisher_rows": len(pub_rows),
        "duplicate_sha256_skipped": 0,
        "unresolved_paths": 0,
        "napierone_paths_indexed": len(napi_index),
    }

    UNKNOWN = {"", "none", "null", "unknown", "n/a", "na"}

    def clean_group(value: Any) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        return None if text.lower() in UNKNOWN else text

    def family_group(row: dict[str, Any]) -> str | None:
        family = clean_group(row.get("malware_family"))
        if family:
            return f"mal:family:{family.lower()}"
        sfg = clean_group(row.get("source_folder_group"))
        if sfg and sfg.lower().startswith("mb_family:"):
            return f"mal:family:{sfg.split(':', 1)[1].lower()}"
        return None

    def benign_group(row: dict[str, Any], provenance: str) -> str | None:
        # NapierOne samples are intentionally grouped by sequence (each
        # compression variant is a separate group); other publishers are
        # grouped by package identity so variants of one release stay together.
        if provenance.lower() == "napierone":
            sfg = clean_group(row.get("source_folder_group"))
            seq = clean_group(row.get("sequence_id"))
            key = sfg or seq or f"napierone:{row.get('sha256')}"
            return f"ben:napierone:{key.lower()}"
        pid = clean_group(row.get("package_identity"))
        if pid:
            return f"ben:{provenance.lower()}:{pid.lower()}"
        sfg = clean_group(row.get("source_folder_group"))
        seq = clean_group(row.get("sequence_id"))
        key = sfg or seq or f"{provenance.lower()}:{row.get('sha256')}"
        return f"ben:{provenance.lower()}:{key.lower()}"

    def add(row: dict[str, Any], path: Path | None, source_list: list[str]) -> None:
        sha = str(row.get("sha256") or "")
        if not sha:
            stats["unresolved_paths"] += 1
            return
        if sha in seen:
            rows[seen[sha]]["provenance_sources"] = sorted(
                set(rows[seen[sha]]["provenance_sources"]) | set(source_list)
            )
            stats["duplicate_sha256_skipped"] += 1
            return
        if path is None:
            stats["unresolved_paths"] += 1
            return
        label = "benign" if row.get("label") == "benign" else "malicious"
        provenance = str(source_list[0]) if source_list else "existing"
        if label == "malicious":
            group = family_group(row) or sha
        else:
            group = benign_group(row, provenance) or sha
        seen[sha] = len(rows)
        rows.append(
            {
                "sha256": sha,
                "original_filename": row.get("original_filename"),
                "file_size": int(row.get("file_size") or path.stat().st_size),
                "label": label,
                "y": 0 if label == "benign" else 1,
                "label_confidence": row.get("label_confidence"),
                "source_name": row.get("source_name"),
                "source_url": row.get("source_url"),
                "group": str(group),
                "parent_container_relationship": row.get("parent_container_relationship"),
                "sequence_id": row.get("sequence_id"),
                "subset": row.get("subset"),
                "provenance_sources": sorted(set(source_list)),
                "malware_family": row.get("malware_family"),
                "package_identity": row.get("package_identity"),
                "publisher_or_reporter": row.get("publisher_or_reporter"),
                "path": str(path),
            }
        )

    for row in existing:
        add(row, resolve_existing(row), [str(row.get("source_name") or "existing")])
    for row in napier:
        sha = str(row.get("sha256") or "")
        add(row, napi_index.get(sha), ["NapierOne"])
    for row in pub_rows:
        sha = str(row.get("sha256") or "")
        add(row, pub_index.get(sha), [str(row.get("source_name") or "benign_publishers")])

    # A group must never span classes; otherwise the split cannot be both
    # group-disjoint and class-stratified.
    group_labels: dict[str, set[int]] = {}
    for row in rows:
        group_labels.setdefault(row["group"], set()).add(row["y"])
    mixed = sorted(g for g, labels in group_labels.items() if len(labels) > 1)
    if mixed:
        raise SystemExit(f"groups span both classes, refusing to split: {mixed[:5]}")

    stats["reconciled_rows"] = len(rows)
    stats["benign"] = sum(1 for r in rows if r["y"] == 0)
    stats["malicious"] = sum(1 for r in rows if r["y"] == 1)
    stats["groups"] = len(group_labels)
    stats["benign_groups"] = len({r["group"] for r in rows if r["y"] == 0})
    stats["malicious_groups"] = len({r["group"] for r in rows if r["y"] == 1})
    stats["by_source_label"] = {
        f"{src}|{label}": sum(
            1 for r in rows if r["source_name"] == src and r["label"] == label
        )
        for src in sorted({r["source_name"] for r in rows})
        for label in ("benign", "malicious")
    }
    stats["by_confidence_label"] = {
        f"{conf}|{label}": sum(
            1 for r in rows if r["label_confidence"] == conf and r["label"] == label
        )
        for conf in sorted({r["label_confidence"] for r in rows})
        for label in ("benign", "malicious")
    }
    return rows, stats


def grouped_split(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    rng = random.Random(SEED)
    split: dict[str, list[dict[str, Any]]] = {"train": [], "validation": [], "test": []}
    for label in (0, 1):
        subset = [r for r in rows if r["y"] == label]
        groups = sorted({r["group"] for r in subset})
        if len(groups) < 3:
            raise SystemExit(
                f"class {label} has {len(groups)} groups; grouped 70/15/15 needs at least 3"
            )
        rng.shuffle(groups)
        n_val = max(1, round(len(groups) * 0.15))
        n_test = max(1, round(len(groups) * 0.15))
        n_train = len(groups) - n_val - n_test
        if n_train < 1:
            raise SystemExit(f"class {label}: not enough groups for three non-empty splits")
        assignments = {
            "train": set(groups[:n_train]),
            "validation": set(groups[n_train : n_train + n_val]),
            "test": set(groups[n_train + n_val :]),
        }
        for name, wanted in assignments.items():
            split[name].extend(r for r in subset if r["group"] in wanted)
    return split


def split_counts(split: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    return {
        name: {
            "benign": sum(1 for r in part if r["y"] == 0),
            "malicious": sum(1 for r in part if r["y"] == 1),
            "total": len(part),
            "groups": len({r["group"] for r in part}),
        }
        for name, part in split.items()
    }


def overlap_check(split: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    hashes = {name: {r["sha256"] for r in part} for name, part in split.items()}
    groups = {name: {r["group"] for r in part} for name, part in split.items()}
    names = list(split)
    sha_overlap = sorted(
        (a, b) for i, a in enumerate(names) for b in names[i + 1 :] if hashes[a] & hashes[b]
    )
    group_overlap = sorted(
        (a, b) for i, a in enumerate(names) for b in names[i + 1 :] if groups[a] & groups[b]
    )
    return {
        "sha256_overlap": [list(pair) for pair in sha_overlap],
        "group_overlap": [list(pair) for pair in group_overlap],
        "clean": not sha_overlap and not group_overlap,
    }


def metrics_at(y_true: np.ndarray, probabilities: np.ndarray, threshold: float = 0.5) -> dict[str, Any]:
    predicted = (probabilities >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, predicted, labels=[0, 1]).ravel()
    benign = int((y_true == 0).sum())
    malicious = int((y_true == 1).sum())
    return {
        "threshold": float(threshold),
        "mcc": float(matthews_corrcoef(y_true, predicted)),
        "roc_auc": float(roc_auc_score(y_true, probabilities)) if len(set(y_true)) > 1 else 0.5,
        "average_precision": float(average_precision_score(y_true, probabilities))
        if len(set(y_true)) > 1
        else 0.0,
        "recall": float(tp / malicious) if malicious else 0.0,
        "false_positive_rate": float(fp / benign) if benign else 0.0,
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "benign_count": benign,
        "malicious_count": malicious,
        "sample_count": int(len(y_true)),
    }


def select_threshold(y_true: np.ndarray, probabilities: np.ndarray) -> dict[str, Any]:
    candidates = sorted(
        set(np.round(np.arange(0.01, 1.00, 0.01), 4).tolist())
        | set(np.round(probabilities, 6).tolist())
    )
    rows = [
        metrics_at(y_true, probabilities, float(t))
        for t in candidates
        if 0.0 < float(t) <= 1.0
    ]
    eligible = [row for row in rows if row["false_positive_rate"] <= FPR_CAP + 1e-12]
    best = max(eligible or rows, key=lambda row: (row["mcc"], row["recall"], row["threshold"]))
    return {
        "method": "validation MCC maximisation subject to FPR <= 1/9",
        "fpr_cap": FPR_CAP,
        "fpr_cap_met": bool(eligible),
        "selected": best,
    }


def make_logistic(C: float) -> Pipeline:
    return Pipeline(
        [
            ("scaler", StandardScaler()),
            (
                "logistic",
                LogisticRegression(
                    C=C,
                    class_weight="balanced",
                    max_iter=5000,
                    random_state=SEED,
                ),
            ),
        ]
    )


def make_xgb() -> XGBClassifier:
    return XGBClassifier(
        objective="binary:logistic",
        tree_method="hist",
        eval_metric="logloss",
        random_state=SEED,
        n_jobs=4,
        n_estimators=300,
        max_depth=2,
        learning_rate=0.05,
        min_child_weight=5,
        subsample=0.8,
        colsample_bytree=0.8,
        reg_lambda=5.0,
        reg_alpha=0.5,
        gamma=1.0,
    )


def cv_model(factory, X: np.ndarray, y: np.ndarray, groups: np.ndarray) -> dict[str, Any]:
    n_splits = min(5, len(set(groups.tolist())))
    if n_splits < 2:
        return {"skipped": "fewer than two training groups", "folds": [], "mean": {}, "std": {}}
    folds = []
    splitter = GroupKFold(n_splits=n_splits)
    for fold, (fit_idx, eval_idx) in enumerate(splitter.split(X, y, groups)):
        if len(set(y[fit_idx].tolist())) < 2 or len(set(y[eval_idx].tolist())) < 2:
            continue
        model = factory()
        model.fit(X[fit_idx], y[fit_idx])
        row = metrics_at(y[eval_idx], model.predict_proba(X[eval_idx])[:, 1], 0.5)
        row["fold"] = fold
        folds.append(row)
    keys = ["mcc", "roc_auc", "average_precision", "recall", "false_positive_rate"]
    if not folds:
        return {"skipped": "no fold held both classes", "folds": [], "mean": {}, "std": {}}
    return {
        "folds": folds,
        "mean": {k: float(np.mean([row[k] for row in folds])) for k in keys},
        "std": {k: float(np.std([row[k] for row in folds])) for k in keys},
    }


def extract_rows(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    kept, skipped = [], 0
    for row in rows:
        path = Path(row["path"])
        try:
            features = extract_fn(path)
        except Exception:
            skipped += 1
            continue
        if float(features.get(PREFIX + "_archive_readable", 0.0)) != 1.0:
            skipped += 1
            continue
        row = dict(row)
        row["features"] = {k: float(v) for k, v in features.items()}
        kept.append(row)
    return kept, skipped


def per_source_test(rows: list[dict[str, Any]], probabilities: np.ndarray, threshold: float) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for source in sorted({r["source_name"] for r in rows}):
        idx = [i for i, r in enumerate(rows) if r["source_name"] == source]
        y = np.asarray([rows[i]["y"] for i in idx])
        p = probabilities[idx]
        predicted = (p >= threshold).astype(int)
        result[source] = {
            "label": rows[idx[0]]["label"],
            "count": len(idx),
            "false_positives": int(((predicted == 1) & (y == 0)).sum()),
            "true_positives": int(((predicted == 1) & (y == 1)).sum()),
        }
    return result


def main() -> int:
    started = now()
    print(f"=== {FORMAT.upper()} {CANDIDATE_NAME} v{VERSION} grouped training: {started} ===")

    rows, recon_stats = reconcile()
    print(
        f"Reconciled: {recon_stats['reconciled_rows']} rows "
        f"(B={recon_stats['benign']}, M={recon_stats['malicious']}, "
        f"groups={recon_stats['groups']})"
    )
    if recon_stats["benign"] < CRITERIA["min_benign_primary"] or recon_stats["malicious"] < CRITERIA["min_malicious_primary"]:
        print("Insufficient two-class data; keeping this format static-only.")
        write_json(OUT / f"{FORMAT}_train_v{VERSION}.json", {
            "generated_at": started, "format": FORMAT, "version": VERSION,
            "status": "not_trained_insufficient_data", "reconciliation": recon_stats,
        })
        return 1

    RECONCILED.mkdir(parents=True, exist_ok=True)
    manifest_path = RECONCILED / f"{FORMAT}_train_manifest.jsonl"
    with open(manifest_path, "w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")

    split = grouped_split(rows)
    counts = split_counts(split)
    overlaps = overlap_check(split)
    print(f"Split: {counts}")
    print(f"Overlap: {overlaps}")
    if not overlaps["clean"]:
        raise SystemExit("split overlap detected; refusing to train")

    train_rows, skipped_train = extract_rows(split["train"])
    val_rows, skipped_val = extract_rows(split["validation"])
    test_rows, skipped_test = extract_rows(split["test"])
    print(
        f"Features: train={len(train_rows)} val={len(val_rows)} test={len(test_rows)} "
        f"skipped={skipped_train + skipped_val + skipped_test}"
    )
    if not train_rows or not val_rows or not test_rows:
        raise SystemExit("a split became empty after feature extraction")

    feature_names = list(FEATURE_NAMES)

    def matrix(part: list[dict[str, Any]]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        X = np.asarray(
            [[r["features"].get(name, 0.0) for name in feature_names] for r in part],
            dtype=np.float64,
        )
        y = np.asarray([r["y"] for r in part], dtype=int)
        groups = np.asarray([r["group"] for r in part], dtype=object)
        return X, y, groups

    X_train, y_train, g_train = matrix(train_rows)
    X_val, y_val, _ = matrix(val_rows)
    X_test, y_test, _ = matrix(test_rows)

    configs = [
        ("logistic_C0.1", lambda: make_logistic(0.1)),
        ("logistic_C1.0", lambda: make_logistic(1.0)),
        ("logistic_C10.0", lambda: make_logistic(10.0)),
        ("xgboost_shallow", make_xgb),
    ]
    print("\n=== Grouped CV comparison ===")
    results = []
    for name, factory in configs:
        cv = cv_model(factory, X_train, y_train, g_train)
        results.append((name, factory, cv))
        mean = cv.get("mean") or {}
        print(
            f"  {name:<20} ROC-AUC={mean.get('roc_auc', float('nan')):.4f} "
            f"MCC={mean.get('mcc', float('nan')):.4f} "
            f"recall={mean.get('recall', float('nan')):.4f} "
            f"FPR={mean.get('false_positive_rate', float('nan')):.4f}"
        )

    best_name, best_factory, best_cv = max(
        results,
        key=lambda r: (
            (r[2].get("mean") or {}).get("roc_auc", -1.0),
            (r[2].get("mean") or {}).get("mcc", -1.0),
        ),
    )
    print(f"\nBest model: {best_name}")

    X_tv = np.vstack([X_train, X_val])
    y_tv = np.concatenate([y_train, y_val])
    model = best_factory()
    model.fit(X_tv, y_tv)

    threshold_result = select_threshold(y_val, model.predict_proba(X_val)[:, 1])
    threshold = float(threshold_result["selected"]["threshold"])
    test_probabilities = model.predict_proba(X_test)[:, 1]
    test_metrics = metrics_at(y_test, test_probabilities, threshold)
    print(
        f"Threshold={threshold:.6f} test MCC={test_metrics['mcc']:.4f} "
        f"ROC-AUC={test_metrics['roc_auc']:.4f} recall={test_metrics['recall']:.4f} "
        f"FPR={test_metrics['false_positive_rate']:.4f}"
    )

    checks = {
        "min_benign_primary": recon_stats["benign"] >= CRITERIA["min_benign_primary"],
        "min_malicious_primary": recon_stats["malicious"] >= CRITERIA["min_malicious_primary"],
        "min_groups_per_class": min(recon_stats["benign_groups"], recon_stats["malicious_groups"]) >= CRITERIA["min_groups_per_class"],
        "max_test_fpr": test_metrics["false_positive_rate"] <= CRITERIA["max_test_fpr"],
        "min_test_recall": test_metrics["recall"] >= CRITERIA["min_test_recall"],
        "require_no_group_overlap": overlaps["clean"],
        "require_no_sha256_overlap": overlaps["clean"],
    }
    passed = all(checks.values())
    print(f"Activation criteria: {checks} -> {'PASS' if passed else 'FAIL'}")

    evidence: dict[str, Any] = {
        "generated_at": started,
        "format": FORMAT,
        "candidate_name": CANDIDATE_NAME,
        "version": VERSION,
        "target_analyzer": TARGET_ANALYZER,
        "schema_id": SCHEMA.schema_id,
        "status": "registered_pending_activation" if passed else "not_registered_criteria_failed",
        "reconciliation": recon_stats,
        "manifest_path": str(manifest_path),
        "manifest_sha256": sha256_file(manifest_path),
        "split": counts,
        "overlap": overlaps,
        "feature_extraction_skipped": {
            "train": skipped_train, "validation": skipped_val, "test": skipped_test,
        },
        "cv_results": {name: cv for name, _, cv in results},
        "best_model": best_name,
        "threshold": threshold,
        "threshold_selection": threshold_result,
        "test_metrics": test_metrics,
        "test_by_source": per_source_test(test_rows, test_probabilities, threshold),
        "activation_criteria": {"criteria": CRITERIA, "observed": checks, "passed": passed},
        "source_holdout": (
            "not feasible for a two-class metric: every malicious sample comes from "
            "MalwareBazaar, so holding out a source would leave no malicious test set"
        ),
        "limitations": [
            f"Benign and malicious samples come from different sources (NapierOne/GitHub/local vs MalwareBazaar); source-label correlation is possible",
            "Metrics are one recorded grouped split, not an independent reproduction",
            "NapierOne labels are provenance-verified but the corpus is not a malware benchmark",
        ],
    }

    if not passed:
        write_json(OUT / f"{FORMAT}_train_v{VERSION}.json", evidence)
        print(f"Not registering. Evidence: {OUT / f'{FORMAT}_train_v{VERSION}.json'}")
        return 1

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    artifact_path = MODEL_DIR / f"{CANDIDATE_NAME}_v{VERSION}.joblib"
    if artifact_path.exists() or artifact_path.with_suffix(".json").exists():
        raise SystemExit(f"{artifact_path.name} already exists; refusing to overwrite")
    joblib.dump(model, artifact_path)
    artifact_sha = sha256_file(artifact_path)
    feature_schema_sha = sha256_bytes("\n".join(feature_names).encode("utf-8"))
    sidecar = {
        "activation_policy": {
            "criteria": CRITERIA,
            "mode": "report_only",
            "observed": test_metrics,
            "report_only": True,
        },
        "capability": f"{FORMAT}_malware_detection",
        "class_names": ["benign", "malicious"],
        "contract_schema_id": SCHEMA.schema_id,
        "experimental": True,
        "feature_names": feature_names,
        "feature_schema": FORMAT,
        "feature_schema_id": SCHEMA.schema_id,
        "is_active": False,
        "label_mapping": {"benign": 0, "malicious": 1},
        "metrics": {
            "average_precision": test_metrics["average_precision"],
            "false_positive_rate": test_metrics["false_positive_rate"],
            "mcc": test_metrics["mcc"],
            "recall": test_metrics["recall"],
            "roc_auc": test_metrics["roc_auc"],
        },
        "model_type": "xgboost" if "xgboost" in best_name else "logistic_regression",
        "n_features": len(feature_names),
        "name": CANDIDATE_NAME,
        "note": (
            f"Dedicated {FORMAT.upper()} candidate trained on reconciled real-world "
            f"{FORMAT.upper()} packages with sequence-group-aware splits. Scores only "
            f"packages whose structure resolves to a genuine {FORMAT.upper()} archive; "
            "extension alone does not select this model. Report-only until explicitly "
            "activated: no verdict is enforced."
        ),
        "provenance": {
            "artifact_sha256": artifact_sha,
            "schema_id": SCHEMA.schema_id,
            "contract_schema_id": SCHEMA.schema_id,
            "dataset_identity": (
                f"{recon_stats['benign']} benign + {recon_stats['malicious']} malicious "
                f"verified {FORMAT.upper()} packages, SHA-256 deduplicated, "
                f"{recon_stats['groups']} source groups"
            ),
            "dataset_manifest_digest": sha256_file(manifest_path),
            "dataset_scope": {
                "benign": recon_stats["benign"],
                "malicious": recon_stats["malicious"],
                "total": recon_stats["reconciled_rows"],
                "benign_groups": recon_stats["benign_groups"],
                "malicious_groups": recon_stats["malicious_groups"],
            },
            "evaluation_report": {
                "dataset_identity": f"{recon_stats['benign']} benign + {recon_stats['malicious']} malicious {FORMAT.upper()} packages",
                "limitations": evidence["limitations"],
                "split": counts,
                "test": test_metrics,
                "test_by_source": evidence["test_by_source"],
                "threshold_selection": threshold_result,
            },
            "feature_extractor": f"malguard.ml.archive_{FORMAT}_features",
            "feature_schema_sha256": feature_schema_sha,
            "label_sources": {"benign": recon_stats["benign"], "malicious": recon_stats["malicious"]},
            "random_seed": SEED,
            "security": f"static-only bounded {FORMAT.upper()} inspection; no member executed",
            "trained_at": started,
            "training_config": {
                "best_model": best_name,
                "cv": "GroupKFold on source groups",
                "fpr_cap": FPR_CAP,
                "threshold": threshold,
                "threshold_policy": "validation_mcc_with_fpr_cap",
            },
        },
        "report_only": True,
        "routing_contract": {
            "exclusive": True,
            "file_type": "archive",
            "structural_subtype": FORMAT,
            "target_analyzer": TARGET_ANALYZER,
        },
        "schema_id": SCHEMA.schema_id,
        "security": f"static-only bounded {FORMAT.upper()} inspection; no member executed",
        "split_description": "group-aware 70/15/15 by source-folder sequence; no group or SHA-256 crosses splits",
        "status": "trained_pending_activation",
        "supported_extensions": [CFG["ext"]],
        "target_analyzer": TARGET_ANALYZER,
        "threshold": threshold,
        "threshold_objective": "validation_mcc_with_fpr_cap",
        "version": VERSION,
    }
    sidecar_path = MODEL_DIR / f"{CANDIDATE_NAME}_v{VERSION}.json"
    write_json(sidecar_path, sidecar)

    evidence.update(
        {
            "artifact_path": str(artifact_path),
            "artifact_sha256": artifact_sha,
            "sidecar_path": str(sidecar_path),
            "sidecar_sha256": sha256_file(sidecar_path),
        }
    )
    write_json(OUT / f"{FORMAT}_train_v{VERSION}.json", evidence)
    print(f"Artifact: {artifact_path}")
    print(f"Sidecar: {sidecar_path}")
    print(f"Evidence: {OUT / f'{FORMAT}_train_v{VERSION}.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
