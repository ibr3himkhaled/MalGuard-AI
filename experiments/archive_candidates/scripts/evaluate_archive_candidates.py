"""Evaluate the active Report-Only archive candidates on unseen groups and new
unseen benign sources, without touching thresholds.

For each format:
  * loads the active model artifact + sidecar (threshold, feature order);
  * builds a deterministic grouped 70/15/15 split over the preserved samples
    (family-aware groups for malicious, publisher/sequence-aware groups for
    benign; no SHA-256 or group overlap);
  * evaluates on the held-out test split at the stored threshold;
  * bootstraps confidence intervals for MCC, recall, FPR, ROC-AUC, AP;
  * evaluates on the new benign-publisher holdout (independent official
    release archives never seen in training) at the same threshold;
  * reports per-source test breakdown.

This is read-only: no training, no threshold changes, no artifact writes.
"""

from __future__ import annotations

import json
import math
import random
import sys
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.metrics import (  # type: ignore
    average_precision_score,
    confusion_matrix,
    matthews_corrcoef,
    roc_auc_score,
)

REPO = Path("D:/MalGuard").resolve()
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

FEATURES_DIR = REPO / "experiments/archive_candidates/source_diversity_validation/features"
MODELS_DIR = REPO / "models"
OUT = REPO / "experiments/archive_candidates/source_diversity_validation"
SEED = 20261120
N_BOOTSTRAP = 2000
FORMATS = ("zip", "rar", "7z", "tar", "gzip")
ACTIVE = {
    "zip": ("zip_candidate_v0.3.0", 0.8),
    "rar": ("rar_candidate_v0.2.0", 0.79),
    "7z": ("7z_candidate_v0.3.0", 0.5094379782676697),
    "tar": ("tar_candidate_v0.2.0", 0.91),
    "gzip": ("gzip_candidate_v0.3.0", 0.496619),
}


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def grouped_split(rows: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    rng = random.Random(SEED)
    split: dict[str, list[dict[str, Any]]] = {"train": [], "validation": [], "test": []}
    for label in (0, 1):
        subset = [r for r in rows if r["y"] == label]
        groups = sorted({r["group"] for r in subset})
        if len(groups) < 3:
            raise SystemExit(f"class {label} has {len(groups)} groups; needs >= 3")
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


def overlap_check(split: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    hashes = {name: {r["sha256"] for r in part} for name, part in split.items()}
    groups = {name: {r["group"] for r in part} for name, part in split.items()}
    names = list(split)
    sha_overlap = sorted(
        (a, b) for i, a in enumerate(names) for b in names[i + 1:] if hashes[a] & hashes[b]
    )
    group_overlap = sorted(
        (a, b) for i, a in enumerate(names) for b in names[i + 1:] if groups[a] & groups[b]
    )
    return {
        "sha256_overlap": [list(pair) for pair in sha_overlap],
        "group_overlap": [list(pair) for pair in group_overlap],
        "clean": not sha_overlap and not group_overlap,
    }


def metrics_at(y_true: np.ndarray, probabilities: np.ndarray, threshold: float) -> dict[str, Any]:
    predicted = (probabilities >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, predicted, labels=[0, 1]).ravel()
    benign = int((y_true == 0).sum())
    malicious = int((y_true == 1).sum())
    accuracy = (tp + tn) / len(y_true) if len(y_true) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / malicious if malicious else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    fpr = fp / benign if benign else 0.0
    fnr = fn / malicious if malicious else 0.0
    return {
        "threshold": float(threshold),
        "mcc": float(matthews_corrcoef(y_true, predicted)),
        "roc_auc": float(roc_auc_score(y_true, probabilities)) if len(set(y_true.tolist())) > 1 else 0.5,
        "average_precision": float(average_precision_score(y_true, probabilities))
        if len(set(y_true.tolist())) > 1
        else 0.0,
        "accuracy": float(accuracy),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "false_positive_rate": float(fpr),
        "false_negative_rate": float(fnr),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "benign_count": benign,
        "malicious_count": malicious,
        "sample_count": int(len(y_true)),
    }


def bootstrap_ci(
    y_true: np.ndarray,
    probabilities: np.ndarray,
    threshold: float,
    n: int = N_BOOTSTRAP,
) -> dict[str, Any]:
    rng = random.Random(SEED + 1)
    rows = list(zip(y_true.tolist(), probabilities.tolist()))
    stats: dict[str, list[float]] = {
        k: [] for k in ("mcc", "roc_auc", "average_precision", "recall", "false_positive_rate", "f1", "accuracy")
    }
    m = len(rows)
    for _ in range(n):
        sample = [rows[rng.randrange(m)] for _ in range(m)]
        y = np.asarray([s[0] for s in sample])
        p = np.asarray([s[1] for s in sample])
        row = metrics_at(y, p, threshold)
        for k in stats:
            stats[k].append(row[k])
    ci: dict[str, Any] = {}
    for k, vals in stats.items():
        vals.sort()
        lo = vals[int(0.025 * (n - 1))]
        hi = vals[int(0.975 * (n - 1))]
        ci[k] = {"mean": float(np.mean(vals)), "lo": lo, "hi": hi}
    return ci


def feature_matrix(rows: list[dict[str, Any]], feature_names: list[str]) -> np.ndarray:
    return np.asarray(
        [[float((r.get("features") or {}).get(name, 0.0)) for name in feature_names] for r in rows],
        dtype=np.float64,
    )


def analyze_format(fmt: str) -> dict[str, Any]:
    rows = [r for r in load_jsonl(FEATURES_DIR / f"{fmt}_features.jsonl") if r.get("features")]
    sidecar_path = MODELS_DIR / f"{fmt}_candidate_v{ACTIVE[fmt][0].split('_v', 1)[1]}.json"
    sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
    feature_names = sidecar["feature_names"]
    threshold = float(sidecar["threshold"])
    model_path = MODELS_DIR / f"{fmt}_candidate_v{ACTIVE[fmt][0].split('_v', 1)[1]}.joblib"
    model = joblib.load(model_path)

    split = grouped_split(rows)
    overlaps = overlap_check(split)

    X_test = feature_matrix(split["test"], feature_names)
    y_test = np.asarray([int(r["y"]) for r in split["test"]])
    probabilities = model.predict_proba(X_test)[:, 1]
    test_metrics = metrics_at(y_test, probabilities, threshold)
    test_metrics["confidence_intervals"] = bootstrap_ci(y_test, probabilities, threshold)

    # Per-source breakdown on the held-out test split.
    per_source: dict[str, Any] = {}
    for source in sorted({r["source_name"] for r in split["test"]}):
        idx = [i for i, r in enumerate(split["test"]) if r["source_name"] == source]
        y = y_test[idx]
        p = probabilities[idx]
        per_source[source] = metrics_at(y, p, threshold)

    # New-unseen benign holdout: independent official-publisher archives acquired
    # in this mission (brand-new publisher diversity), never in any training corpus.
    # All are benign (y == 0). Exclude MalwareBazaar (malicious source),
    # NapierOne (pre-existing benign source), GitHub and Local dataset (pre-existing
    # benign sources); everything remaining is new publisher diversity from this
    # mission.
    new_holdout = [
        r for r in rows
        if r.get("label") == "benign"
        and not any(s in ("MalwareBazaar", "NapierOne", "GitHub", "Local dataset") for s in (r.get("provenance_sources") or []))
    ]
    holdout_metrics = None
    per_publisher: dict[str, Any] = {}
    if new_holdout:
        X_h = feature_matrix(new_holdout, feature_names)
        y_h = np.asarray([int(r["y"]) for r in new_holdout])
        p_h = model.predict_proba(X_h)[:, 1]
        holdout_metrics = metrics_at(y_h, p_h, threshold)
        holdout_metrics["confidence_intervals"] = bootstrap_ci(y_h, p_h, threshold)
        for source in sorted({r["source_name"] for r in new_holdout}):
            idx = [i for i, r in enumerate(new_holdout) if r["source_name"] == source]
            y = y_h[idx]
            p = p_h[idx]
            per_publisher[source] = metrics_at(y, p, threshold)

    return {
        "format": fmt,
        "model": ACTIVE[fmt][0],
        "threshold": threshold,
        "rows_total": len(rows),
        "rows_test": len(split["test"]),
        "rows_holdout_benign_new": len(new_holdout),
        "split": {
            name: {
                "benign": sum(1 for r in part if r["y"] == 0),
                "malicious": sum(1 for r in part if r["y"] == 1),
                "total": len(part),
                "groups": len({r["group"] for r in part}),
            }
            for name, part in split.items()
        },
        "overlap_check": overlaps,
        "test_metrics": test_metrics,
        "per_source_test": per_source,
        "holdout_new_benign": holdout_metrics,
        "per_publisher_holdout": per_publisher,
    }


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {
        "generated_at": __import__("time").strftime("%Y-%m-%dT%H:%M:%SZ", __import__("time").gmtime()),
        "note": "Read-only evaluation at stored thresholds; no retraining, no threshold changes.",
        "formats": {},
    }
    for fmt in FORMATS:
        print(f"=== {fmt} ===")
        result = analyze_format(fmt)
        report["formats"][fmt] = result
        tm = result["test_metrics"]
        hm = result["holdout_new_benign"]
        print(
            f"  test n={tm['sample_count']} M={tm['malicious_count']} B={tm['benign_count']} "
            f"mcc={tm['mcc']:.4f} recall={tm['recall']:.4f} fpr={tm['false_positive_rate']:.4f} "
            f"roc_auc={tm['roc_auc']:.4f} ap={tm['average_precision']:.4f}"
        )
        ci = tm["confidence_intervals"]
        print(
            f"  CI mcc=[{ci['mcc']['lo']:.4f},{ci['mcc']['hi']:.4f}] "
            f"recall=[{ci['recall']['lo']:.4f},{ci['recall']['hi']:.4f}] "
            f"fpr=[{ci['false_positive_rate']['lo']:.4f},{ci['false_positive_rate']['hi']:.4f}]"
        )
        if hm:
            print(
                f"  new-benign holdout n={hm['sample_count']} fpr={hm['false_positive_rate']:.4f} "
                f"fp={hm['confusion_matrix'][0][1]}"
            )
    path = OUT / "archive_candidate_evaluation.json"
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
