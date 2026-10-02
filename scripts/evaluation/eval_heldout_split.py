"""Independent evaluation of the universal models on locally held EMBER2024
test splits (milestone M3 evidence, docs/ml/PE_INFERENCE_VALIDATION.md).

Rows are raw ``thrember`` feature dicts + ``label`` in JSONL, flattened with
the *same* ``flatten_features`` the models were trained on, then scored through
the shipped ``InferenceService`` path for the first rows (to prove equivalence)
and in bulk for the full split.

Usage:
    python -m scripts.evaluation.eval_heldout_split            # full splits
    python -m scripts.evaluation.eval_heldout_split 2000       # row-limited
    python -m scripts.evaluation.eval_heldout_split --out FILE

Read-only with respect to ``datasets/``: it globs the local EMBER2024 test
JSONL splits and never writes to or downloads into them.
"""

from __future__ import annotations

import argparse
import ast
import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import joblib  # noqa: E402
import numpy as np  # noqa: E402
import xgboost as xgb  # noqa: E402

from malguard.ml.inference import InferenceService  # noqa: E402
from malguard.ml.universal_features import flatten_features  # noqa: E402
from malguard.ml.universal_schema import FEATURE_NAMES  # noqa: E402

NAMES = list(FEATURE_NAMES)
IDX = {n: i for i, n in enumerate(NAMES)}

# Reference implementation straight out of train_universal.py (AST), used to
# confirm the shipped flattener is the training flattener on real data rows.
_src = (REPO_ROOT / "train_universal.py").read_text(encoding="utf-8")
_tree = ast.parse(_src)
_ns: dict = {"np": np}
for _n in _tree.body:
    if isinstance(_n, ast.FunctionDef) and _n.name in ("safe_float", "flatten_features"):
        exec(compile(ast.Module([_n], []), "train_universal.py", "exec"), _ns)
ref_flatten = _ns["flatten_features"]

DATA_ROOT = REPO_ROOT / "datasets" / "ember2024"
DEFAULT_OUT = REPO_ROOT / "docs" / "audit" / "evidence" / "m3" / "heldout_split_metrics.json"

# Recorded in models/xgboost_v1.0.json (training-time artefact, not reproduced).
RECORDED = {
    "accuracy": 0.9621848184818482,
    "auc_roc": 0.9944686695095253,
    "f1": 0.961926091825308,
}


def metrics(y: np.ndarray, p: np.ndarray) -> dict:
    from sklearn.metrics import (
        accuracy_score,
        f1_score,
        matthews_corrcoef,
        precision_score,
        recall_score,
        roc_auc_score,
    )

    pred = (p >= 0.5).astype(np.int32)
    tp = int(((pred == 1) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    return {
        "n": int(len(y)),
        "positives": int(y.sum()),
        "accuracy": float(accuracy_score(y, pred)),
        "auc_roc": float(roc_auc_score(y, p)) if len(set(y.tolist())) > 1 else float("nan"),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "mcc": float(matthews_corrcoef(y, pred)) if len(set(y.tolist())) > 1 else float("nan"),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def run(subtype: str, limit_rows: int | None = None) -> dict:
    raw_dir = DATA_ROOT / subtype / "raw"
    files = sorted(raw_dir.glob(f"*_{subtype.upper()}_test.jsonl"))
    if not files:
        print(f"  [{subtype}] no *_test.jsonl under {raw_dir}")
        return {}

    booster = joblib.load(REPO_ROOT / "models" / "xgboost_v1.0.joblib").get_booster()
    svc = InferenceService()

    rows = 0
    labels: list[int] = []
    vectors: list[list[float]] = []
    parity_checked = 0
    parity_diff_features: set[str] = set()
    svc_matches_bulk = True
    started = time.time()

    for fp in files:
        with open(fp, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                flat = flatten_features(rec)
                ref = ref_flatten(rec)
                for k in ref:
                    if float(ref[k]) != float(flat.get(k, float("nan"))):
                        parity_diff_features.add(k)
                parity_checked += 1

                vec = [0.0] * len(NAMES)
                for k, v in flat.items():
                    i = IDX.get(k)
                    if i is not None:
                        vec[i] = float(v)
                vectors.append(vec)
                labels.append(int(rec.get("label", 0)))
                rows += 1
                if limit_rows and rows >= limit_rows:
                    break
        if limit_rows and rows >= limit_rows:
            break

    y = np.asarray(labels, dtype=np.int32)
    X = np.asarray(vectors, dtype=np.float32)

    # Prove the bulk path == the shipped single-row path on a few samples.
    for i in range(min(3, len(vectors))):
        # Widen dict[str, float] to the FeatureVector union the service accepts.
        # Every value is a float here, so this is safe in the read direction;
        # dict is invariant, so a plain annotation would be rejected.
        sample: dict[str, float | int | str | bool] = {
            name: float(X[i, j]) for j, name in enumerate(NAMES)
        }
        r = svc.predict(sample, file_type="pdf" if subtype == "pdf" else "apk")
        bulk_p = float(booster.predict(xgb.DMatrix(X[i : i + 1]))[0])
        if abs(float(r.confidence) - bulk_p) > 1e-6 or int(r.prediction) != int(bulk_p >= 0.5):
            svc_matches_bulk = False

    proba = booster.predict(xgb.DMatrix(X))
    result = metrics(y, np.asarray(proba, dtype=np.float64))
    result.update(
        {
            "subtype": subtype,
            "files": len(files),
            "file_names": [_relpath(fp) for fp in files],
            "elapsed_s": round(time.time() - started, 1),
            "flattener_diff_vs_training": sorted(parity_diff_features),
            "rows_parity_checked": parity_checked,
            "inference_service_matches_bulk": svc_matches_bulk,
            "model_artifact_sha256": _sha256(REPO_ROOT / "models" / "xgboost_v1.0.joblib"),
            "feature_schema_sha256": _schema_digest(),
            "n_features": len(NAMES),
        }
    )
    return result


def _relpath(p: Path) -> str:
    """Repo-relative POSIX path; never leak absolute/local paths into evidence."""
    try:
        return p.resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return p.name


def _sha256(p: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _schema_digest() -> str:
    import hashlib

    return hashlib.sha256("\n".join(NAMES).encode("utf-8")).hexdigest()


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "limit_rows",
        nargs="?",
        type=int,
        default=None,
        help="stop after N rows per subtype (smoke check; not full-split evidence)",
    )
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT, help="output JSON path")
    args = ap.parse_args()

    out: dict = {
        "_provenance": {
            "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "python": platform.python_version(),
            "numpy": np.__version__,
            "xgboost": xgb.__version__,
            "limit_rows": args.limit_rows,
            "script": "scripts/evaluation/eval_heldout_split.py",
            "split": "held-out EMBER2024 *_test.jsonl (never trained on)",
            "note": (
                "Reproduces xgboost_v1.0 only. LightGBM / RandomForest were not "
                "evaluated by this harness."
            ),
        }
    }
    for subtype in ("pdf", "apk"):
        t0 = time.time()
        res = run(subtype, limit_rows=args.limit_rows)
        if res:
            out[subtype] = res
            print(f"=== {subtype.upper()} test split ===")
            for k, v in res.items():
                print(f"  {k}: {v}")
        print(f"  ({subtype} wall {time.time() - t0:.1f}s)")

    dest = Path(args.out)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print("wrote", dest)
