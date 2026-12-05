"""Candidate C training: C1 (dotnet_metadata_v1, 96 features) and
C2 (hybrid 373+96) on the improved-corpus splits.

Identical architecture to Candidate B (LGBM; small 2-config grid; early
stopping on validation) so the ONLY variable vs B is the dataset. Selection,
thresholds (youden-J), calibration on VALIDATION only. Locked test and both
external holdouts untouched. Artifacts frozen under candidate_c1/ candidate_c2/
with SHA-256 records. Nothing activated or registered.
"""
from __future__ import annotations

import hashlib
import io
import json
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import numpy as np
from lightgbm import LGBMClassifier, early_stopping, log_evaluation
from sklearn.metrics import roc_auc_score

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
CB = BASE / "candidate_b"
CC = BASE / "candidate_c"
SEED = 20261114

sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(BASE / "candidate_b" / "schema"))
sys.path.insert(0, str(BASE / "candidate_b"))

from dotnet_metadata_v1 import FEATURE_NAMES as META_NAMES, N_FEATURES, schema_id  # noqa: E402
from malguard.ml.pe_schema import PE_SCHEMA  # noqa: E402
from malguard.ml.models.lightgbm_model import LightGBMModel  # noqa: E402

PE_NAMES = list(PE_SCHEMA.feature_names)


def youden_j(pv, yv):
    """Threshold maximizing J = TPR - FPR, evaluated at every UNIQUE score
    (tie-safe: cumulative-scan over ties undercounts FPR)."""
    best_t, best_j = 1.0, -2.0
    for t in np.unique(pv):
        yh = pv >= t
        tp = int(((yh == 1) & (yv == 1)).sum())
        fp = int(((yh == 1) & (yv == 0)).sum())
        fn = int(((yh == 0) & (yv == 1)).sum())
        tn = int(((yh == 0) & (yv == 0)).sum())
        j = tp / max(1, tp + fn) - fp / max(1, fp + tn)
        if j > best_j:
            best_j, best_t = j, float(t)
    return best_t


def main() -> None:
    manifest = [json.loads(l) for l in open(CC / "splits" / "split_manifest_c.jsonl", encoding="utf-8")]
    assert len(manifest) == sum(1 for _ in open(CC / "features" / "c_rows.jsonl", encoding="utf-8"))
    rows_used = [m["row"] for m in manifest]
    assert sorted(rows_used) == list(range(len(manifest))), "row not a permutation"
    for pos, m in enumerate(manifest):
        assert m["row"] == pos

    n = len(manifest)
    Xp = np.fromfile(CC / "features" / "X_pe.f64", dtype="<f8").reshape(n, 373)
    Xm = np.fromfile(CC / "features" / "X_meta.f64", dtype="<f8").reshape(n, N_FEATURES)
    y = np.array([1 if m["label"] == "malicious" else 0 for m in manifest], dtype=np.int64)
    split = np.array([m["split"] for m in manifest])
    tr = np.where(split == "train")[0]
    va = np.where(split == "validation")[0]
    print("train:", len(tr), "(pos:", int(y[tr].sum()), ") validation:", len(va), "(pos:", int(y[va].sum()), ")")

    parts = {"C1": Xm, "C2": np.hstack([Xp, Xm])}
    grid = {
        "lgbm_deep": dict(n_estimators=800, num_leaves=127, learning_rate=0.05),
        "lgbm_regularised": dict(n_estimators=600, num_leaves=63, learning_rate=0.05,
                                 min_child_samples=100, feature_fraction=0.9,
                                 bagging_fraction=0.8, bagging_freq=1, reg_lambda=5.0),
    }
    schemas = {"C1": ("dotnet_metadata_v1", META_NAMES, schema_id()),
               "C2": ("dotnet_metadata_hybrid_v1", PE_NAMES + META_NAMES,
                      hashlib.sha256(json.dumps(["dotnet_metadata_hybrid_v1", PE_NAMES + META_NAMES],
                                                separators=(",", ":")).encode()).hexdigest()[:16])}

    for cand, X in parts.items():
        results = {}
        best, best_auc = None, -1
        for name, params in grid.items():
            model = LGBMClassifier(random_state=SEED, n_jobs=-1, verbosity=-1, **params)
            model.fit(X[tr], y[tr], eval_set=[(X[va], y[va])], eval_metric="auc",
                      callbacks=[early_stopping(50, verbose=False), log_evaluation(0)])
            pv = model.predict_proba(X[va])[:, 1]
            auc = float(roc_auc_score(y[va], pv))
            results[name] = {"params": params, "val_auc": auc}
            if auc > best_auc:
                best, best_auc = name, auc
        print(cand, "grid:", json.dumps({k: round(v["val_auc"], 4) for k, v in results.items()}))

        params = grid[best]
        model = LGBMClassifier(random_state=SEED, n_jobs=-1, verbosity=-1, **params)
        model.fit(X[tr], y[tr])
        pv = model.predict_proba(X[va])[:, 1]
        thr = youden_j(pv, y[va])
        sname, fnames, sid = schemas[cand]
        outdir = CC / f"candidate_{cand.lower()}"
        outdir.mkdir(exist_ok=True)
        art = outdir / f"candidate_{cand.lower()}_v0.1.0.joblib"
        wrapper = LightGBMModel()
        wrapper.model = model
        wrapper._feature_names = fnames
        import joblib
        joblib.dump(wrapper, art)
        record = {
            "candidate": f"candidate_{cand.lower()}_v0.1.0",
            "artifact": str(art),
            "artifact_sha256": hashlib.sha256(art.read_bytes()).hexdigest(),
            "schema_name": sname, "schema_id": sid, "n_features": len(fnames),
            "winner_config": best, "params": params, "seed": SEED,
            "threshold": thr,
            "threshold_source": "youden-J on candidate-C validation fold; locked test + external holdouts untouched",
            "val_auc": best_auc,
            "selection_grid": results,
            "dataset": "candidate_c improved corpus (previous 8,408 + Source A managed + Source B DLLs)",
            "status": "experimental; never registered or activated",
        }
        (outdir / f"candidate_{cand.lower()}_record.json").write_text(json.dumps(record, indent=1))
        print(cand, "frozen:", art.name, "| thr", round(thr, 4), "| val AUC", round(best_auc, 4),
              "| sha", record["artifact_sha256"][:16])


if __name__ == "__main__":
    main()
