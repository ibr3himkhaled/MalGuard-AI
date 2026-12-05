"""Candidate B training: B1 (metadata-only) and B2 (hybrid 373+96).

Selection on VALIDATION only (youden-J on the B-split validation fold).
Locked test fold and the NuGet external holdout are never touched here.
Artifacts + records under candidate_b1/ and candidate_b2/. Nothing activated.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import joblib
import numpy as np
from lightgbm import LGBMClassifier, early_stopping, log_evaluation
from sklearn.metrics import roc_auc_score

BASE = Path("D:/MalGuard/experiments/dotnet_model_improvement_2026-11-14")
CB = BASE / "candidate_b"
SEED = 20261114

sys.path.insert(0, str(CB))
sys.path.insert(0, str(BASE / "candidate_b" / "schema"))
from dotnet_metadata_v1 import FEATURE_NAMES as META_NAMES, N_FEATURES, schema_id  # noqa: E402

ROOT = Path("D:/MalGuard")
sys.path.insert(0, str(ROOT))
from malguard.ml.pe_schema import PE_SCHEMA  # noqa: E402
from malguard.ml.models.lightgbm_model import LightGBMModel  # noqa: E402

PE_NAMES = list(PE_SCHEMA.feature_names)


def youden_j(pv, yv):
    order = np.argsort(-pv)
    ys = yv[order]
    tpr = np.cumsum(ys) / max(1, ys.sum())
    fpr = np.cumsum(1 - ys) / max(1, (ys == 0).sum())
    k = int(np.argmax(tpr - fpr))
    return float(pv[order][k])


def main() -> None:
    # parent rows + B manifest (alignment asserted in build_splits)
    parent = [json.loads(l) for l in open(BASE / "features" / "rows.jsonl", encoding="utf-8")]
    manifest = [json.loads(l) for l in open(CB / "splits" / "split_manifest.jsonl", encoding="utf-8")]
    assert len(manifest) == len(parent)
    # manifest is group-ordered; alignment is defined by the `row` field
    for pos in range(len(parent)):
        m = manifest[pos]
        assert 0 <= m["row"] < len(parent), f"row index out of range at {pos}"
        assert m["sha256"] == parent[m["row"]]["sha256"], f"alignment broken at manifest pos {pos}"
    # `row` must be a permutation of 0..n-1 (automated anti-misalignment guard)
    rows_used = [m["row"] for m in manifest]
    assert sorted(rows_used) == list(range(len(manifest))), "row field is not a permutation"

    Xp_raw = np.memmap(BASE / "features" / "X_new.f64", dtype="<f8", mode="r", shape=(len(manifest), 373))
    Xm_raw = np.memmap(CB / "features" / "X_meta.f64", dtype="<f8", mode="r", shape=(len(manifest), N_FEATURES))
    # manifest is written in group order; index BOTH matrices by preserved `row`
    Xp = np.empty((len(manifest), 373))
    M = np.empty((len(manifest), N_FEATURES))
    for pos, m in enumerate(manifest):
        Xp[pos] = Xp_raw[m["row"]]
        M[pos] = Xm_raw[m["row"]]
    y = np.array([1 if m["label"] == "malicious" else 0 for m in manifest], dtype=np.int64)
    split = np.array([m["split"] for m in manifest])

    def idxs(name):
        return np.where(split == name)[0]

    tr, va = idxs("train"), idxs("validation")

    parts = {
        "B1": M,  # metadata only
        "B2": np.hstack([Xp, M]),  # hybrid: 373 + 96
    }
    grid = {
        "lgbm_deep": dict(n_estimators=800, num_leaves=127, learning_rate=0.05),
        "lgbm_regularised": dict(n_estimators=600, num_leaves=63, learning_rate=0.05,
                                 min_child_samples=100, feature_fraction=0.9,
                                 bagging_fraction=0.8, bagging_freq=1, reg_lambda=5.0),
    }

    results = {"B1": {}, "B2": {}}
    winners = {}
    for cand, X in parts.items():
        best = None
        for name, params in grid.items():
            model = LGBMClassifier(random_state=SEED, n_jobs=-1, verbosity=-1, **params)
            model.fit(X[tr], y[tr], eval_set=[(X[va], y[va])], eval_metric="auc",
                      callbacks=[early_stopping(50, verbose=False), log_evaluation(0)])
            pv = model.predict_proba(X[va])[:, 1]
            auc = float(roc_auc_score(y[va], pv))
            results[cand][name] = {"params": params, "best_iteration": int(model.best_iteration_ or params["n_estimators"]),
                                   "val_auc": auc}
            if best is None or auc > results[cand][best]["val_auc"]:
                best = name
        winners[cand] = (best, X)
        print(cand, "grid:", json.dumps({k: round(v["val_auc"], 4) for k, v in results[cand].items()}), "-> winner:", best)

    out_dirs = {"B1": CB / "candidate_b1", "B2": CB / "candidate_b2"}
    for d in out_dirs.values():
        d.mkdir(parents=True, exist_ok=True)
    schemas = {"B1": ("dotnet_metadata_v1", META_NAMES, schema_id()),
               "B2": ("dotnet_metadata_hybrid_v1", PE_NAMES + META_NAMES, None)}
    for cand, (best, X) in winners.items():
        params = grid[best]
        model = LGBMClassifier(random_state=SEED, n_jobs=-1, verbosity=-1, **params)
        model.fit(X[tr], y[tr])
        pv = model.predict_proba(X[va])[:, 1]
        thr = youden_j(pv, y[va])
        val_auc = float(roc_auc_score(y[va], pv))
        sname, fnames, sid = schemas[cand]
        if sid is None:
            sid = hashlib.sha256(json.dumps([sname, fnames], separators=(",", ":")).encode()).hexdigest()[:16]
        wrapper = LightGBMModel()
        wrapper.model = model
        wrapper._feature_names = fnames
        outdir = out_dirs[cand]
        art = outdir / f"candidate_{cand.lower()}_v0.1.0.joblib"
        joblib.dump(wrapper, art)
        record = {
            "candidate": f"candidate_{cand.lower()}_v0.1.0",
            "artifact": str(art),
            "artifact_sha256": hashlib.sha256(art.read_bytes()).hexdigest(),
            "schema_name": sname, "schema_id": sid, "n_features": len(fnames),
            "winner_config": best, "params": params, "seed": SEED,
            "threshold": thr,
            "threshold_source": "youden-J on candidate-B validation fold; locked test + external holdout untouched",
            "val_auc": val_auc,
            "selection_grid": results[cand],
            "status": "experimental; never registered or activated",
        }
        (outdir / f"candidate_{cand.lower()}_record.json").write_text(json.dumps(record, indent=1))
        print(cand, "frozen:", art.name, "| thr", round(thr, 4), "| val AUC", round(val_auc, 4), "| sha", record["artifact_sha256"][:16])


if __name__ == "__main__":
    main()
