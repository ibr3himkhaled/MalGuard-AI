"""Candidate A2 — validation-driven iteration on Candidate A.

Changes (all decided on VALIDATION data only):
  1. Sample weights: new-corpus malicious train rows get weight w in {3, 8}
     (they are only 416 of ~224k train rows, yet carry the distribution the
     baseline missed); all other rows weight 1.
  2. Threshold: chosen on the combined validation set with an explicit
     constraint — maximise recall subject to combined-validation FPR <= 0.15 —
     instead of pure youden-J. The full trade-off curve is recorded.

NOTE: the new-corpus TEST fold was inspected once (single look, after
Candidate A freeze) to quantify baseline vs A. It is therefore no longer
pristine for A-family selection; A2 selection uses validation only, and the
842-sample EMBER challenge set remains fully locked.

Writes candidate_a/candidate_a2_record.json + .joblib. Nothing is activated.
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

ROOT = Path("D:/MalGuard")
sys.path.insert(0, str(ROOT))

BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
AUDIT = ROOT / "experiments" / "dotnet_pre_activation_audit_2026-11-14"
SEED = 20261114
FPR_CAP = 0.15

from malguard.ml.pe_constants import SUBSYSTEM_CODES  # noqa: E402
from malguard.ml.pe_schema import PE_SCHEMA  # noqa: E402
from malguard.ml.universal_features import stable_string_key  # noqa: E402

NAMES = list(PE_SCHEMA.feature_names)
MI, SI = NAMES.index("machine"), NAMES.index("subsystem")
rev_s = {float(stable_string_key(n)): float(c) for n, c in SUBSYSTEM_CODES.items()}
rev_s[0.0] = 0.0


def load_ember():
    recon = np.load(AUDIT / "recon_split.npz", allow_pickle=True)
    lut = recon["lut"]
    X1 = np.memmap(ROOT / "experiments" / "exp-001-dotnet-pe" / "cache" / "X-0699bcd0478898a7.f64",
                   dtype="<f8", mode="r", shape=(646315, 373))
    CACHE = ROOT / "experiments" / "exp-002-pe-dotnet-win64" / "cache"
    y_e = np.load(CACHE / "y-e412ee4ac6809f43.npy").astype(np.int64)

    def gather(rows):
        j = lut[rows]
        assert (j >= 0).all()
        X = np.asarray(X1[j], dtype=np.float64)
        X[:, MI] = recon["mach1"][j]
        X[:, SI] = np.array([rev_s.get(float(v), 0.0) for v in X[:, SI]])
        return X, y_e[rows]

    return recon, gather


def threshold_fpr_cap(pv: np.ndarray, yv: np.ndarray, cap: float) -> tuple[float, dict]:
    order = np.argsort(-pv)
    ys = yv[order]
    tp = np.cumsum(ys)
    fp = np.cumsum(1 - ys)
    npos, nneg = max(1, ys.sum()), max(1, (ys == 0).sum())
    recall = tp / npos
    fpr = fp / nneg
    ok = fpr <= cap
    if not ok.any():
        return float(pv.max()) + 1e-9, {"recall": 0.0, "fpr": 0.0}
    k = int(np.argmax(ok))  # first (highest-threshold) index meeting the cap
    # walk to the lowest threshold that still meets the cap for max recall
    idxs = np.where(ok)[0]
    best = idxs[np.argmax(recall[idxs])]
    return float(pv[order][best]), {"recall": float(recall[best]), "fpr": float(fpr[best]),
                                    "threshold_rank": int(best)}


def main() -> None:
    recon, gather = load_ember()
    X_tr_emb, y_tr_emb = gather(recon["train"])
    X_val_emb, y_val_emb = gather(recon["validation"])
    print("EMBER train/val:", X_tr_emb.shape, X_val_emb.shape)

    meta = [json.loads(l) for l in open(BASE / "splits" / "split_manifest.jsonl", encoding="utf-8")]
    # X_new is laid out in rows.jsonl order; index via the preserved `row` field
    X_new = np.memmap(BASE / "features" / "X_new.f64", dtype="<f8", mode="r", shape=(len(meta), 373))

    def new_part(name):
        sel = [m for m in meta if m["split"] == name]
        idx = np.array([m["row"] for m in sel], dtype=np.int64)
        y = np.array([1 if m["label"] == "malicious" else 0 for m in sel], dtype=np.int64)
        return np.asarray(X_new[idx]), y

    X_tr_new, y_tr_new = new_part("train")
    X_val_new, y_val_new = new_part("validation")
    print("new train/val:", X_tr_new.shape, X_val_new.shape)

    X_train = np.vstack([X_tr_emb, X_tr_new])
    y_train = np.concatenate([y_tr_emb, y_tr_new])
    X_val = np.vstack([X_val_emb, X_val_new])
    y_val = np.concatenate([y_val_emb, y_val_new])

    grid = {}
    for w in (3.0, 8.0):
        sw = np.ones(len(y_train))
        sw[len(y_tr_emb):][y_tr_new == 1] = w
        grid[f"w{int(w)}_deep"] = dict(params=dict(n_estimators=800, num_leaves=127, learning_rate=0.05), weights=sw)
        grid[f"w{int(w)}_regularised"] = dict(params=dict(n_estimators=600, num_leaves=63, learning_rate=0.05,
                                                          min_child_samples=100, feature_fraction=0.9,
                                                          bagging_fraction=0.8, bagging_freq=1, reg_lambda=5.0), weights=sw)

    results = {}
    best = None
    best_key = None
    for name, spec in grid.items():
        model = LGBMClassifier(random_state=SEED, n_jobs=-1, verbosity=-1, **spec["params"])
        model.fit(X_train, y_train, sample_weight=spec["weights"],
                  eval_set=[(X_val, y_val)], eval_metric="auc",
                  callbacks=[early_stopping(50, verbose=False), log_evaluation(0)])
        pv = model.predict_proba(X_val)[:, 1]
        auc = float(roc_auc_score(y_val, pv))
        thr, thr_info = threshold_fpr_cap(pv, y_val, FPR_CAP)
        # validation diagnostics: new-corpus val subset only
        pv_new = model.predict_proba(X_val_new)[:, 1]
        yh_new = (pv_new >= thr).astype(int)
        new_fnr = float(((yh_new == 0) & (y_val_new == 1)).sum() / max(1, (y_val_new == 1).sum()))
        new_fpr = float(((yh_new == 1) & (y_val_new == 0)).sum() / max(1, (y_val_new == 0).sum()))
        results[name] = {
            "params": spec["params"], "weight_new_malicious": spec["weights"][len(y_tr_emb):][y_tr_new == 1][0],
            "best_iteration": int(model.best_iteration_ or spec["params"]["n_estimators"]),
            "val_auc_combined": auc, "threshold_fpr_cap_0.15": thr,
            "threshold_selection_info": thr_info,
            "new_val_fold_fnr": new_fnr, "new_val_fold_fpr": new_fpr,
        }
        # selection rule (validation only): minimise new_val_fold_fnr subject to combined-val FPR <= cap, tie-break on val AUC
        key = (new_fnr, -auc)
        if best_key is None or key < best_key:
            best_key, best, best_model = key, name, model
        print(name, {k: (round(v, 4) if isinstance(v, float) else v) for k, v in results[name].items() if k != "params"})
    print("winner:", best)

    # freeze: refit winner without early stopping (full n_estimators), re-derive threshold on validation
    spec = grid[best]
    model = LGBMClassifier(random_state=SEED, n_jobs=-1, verbosity=-1, **spec["params"])
    model.fit(X_train, y_train, sample_weight=spec["weights"])
    pv = model.predict_proba(X_val)[:, 1]
    thr, thr_info = threshold_fpr_cap(pv, y_val, FPR_CAP)
    auc = float(roc_auc_score(y_val, pv))

    from malguard.ml.models.lightgbm_model import LightGBMModel
    wrapper = LightGBMModel()
    wrapper.model = model
    wrapper._feature_names = NAMES
    art = BASE / "candidate_a" / "candidate_a2_v0.1.0.joblib"
    joblib.dump(wrapper, art)
    record = {
        "candidate": "candidate_a2_v0.1.0",
        "artifact": str(art),
        "artifact_sha256": hashlib.sha256(art.read_bytes()).hexdigest(),
        "schema_id": PE_SCHEMA.schema_id,
        "n_features": len(NAMES),
        "winner_config": best,
        "params": spec["params"],
        "seed": SEED,
        "threshold": thr,
        "threshold_source": f"max recall subject to combined-validation FPR <= {FPR_CAP}; validation only",
        "threshold_selection_info": thr_info,
        "val_auc_combined": auc,
        "training_composition": {
            "ember_train_rows": int(recon["train"].size),
            "new_train_rows": int(len(y_tr_new)),
            "weight_new_malicious": float(spec["weights"][len(y_tr_emb):][y_tr_new == 1][0]),
        },
        "selection_grid": results,
        "test_fold_inspection_disclosure": "new-corpus test fold inspected once after Candidate A freeze; A2 selected on validation only",
        "status": "experimental; never registered or activated",
    }
    (BASE / "candidate_a" / "candidate_a2_record.json").write_text(json.dumps(record, indent=1))
    print("saved", art)


if __name__ == "__main__":
    main()
