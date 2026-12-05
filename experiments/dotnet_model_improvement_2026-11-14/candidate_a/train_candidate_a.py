"""dotnet model improvement: Candidate A — same 373-feature contract.

Training data = EMBER2024 dotnet train rows (audited cache, schema-1.2.0
machine/subsystem rewrite) + the new-corpus train split. Validation = EMBER
validation rows + new-corpus validation split (used for early stopping,
hyperparameter choice and threshold selection — never test). The new-corpus
test split and the 842-sample EMBER challenge set stay locked.

Artifacts under experiments/dotnet_model_improvement_2026-11-14/candidate_a/.
Production is untouched; nothing is registered or activated.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import joblib
import numpy as np
from lightgbm import LGBMClassifier, early_stopping, log_evaluation

ROOT = Path("D:/MalGuard")
sys.path.insert(0, str(ROOT))

BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
AUDIT = ROOT / "experiments" / "dotnet_pre_activation_audit_2026-11-14"
SEED = 20261114

from malguard.ml.pe_constants import SUBSYSTEM_CODES  # noqa: E402
from malguard.ml.pe_schema import PE_SCHEMA  # noqa: E402
from malguard.ml.universal_features import stable_string_key  # noqa: E402

NAMES = list(PE_SCHEMA.feature_names)
MI, SI = NAMES.index("machine"), NAMES.index("subsystem")
rev_s = {float(stable_string_key(n)): float(c) for n, c in SUBSYSTEM_CODES.items()}
rev_s[0.0] = 0.0


def load_ember():
    """Load the audited EMBER dotnet train/val/test vectors (1.2.0 semantics)."""
    recon = np.load(AUDIT / "recon_split.npz", allow_pickle=True)
    lut = recon["lut"]
    X1 = np.memmap(
        ROOT / "experiments" / "exp-001-dotnet-pe" / "cache" / "X-0699bcd0478898a7.f64",
        dtype="<f8", mode="r", shape=(646315, 373),
    )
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


def main() -> None:
    recon, gather = load_ember()
    val_rows = recon["validation"]
    X_val_emb, y_val_emb = gather(val_rows)
    test_rows = recon["test"]
    X_test_emb, y_test_emb = gather(test_rows)
    print("EMBER val/test:", X_val_emb.shape, X_test_emb.shape)
    X_tr_emb, y_tr_emb = gather(recon["train"])

    # new corpus
    meta = [json.loads(l) for l in open(BASE / "splits" / "split_manifest.jsonl", encoding="utf-8")]
    # X_new is laid out in rows.jsonl order; manifest entries carry the
    # preserved `row` field — index by it (build_splits reorders rows)
    X_new = np.memmap(BASE / "features" / "X_new.f64", dtype="<f8", mode="r", shape=(len(meta), 373))

    def new_part(name):
        sel = [m for m in meta if m["split"] == name]
        idx = np.array([m["row"] for m in sel], dtype=np.int64)
        y = np.array([1 if m["label"] == "malicious" else 0 for m in sel], dtype=np.int64)
        return np.asarray(X_new[idx]), y, idx

    X_tr_new, y_tr_new, _ = new_part("train")
    X_val_new, y_val_new, _ = new_part("validation")
    X_test_new, y_test_new, _ = new_part("test")
    print("new train/val/test:", X_tr_new.shape, X_val_new.shape, X_test_new.shape)

    X_train = np.vstack([X_tr_emb, X_tr_new])
    y_train = np.concatenate([y_tr_emb, y_tr_new])
    print("combined train:", X_train.shape, "| positives:", int(y_train.sum()))

    X_val = np.vstack([X_val_emb, X_val_new])
    y_val = np.concatenate([y_val_emb, y_val_new])

    candidates = {
        "lgbm_exp006": dict(n_estimators=400, num_leaves=63, learning_rate=0.1),
        "lgbm_deep": dict(n_estimators=800, num_leaves=127, learning_rate=0.05),
        "lgbm_regularised": dict(n_estimators=600, num_leaves=63, learning_rate=0.05,
                                 min_child_samples=100, feature_fraction=0.9, bagging_fraction=0.8,
                                 bagging_freq=1, reg_lambda=5.0),
    }
    results = {}
    best = None
    for name, params in candidates.items():
        model = LGBMClassifier(random_state=SEED, n_jobs=-1, verbosity=-1, **params)
        model.fit(
            X_train, y_train,
            eval_set=[(X_val, y_val)], eval_metric="auc",
            callbacks=[early_stopping(50, verbose=False), log_evaluation(0)],
        )
        pv = model.predict_proba(X_val)[:, 1]
        # youden-J threshold on combined validation
        order = np.argsort(-pv)
        ys = y_val[order]
        tpr = np.cumsum(ys) / max(1, ys.sum())
        fpr = np.cumsum(1 - ys) / max(1, (ys == 0).sum())
        j = tpr - fpr
        thr = float(pv[order][j.argmax()])
        from sklearn.metrics import roc_auc_score
        results[name] = {
            "params": params, "best_iteration": int(model.best_iteration_ or params["n_estimators"]),
            "threshold_youden_j_on_combined_validation": thr,
            "val_auc": float(roc_auc_score(y_val, pv)),
        }
        if best is None or results[name]["val_auc"] > results[best]["val_auc"]:
            best = name
        print(name, results[name])
    print("winner:", best)

    # refit winner on train (full n_estimators, no early stop) and freeze
    params = candidates[best]
    model = LGBMClassifier(random_state=SEED, n_jobs=-1, verbosity=-1, **params)
    model.fit(X_train, y_train)
    pv = model.predict_proba(X_val)[:, 1]
    order = np.argsort(-pv)
    ys = y_val[order]
    tpr = np.cumsum(ys) / max(1, ys.sum())
    fpr = np.cumsum(1 - ys) / max(1, (ys == 0).sum())
    thr = float(pv[order][np.argmax(tpr - fpr)])

    from malguard.ml.models.lightgbm_model import LightGBMModel
    wrapper = LightGBMModel()
    wrapper.model = model
    wrapper._feature_names = NAMES

    art = BASE / "candidate_a" / "candidate_a_v0.1.0.joblib"
    joblib.dump(wrapper, art)
    record = {
        "candidate": "candidate_a_v0.1.0",
        "artifact": str(art),
        "artifact_sha256": hashlib.sha256(art.read_bytes()).hexdigest(),
        "schema_id": PE_SCHEMA.schema_id,
        "n_features": len(NAMES),
        "winner_config": best,
        "params": params,
        "seed": SEED,
        "threshold": thr,
        "threshold_source": "youden_j on combined validation (EMBER val 39,999 + new-corpus val fold); test untouched",
        "training_composition": {
            "ember_train_rows": int(recon["train"].size),
            "new_train_rows": int(len(y_tr_new)),
            "ember_val_rows": int(len(y_val_emb)),
            "new_val_rows": int(len(y_val_new)),
        },
        "selection_grid": results,
        "status": "experimental; never registered or activated",
    }
    (BASE / "candidate_a" / "candidate_a_record.json").write_text(json.dumps(record, indent=1))
    print(json.dumps(record, indent=1)[:1200])


if __name__ == "__main__":
    main()
