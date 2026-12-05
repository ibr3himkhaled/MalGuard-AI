"""Candidate B feature ablation (VALIDATION ONLY; no locked-test/holdout use).

Groups: pe373 (existing contract), clr (CLR header), streams, tables (counts),
ratios, assembly, pinvoke, il (method bodies), resources, meta_all (96).
For each group: model trained on that group alone, and B2 minus that group.
Reports validation AUC/FPR/FNR at each model's validation youden-J threshold.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
from lightgbm import LGBMClassifier, early_stopping, log_evaluation
from sklearn.metrics import roc_auc_score

BASE = Path("D:/MalGuard/experiments/dotnet_model_improvement_2026-11-14")
CB = BASE / "candidate_b"
SEED = 20261114
N_META = 96
sys.path.insert(0, str(CB))
from schema.dotnet_metadata_v1 import FEATURE_NAMES  # noqa: E402

GROUPS = {
    "clr": [n for n in FEATURE_NAMES if n.startswith(("clr_", "md_"))],
    "tables": [n for n in FEATURE_NAMES if n.startswith("t_")],
    "ratios": [n for n in FEATURE_NAMES if n.startswith("r_")],
    "assembly": [n for n in FEATURE_NAMES if n.startswith("asm_")],
    "pinvoke": [n for n in FEATURE_NAMES if n.startswith("pi_")],
    "il": [n for n in FEATURE_NAMES if n.startswith("il_")],
    "resources": [n for n in FEATURE_NAMES if n.startswith("res_")],
}


def yj(pv, yv):
    order = np.argsort(-pv)
    ys = yv[order]
    tpr = np.cumsum(ys) / max(1, ys.sum())
    fpr = np.cumsum(1 - ys) / max(1, (ys == 0).sum())
    return float(pv[order][int(np.argmax(tpr - fpr))])


def main() -> None:
    manifest = [json.loads(l) for l in open(CB / "splits" / "split_manifest.jsonl", encoding="utf-8")]
    Xp_raw = np.memmap(BASE / "features" / "X_new.f64", dtype="<f8", mode="r", shape=(len(manifest), 373))
    Xm_raw = np.memmap(CB / "features" / "X_meta.f64", dtype="<f8", mode="r", shape=(len(manifest), N_META))
    Xp = np.empty((len(manifest), 373)); M = np.empty((len(manifest), N_META))
    for pos, m in enumerate(manifest):
        Xp[pos] = Xp_raw[m["row"]]; M[pos] = Xm_raw[m["row"]]
    y = np.array([1 if m["label"] == "malicious" else 0 for m in manifest], dtype=np.int64)
    split = np.array([m["split"] for m in manifest])
    tr, va = np.where(split == "train")[0], np.where(split == "validation")[0]

    idx_of = {n: i for i, n in enumerate(FEATURE_NAMES)}
    results = {}
    params = dict(n_estimators=600, num_leaves=63, learning_rate=0.05, min_child_samples=100)

    def run(tag, cols):
        if not cols:
            results[tag] = None
            return
        X = M[:, [idx_of[c] for c in cols]]
        model = LGBMClassifier(random_state=SEED, n_jobs=-1, verbosity=-1, **params)
        model.fit(X[tr], y[tr], eval_set=[(X[va], y[va])], eval_metric="auc",
                  callbacks=[early_stopping(50, verbose=False), log_evaluation(0)])
        pv = model.predict_proba(X[va])[:, 1]
        thr = yj(pv, y[va])
        results[tag] = {"n_features": len(cols), "val_auc": float(roc_auc_score(y[va], pv)),
                        "threshold": thr, "fpr": float((pv >= thr)[y[va] == 0].mean()),
                        "fnr": float((pv < thr)[y[va] == 1].mean())}
        print(f"{tag:28} AUC={results[tag]['val_auc']:.4f} FPR={results[tag]['fpr']:.4f} FNR={results[tag]['fnr']:.4f}")

    # pe-only reference
    model = LGBMClassifier(random_state=SEED, n_jobs=-1, verbosity=-1, **params)
    model.fit(Xp[tr], y[tr], eval_set=[(Xp[va], y[va])], eval_metric="auc",
              callbacks=[early_stopping(50, verbose=False), log_evaluation(0)])
    pv = model.predict_proba(Xp[va])[:, 1]
    thr = yj(pv, y[va])
    results["pe373_only"] = {"val_auc": float(roc_auc_score(y[va], pv)), "threshold": thr,
                             "fpr": float((pv >= thr)[y[va] == 0].mean()),
                             "fnr": float((pv < thr)[y[va] == 1].mean())}
    print(f"{'pe373_only':28} AUC={results['pe373_only']['val_auc']:.4f} FPR={results['pe373_only']['fpr']:.4f} FNR={results['pe373_only']['fnr']:.4f}")

    for g, cols in GROUPS.items():
        run(f"meta_{g}_only", cols)
    run("meta_all_96", list(FEATURE_NAMES))
    # hybrid minus each metadata group
    for g, cols in GROUPS.items():
        keep = [n for n in FEATURE_NAMES if n not in set(cols)]
        X = np.hstack([Xp, M[:, [idx_of[c] for c in keep]]])
        model = LGBMClassifier(random_state=SEED, n_jobs=-1, verbosity=-1, **params)
        model.fit(X[tr], y[tr], eval_set=[(X[va], y[va])], eval_metric="auc",
                  callbacks=[early_stopping(50, verbose=False), log_evaluation(0)])
        pv = model.predict_proba(X[va])[:, 1]
        thr = yj(pv, y[va])
        results[f"hybrid_minus_{g}"] = {"n_features": 373 + len(keep),
                                        "val_auc": float(roc_auc_score(y[va], pv)),
                                        "threshold": thr,
                                        "fpr": float((pv >= thr)[y[va] == 0].mean()),
                                        "fnr": float((pv < thr)[y[va] == 1].mean())}
        r = results[f"hybrid_minus_{g}"]
        print(f"{'hybrid_minus_' + g:28} AUC={r['val_auc']:.4f} FPR={r['fpr']:.4f} FNR={r['fnr']:.4f}")
    # full hybrid reference
    X = np.hstack([Xp, M])
    model = LGBMClassifier(random_state=SEED, n_jobs=-1, verbosity=-1, **params)
    model.fit(X[tr], y[tr], eval_set=[(X[va], y[va])], eval_metric="auc",
              callbacks=[early_stopping(50, verbose=False), log_evaluation(0)])
    pv = model.predict_proba(X[va])[:, 1]
    thr = yj(pv, y[va])
    results["hybrid_full_469"] = {"val_auc": float(roc_auc_score(y[va], pv)), "threshold": thr,
                                  "fpr": float((pv >= thr)[y[va] == 0].mean()),
                                  "fnr": float((pv < thr)[y[va] == 1].mean())}
    print(f"{'hybrid_full_469':28} AUC={results['hybrid_full_469']['val_auc']:.4f} FPR={results['hybrid_full_469']['fpr']:.4f} FNR={results['hybrid_full_469']['fnr']:.4f}")

    json.dump(results, open(CB / "evaluation" / "ablations_validation.json", "w"), indent=1)
    print("saved ablations_validation.json")


if __name__ == "__main__":
    main()
