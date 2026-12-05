"""Candidate B evaluation: locked test fold, NuGet external holdout (benign
FPR), ablations, AMD64 slices, calibration.

Every model is scored with its own feature contract:
  baseline      : 373 PE features, threshold 0.5638518014236128
  candidate_a   : 373 PE features, threshold from its record
  candidate_b1  : 96 metadata features, threshold from its record
  candidate_b2  : 373+96 hybrid, threshold from its record
The locked test fold was already inspected once during Candidate A; the NuGet
holdout is inspected here for the first time (benign-FPR holdout; no malicious
external holdout exists — disclosed).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import average_precision_score, brier_score_loss, confusion_matrix, roc_auc_score

BASE = Path("D:/MalGuard/experiments/dotnet_model_improvement_2026-11-14")
ROOT = Path("D:/MalGuard")
CB = BASE / "candidate_b"

sys.path.insert(0, str(ROOT))  # baseline joblib pickles reference malguard.*
N_META = 96

sys.path.insert(0, str(CB))
from schema.dotnet_metadata_v1 import missing_vector  # noqa: E402


def metrics(y, p, thr):
    yh = (p >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, yh, labels=[0, 1]).ravel()
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    out = {"n": int(len(y)), "pos": int(y.sum()), "neg": int((y == 0).sum()),
           "tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn),
           "confusion": [[int(tn), int(fp)], [int(fn), int(tp)]], "threshold": thr}
    out["accuracy"] = (tp + tn) / len(y)
    out["precision"] = prec
    out["recall"] = rec
    out["fpr"] = fp / (fp + tn)
    out["fnr"] = fn / (fn + tp)
    out["mcc"] = ((tp * tn - fp * fn) / ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5) if min(tp + fp, tp + fn, tn + fp, tn + fn) > 0 else None
    if 0 < y.sum() < len(y):
        out["roc_auc"] = float(roc_auc_score(y, p))
        out["pr_auc"] = float(average_precision_score(y, p))
    out["brier"] = float(brier_score_loss(y, p))
    bins = np.clip((p * 15).astype(int), 0, 14)
    ece = 0.0
    for b in range(15):
        m = bins == b
        if m.any():
            ece += m.mean() * abs(p[m].mean() - y[m].mean())
    out["ece_15bin"] = ece
    return out


def load_models():
    recs = {}
    base_rec = {"threshold": 0.5638518014236128, "artifact_sha256": "691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d47d3c33d88a2c"}
    recs["baseline"] = (joblib.load(ROOT / "experiments" / "dotnet_candidate_v0.1.0.joblib"), base_rec, "pe")
    a = json.load(open(BASE / "candidate_a" / "candidate_a_record.json", encoding="utf-8"))
    recs["candidate_a"] = (joblib.load(a["artifact"]), a, "pe")
    for cand in ("candidate_b1", "candidate_b2"):
        r = json.load(open(CB / cand / f"{cand}_record.json", encoding="utf-8"))
        recs[cand] = (joblib.load(r["artifact"]), r, r["schema_name"])
    return recs


def main() -> None:
    recs = load_models()
    manifest = [json.loads(l) for l in open(CB / "splits" / "split_manifest.jsonl", encoding="utf-8")]
    rows_used = [m["row"] for m in manifest]
    assert sorted(rows_used) == list(range(len(manifest)))
    Xp_raw = np.memmap(BASE / "features" / "X_new.f64", dtype="<f8", mode="r", shape=(len(manifest), 373))
    Xm_raw = np.memmap(CB / "features" / "X_meta.f64", dtype="<f8", mode="r", shape=(len(manifest), N_META))
    Xp = np.empty((len(manifest), 373)); M = np.empty((len(manifest), N_META))
    for pos, m in enumerate(manifest):
        Xp[pos] = Xp_raw[m["row"]]; M[pos] = Xm_raw[m["row"]]
    ok_meta = np.array([json.loads(l)["ok"] for l in open(CB / "features" / "meta_rows.jsonl", encoding="utf-8")])[rows_used]
    M[~ok_meta] = missing_vector()
    y = np.array([1 if m["label"] == "malicious" else 0 for m in manifest], dtype=np.int64)
    split = np.array([m["split"] for m in manifest])
    te = np.where(split == "test")[0]

    FEATS = {"pe": Xp, "dotnet_metadata_v1": M,
             "dotnet_metadata_hybrid_v1": np.hstack([Xp, M])}

    out = {}
    for name, (model, rec, schema) in recs.items():
        X = FEATS[schema]
        p = model.predict_proba(X[te])[:, 1]
        m = metrics(y[te], p, rec["threshold"])
        out[name] = m
        print(f"{name:12} test: FPR={m['fpr']:.4f} FNR={m['fnr']:.4f} MCC={m['mcc']:.4f} AUC={m.get('roc_auc', 0):.4f} ECE={m['ece_15bin']:.4f}")
        # AMD64 / I386 slices on test
        for mach, tag in ((332, "i386"), (34404, "amd64")):
            sel = np.array([mm.get("machine") == mach for mm in
                            [manifest[i] for i in te]])
            if sel.sum() and ((y[te] == 1) & sel).sum() > 0:
                out[name][f"slice_{tag}"] = metrics(y[te][sel], p[sel], rec["threshold"])
                s = out[name][f"slice_{tag}"]
                print(f"    {tag}: n={s['n']} FPR={s['fpr']:.4f} FNR={s['fnr']:.4f}")

    # ---- NuGet external benign holdout (first inspection) ----
    import hashlib
    from schema.dotnet_metadata_v1 import N_FEATURES
    sys.path.insert(0, str(CB))
    from extractor.extract import extract_features
    hold_dir = Path("D:/MalGuard-ResearchData/dotnet_improvement/nuget_holdout")
    hold_manifest = json.load(open(CB / "external_holdout" / "nuget_holdout_manifest.json", encoding="utf-8"))
    kept = [f for f in hold_manifest["files"] if f.get("saved")]
    Xh_p = np.empty((len(kept), 373))
    Xh_m = np.empty((len(kept), N_FEATURES))
    from malguard.ml.universal_features import extract_raw_features
    from malguard.ml.pe_features import flatten_pe_features
    from malguard.ml.pe_schema import PE_SCHEMA
    NAMES = list(PE_SCHEMA.feature_names)
    for i, f in enumerate(kept):
        data = Path(f["saved"]).read_bytes()
        vec, diag = extract_features(data)
        Xh_m[i] = vec if diag["ok"] else missing_vector()
        flat = flatten_pe_features(extract_raw_features(data))
        Xh_p[i] = [float(flat.get(n, 0.0)) for n in NAMES]
    yh = np.zeros(len(kept), dtype=np.int64)
    out["external_holdout"] = {"n": len(kept), "label": "benign-only (no malicious external set available)",
                               "files": {}}
    for name, (model, rec, schema) in recs.items():
        X = FEATS[schema]
        if schema == "dotnet_metadata_v1":
            Xh = Xh_m
        elif schema == "dotnet_metadata_hybrid_v1":
            Xh = np.hstack([Xh_p, Xh_m])
        else:
            Xh = Xh_p
        p = model.predict_proba(Xh)[:, 1]
        fpr = float((p >= rec["threshold"]).mean())
        out["external_holdout"]["files"][name] = {"threshold": rec["threshold"], "fpr": fpr,
                                                  "mean_p": float(p.mean()),
                                                  "p90": float(np.percentile(p, 90))}
        print(f"{name:12} NuGet benign holdout (n={len(kept)}): FPR={fpr:.4f} mean_p={p.mean():.4f}")

    json.dump(out, open(CB / "evaluation" / "candidate_b_evaluation.json", "w"), indent=1)
    print("saved candidate_b_evaluation.json")


if __name__ == "__main__":
    main()
