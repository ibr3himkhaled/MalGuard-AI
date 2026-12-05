"""Candidate B failure attribution: why did B2 score 52.5% FPR on the NuGet
holdout while Candidate A scored 0%?

Analysis (static, no execution):
1. Extract dotnet_metadata_v1 vectors for the 120 holdout assemblies and the
   corpus benign training rows.
2. Score holdout with B2; identify false positives and their confidence.
3. For each metadata feature, compare the distribution (mean/std, quantiles)
   of corpus-benign-EXE vs holdout-DLL. Rank by standardized mean shift.
4. For the top FPs, report the largest per-feature deviations from the
   corpus benign mean.
5. Per-package breakdown of FPs.
Writes candidate_c/evaluation/b2_failure_attribution.json.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
CB = BASE / "candidate_b"
CC = BASE / "candidate_c"
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(CB))

from schema.dotnet_metadata_v1 import FEATURE_NAMES, N_FEATURES, missing_vector  # noqa: E402
from extractor.extract import extract_features  # noqa: E402

META_IX = {n: i for i, n in enumerate(FEATURE_NAMES)}


def main() -> None:
    # corpus benign (train split) metadata vectors
    manifest = [json.loads(l) for l in open(CB / "splits" / "split_manifest.jsonl", encoding="utf-8")]
    Xm_raw = np.memmap(CB / "features" / "X_meta.f64", dtype="<f8", mode="r", shape=(len(manifest), N_FEATURES))
    ok_meta = np.array([json.loads(l)["ok"] for l in open(CB / "features" / "meta_rows.jsonl", encoding="utf-8")])
    benign_tr = np.array([m["row"] for m in manifest if m["label"] == "benign" and m["split"] == "train"])
    Xb = np.asarray(Xm_raw[benign_tr])
    Xb = Xb[ok_meta[benign_tr]]
    print("corpus benign train vectors:", Xb.shape)

    # holdout metadata vectors
    hm = json.load(open(CB / "external_holdout" / "nuget_holdout_manifest_v2.json", encoding="utf-8"))
    kept = [f for f in hm["files"] if f.get("saved_v2") and f.get("sha_verified")]
    Xh = np.empty((len(kept), N_FEATURES))
    recs = []
    for i, f in enumerate(kept):
        vec, diag = extract_features(Path(f["saved_v2"]).read_bytes())
        Xh[i] = vec if diag["ok"] else missing_vector()
        recs.append({"package": f["package"], "version": f["version"], "tfm": f["tfm"],
                     "file": Path(f["saved_v2"]).name})
    print("holdout vectors:", Xh.shape)

    # B2 scores
    rec = json.load(open(CB / "candidate_b2" / "candidate_b2_record.json", encoding="utf-8"))
    model = joblib.load(rec["artifact"])
    Xp = np.load(CC / "evaluation" / "_holdout_pe_features.npy") if False else None
    # rebuild PE features for hybrid scoring
    from malguard.ml.pe_schema import PE_SCHEMA
    from malguard.ml.universal_features import extract_raw_features
    from malguard.ml.pe_features import flatten_pe_features
    NAMES = list(PE_SCHEMA.feature_names)
    Xp = np.empty((len(kept), 373))
    for i, f in enumerate(kept):
        flat = flatten_pe_features(extract_raw_features(Path(f["saved_v2"]).read_bytes()))
        Xp[i] = [float(flat.get(n, 0.0)) for n in NAMES]
    p = model.predict_proba(np.hstack([Xp, Xh]))[:, 1]
    thr = rec["threshold"]
    fp = p >= thr
    print(f"B2 holdout FPR: {fp.mean():.4f} ({int(fp.sum())}/{len(kept)})")

    # distribution shift per feature (corpus benign EXE vs holdout DLL)
    mu_b, sd_b = Xb.mean(axis=0), Xb.std(axis=0) + 1e-12
    mu_h = Xh.mean(axis=0)
    zshift = (mu_h - mu_b) / sd_b
    q_b = np.percentile(Xb, [10, 50, 90], axis=0)
    q_h = np.percentile(Xh, [10, 50, 90], axis=0)
    shift_rank = np.argsort(-np.abs(zshift))
    shifts = []
    for i in shift_rank[:25]:
        shifts.append({"feature": FEATURE_NAMES[i], "z_shift": round(float(zshift[i]), 2),
                       "benign_mu": round(float(mu_b[i]), 3), "holdout_mu": round(float(mu_h[i]), 3),
                       "benign_q50": round(float(q_b[1, i]), 3), "holdout_q50": round(float(q_h[1, i]), 3),
                       "holdout_q10": round(float(q_h[0, i]), 3), "holdout_q90": round(float(q_h[2, i], ), 3),
                       "frac_outside_benign_10_90": round(float(((Xh[:, i] < q_b[0, i]) | (Xh[:, i] > q_b[2, i])).mean()), 3)})

    # top FP files and their worst features
    order = np.argsort(-p)
    fps = []
    for i in order[:15]:
        if not fp[i]:
            continue
        dev = np.abs((Xh[i] - mu_b) / sd_b)
        worst = np.argsort(-dev)[:6]
        fps.append({"package": recs[i]["package"], "version": recs[i]["version"], "tfm": recs[i]["tfm"],
                    "p_b2": round(float(p[i]), 4),
                    "largest_deviations": [{"feature": FEATURE_NAMES[j], "value": round(float(Xh[i, j]), 3),
                                            "z_vs_corpus_benign": round(float(dev[j]), 1)} for j in worst]})
    # per-package
    from collections import defaultdict
    per_pkg = defaultdict(lambda: [0, 0])
    for i, r in enumerate(recs):
        per_pkg[r["package"]][1] += 1
        per_pkg[r["package"]][0] += int(fp[i])
    per_pkg = {k: {"fp": v[0], "n": v[1]} for k, v in sorted(per_pkg.items())}

    out = {"n_holdout": len(kept), "b2_threshold": thr, "fpr": float(fp.mean()),
           "n_fp": int(fp.sum()),
           "interpretation": "shift table shows which metadata dimensions separate corpus benign EXEs from library DLLs",
           "top_distribution_shifts": shifts, "top_false_positives": fps, "fp_by_package": per_pkg}
    json.dump(out, open(CC / "evaluation" / "b2_failure_attribution.json", "w"), indent=1)
    print("saved b2_failure_attribution.json")
    for s in shifts[:10]:
        print(f"  {s['feature']:28} z={s['z_shift']:+.1f} benign_mu={s['benign_mu']} holdout_mu={s['holdout_mu']} outside10-90={s['frac_outside_benign_10_90']}")


if __name__ == "__main__":
    main()
