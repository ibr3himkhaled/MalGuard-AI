"""Corrected Candidate B external-holdout evaluation on the rebuilt 120-file
NuGet holdout (collision-free, SHA-verified). Read-only w.r.t. all artifacts.
Writes candidate_c/evaluation/candidate_b_holdout_corrected.json.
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
sys.path.insert(0, str(BASE))

from schema.dotnet_metadata_v1 import N_FEATURES, missing_vector  # noqa: E402
from extractor.extract import extract_features  # noqa: E402
from malguard.ml.pe_schema import PE_SCHEMA  # noqa: E402

NAMES = list(PE_SCHEMA.feature_names)


def pe_features_of(data: bytes) -> list[float]:
    from malguard.ml.universal_features import extract_raw_features
    from malguard.ml.pe_features import flatten_pe_features
    flat = flatten_pe_features(extract_raw_features(data))
    return [float(flat.get(n, 0.0)) for n in NAMES]


def main() -> None:
    manifest = json.load(open(CB / "external_holdout" / "nuget_holdout_manifest_v2.json", encoding="utf-8"))
    kept = [f for f in manifest["files"] if f.get("saved_v2") and f.get("sha_verified")]
    n = len(kept)
    print("holdout files:", n)

    Xp = np.empty((n, 373)); Xm = np.empty((n, N_FEATURES))
    for i, f in enumerate(kept):
        data = Path(f["saved_v2"]).read_bytes()
        vec, diag = extract_features(data)
        Xm[i] = vec if diag["ok"] else missing_vector()
        Xp[i] = pe_features_of(data)

    recs = {}
    recs["baseline"] = (joblib.load(ROOT / "experiments" / "dotnet_candidate_v0.1.0.joblib"),
                        {"threshold": 0.5638518014236128}, "pe")
    a = json.load(open(BASE / "candidate_a" / "candidate_a_record.json", encoding="utf-8"))
    recs["candidate_a"] = (joblib.load(a["artifact"]), a, "pe")
    for cand in ("candidate_b1", "candidate_b2"):
        r = json.load(open(CB / cand / f"{cand}_record.json", encoding="utf-8"))
        recs[cand] = (joblib.load(r["artifact"]), r, r["schema_name"])

    out = {"n_files": n, "note": "corrected: 120 unique SHA-verified assemblies (replaces duplicated-row evaluation)"}
    for name, (model, rec, schema) in recs.items():
        X = {"pe": Xp, "dotnet_metadata_v1": Xm, "dotnet_metadata_hybrid_v1": np.hstack([Xp, Xm])}[schema]
        p = model.predict_proba(X)[:, 1]
        fpr = float((p >= rec["threshold"]).mean())
        out[name] = {"threshold": rec["threshold"], "fpr": fpr,
                     "fp_files": int((p >= rec["threshold"]).sum()),
                     "mean_p": float(p.mean()), "p90": float(np.percentile(p, 90))}
        print(f"{name:12} corrected NuGet holdout n={n}: FPR={fpr:.4f} ({out[name]['fp_files']}/{n}) mean_p={p.mean():.4f}")

    CC.mkdir(parents=True, exist_ok=True)
    (CC / "evaluation").mkdir(exist_ok=True)
    json.dump(out, open(CC / "evaluation" / "candidate_b_holdout_corrected.json", "w"), indent=1)
    print("saved candidate_b_holdout_corrected.json")


if __name__ == "__main__":
    main()
