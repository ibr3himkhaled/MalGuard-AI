"""Candidate C historical evaluation (groups A and B of the protocol).

A. EMBER-side diagnostics reproduced from the Candidate A/B missions using the
   preserved recon_split.npz + feature cache (373-feature models only:
   baseline, candidate_a, candidate_c2). EMBER test-fold FNR by machine, and
   the 842-sample challenge diagnostic. Clearly labeled reproduced history.
B. Previous independent corpus: the Candidate B locked test rows are part of
   Candidate C's test fold (disclosed non-pristine); the split-out metrics for
   those rows are reported in evaluate_c.py; this script adds the previous
   corpus *validation* rows as an additional historical reference point.

Nothing here is used for any selection decision.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import confusion_matrix

ROOT = Path("D:/MalGuard")
AUDIT = ROOT / "experiments" / "dotnet_pre_activation_audit_2026-11-14"
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
CB = BASE / "candidate_b"
CC = BASE / "candidate_c"

sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(CB))
sys.path.insert(0, str(BASE / "candidate_b" / "schema"))

from malguard.ml.pe_schema import PE_SCHEMA  # noqa: E402
from malguard.ml.pe_constants import SUBSYSTEM_CODES  # noqa: E402
from malguard.ml.universal_features import stable_string_key  # noqa: E402

NAMES = list(PE_SCHEMA.feature_names)
MI, SI = NAMES.index("machine"), NAMES.index("subsystem")


def main() -> None:
    rev = {float(stable_string_key(n)): float(c) for n, c in SUBSYSTEM_CODES.items()}
    rev[0.0] = 0.0
    recon = np.load(AUDIT / "recon_split.npz", allow_pickle=True)
    lut = recon["lut"]
    ember_test = recon["test"]
    ch = recon["challenge"]
    X1 = np.memmap(ROOT / "experiments" / "exp-001-dotnet-pe" / "cache" / "X-0699bcd0478898a7.f64",
                   dtype="<f8", mode="r", shape=(646315, 373))
    y_e = np.load(ROOT / "experiments" / "exp-002-pe-dotnet-win64" / "cache" / "y-e412ee4ac6809f43.npy").astype(int)

    def prep(idx):
        X = np.asarray(X1[lut[idx]], dtype=np.float64)
        X[:, MI] = recon["mach1"][lut[idx]]
        X[:, SI] = np.array([rev.get(float(v), 0.0) for v in X[:, SI]])
        return X, y_e[lut[idx]]

    models = {
        "baseline": (joblib.load(ROOT / "experiments" / "dotnet_candidate_v0.1.0.joblib"), 0.5638518014236128),
        "candidate_a": (joblib.load(BASE / "candidate_a" / "candidate_a_v0.1.0.joblib"),
                        json.load(open(BASE / "candidate_a" / "candidate_a_record.json", encoding="utf-8"))["threshold"]),
        # NOTE: candidate_c2 is a 469-feature hybrid; the EMBER-side cache only
        # holds 373-feature vectors (raw EMBER binaries are no longer on disk,
        # so the 96 metadata features are not computable there). C2's
        # EMBER/challenge historical behavior is therefore NOT evaluable —
        # documented limitation, same as Candidates B1/B2 in mission B.
    }

    out = {"_note": "reproduced historical diagnostics; not used for any selection"}
    # EMBER test fold
    X, y = prep(ember_test)
    mach = X[:, MI]
    out["ember_test"] = {"n": int(len(y)), "pos": int(y.sum())}
    for name, (m, thr) in models.items():
        p = m.predict_proba(X)[:, 1]
        yh = (p >= thr).astype(int)
        tn, fp, fn, tp = confusion_matrix(y, yh, labels=[0, 1]).ravel()
        rec = {"threshold": thr, "fpr": float(fp / (fp + tn)), "fnr": float(fn / (fn + tp)),
               "fp": int(fp), "fn": int(fn), "n": int(len(y))}
        for tag, mv in (("i386", 332), ("amd64", 34404)):
            sel = mach == mv
            if sel.any():
                a = y[sel] == 0; b = yh[sel] == 1
                rec[f"{tag}_n"] = int(sel.sum())
                rec[f"{tag}_fpr"] = float((yh[sel][y[sel] == 0] == 1).mean()) if (y[sel] == 0).any() else None
                rec[f"{tag}_fnr"] = float((yh[sel][y[sel] == 1] == 0).mean()) if (y[sel] == 1).any() else None
        out["ember_test"][name] = rec
        print(f"{name:12} EMBER test FPR={rec['fpr']:.4f} FNR={rec['fnr']:.4f} | amd64 n={rec.get('amd64_n')} FNR={rec.get('amd64_fnr')}")

    # challenge (842)
    Xc, yc = prep(ch)
    out["challenge_842"] = {"n": int(len(yc)), "pos": int(yc.sum())}
    for name, (m, thr) in models.items():
        p = m.predict_proba(Xc)[:, 1]
        yh = (p >= thr).astype(int)
        fn = int(((yh == 0) & (yc == 1)).sum())
        out["challenge_842"][name] = {"threshold": thr, "fn": fn, "fnr": fn / len(yc)}
        print(f"{name:12} challenge FNR={fn / len(yc):.4f} ({fn}/{len(yc)})")

    # previous corpus validation rows (historical reference, B-split)
    b_manifest = [json.loads(l) for l in open(CB / "splits" / "split_manifest.jsonl", encoding="utf-8")]
    va_rows = [m["row"] for m in b_manifest if m["split"] == "validation"]
    Xp_b = np.fromfile(CB / "features" / "X_meta.f64", dtype="<f8")  # placeholder to avoid confusion
    Xp_prev = np.memmap(BASE / "features" / "X_new.f64", dtype="<f8", mode="r", shape=(len(b_manifest), 373))
    Xv = np.asarray(Xp_prev[va_rows], dtype=np.float64)
    yv = np.array([1 if b_manifest[i]["label"] == "malicious" else 0 for i, m in enumerate(b_manifest) if m["split"] == "validation"])
    out["prev_corpus_validation"] = {"n": int(len(yv)), "pos": int(yv.sum())}
    for name, (m, thr) in models.items():
        p = m.predict_proba(Xv)[:, 1]
        yh = (p >= thr).astype(int)
        tn, fp, fn, tp = confusion_matrix(yv, yh, labels=[0, 1]).ravel()
        out["prev_corpus_validation"][name] = {"fpr": float(fp / (fp + tn)), "fnr": float(fn / (fn + tp)),
                                               "fp": int(fp), "fn": int(fn)}
        print(f"{name:12} prev-corpus val FPR={fp / (fp + tn):.4f} FNR={fn / (fn + tp):.4f}")

    json.dump(out, open(CC / "evaluation" / "candidate_c_historical.json", "w"), indent=1)
    print("saved candidate_c_historical.json")


if __name__ == "__main__":
    main()
