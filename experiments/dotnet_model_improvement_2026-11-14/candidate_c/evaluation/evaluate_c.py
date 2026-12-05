"""Candidate C evaluation.

Groups evaluated here:
 C. Previous NuGet holdout (120 assemblies, reserved) — the key comparison.
 D. Fresh external benign holdout (Source B packages + Source A files never
    used in training/validation/test).
 F. Architecture slices (I386 / AMD64) on the C locked test fold.
Calibration (ECE/Brier) on locked test and holdouts.

Group A (EMBER historical diagnostics) and B (previous-corpus historical
comparison) are in evaluate_c_historical.py. Group E (managed malware
diagnostics): no source available (MalwareBazaar 401; 'Order of Six Angles'
collection not found) — documented.

Models: baseline, candidate_a, candidate_b1, candidate_b2, candidate_c1,
candidate_c2 — each scored with its own schema and threshold.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import average_precision_score, brier_score_loss, confusion_matrix, roc_auc_score

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
CB = BASE / "candidate_b"
CC = BASE / "candidate_c"

sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(CB))
sys.path.insert(0, str(BASE / "candidate_b" / "schema"))

from dotnet_metadata_v1 import N_FEATURES, missing_vector  # noqa: E402
from malguard.ml.pe_schema import PE_SCHEMA  # noqa: E402
from malguard.ml.universal_features import extract_raw_features  # noqa: E402
from malguard.ml.pe_features import flatten_pe_features  # noqa: E402

PE_NAMES = list(PE_SCHEMA.feature_names)


def metrics(y, p, thr):
    yh = (p >= thr).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, yh, labels=[0, 1]).ravel()
    out = {"n": int(len(y)), "pos": int(y.sum()), "neg": int((y == 0).sum()),
           "tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn),
           "confusion": [[int(tn), int(fp)], [int(fn), int(tp)]], "threshold": thr}
    out["accuracy"] = (tp + tn) / len(y)
    out["precision"] = tp / (tp + fp) if tp + fp else None
    out["recall"] = tp / (tp + fn) if tp + fn else None
    out["specificity"] = tn / (tn + fp) if tn + fp else None
    out["f1"] = 2 * tp / (2 * tp + fp + fn) if (2 * tp + fp + fn) else None
    out["fpr"] = fp / (fp + tn)
    out["fnr"] = fn / (fn + tp)
    den = ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5
    out["mcc"] = (tp * tn - fp * fn) / den if den else None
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
    recs["baseline"] = (joblib.load(ROOT / "experiments" / "dotnet_candidate_v0.1.0.joblib"),
                        {"threshold": 0.5638518014236128}, "pe")
    a = json.load(open(BASE / "candidate_a" / "candidate_a_record.json", encoding="utf-8"))
    recs["candidate_a"] = (joblib.load(a["artifact"]), a, "pe")
    for cand in ("candidate_b1", "candidate_b2"):
        r = json.load(open(CB / cand / f"{cand}_record.json", encoding="utf-8"))
        recs[cand] = (joblib.load(r["artifact"]), r, r["schema_name"])
    for cand in ("candidate_c1", "candidate_c2"):
        r = json.load(open(CC / cand / f"{cand}_record.json", encoding="utf-8"))
        recs[cand] = (joblib.load(r["artifact"]), r, r["schema_name"])
    return recs


def featurize_files(paths):
    Xp = np.empty((len(paths), 373))
    Xm = np.empty((len(paths), N_FEATURES))
    import io
    from contextlib import redirect_stderr, redirect_stdout
    from extractor.extract import extract_features
    for i, p in enumerate(paths):
        data = Path(p).read_bytes()
        sink = io.StringIO()
        with redirect_stdout(sink), redirect_stderr(io.StringIO()):
            vec, diag = extract_features(data)
        Xm[i] = vec if diag["ok"] else missing_vector()
        flat = flatten_pe_features(extract_raw_features(data))
        Xp[i] = [float(flat.get(n, 0.0)) for n in PE_NAMES]
    return Xp, Xm


FEATS = {"pe": lambda Xp, Xm: Xp,
         "dotnet_metadata_v1": lambda Xp, Xm: Xm,
         "dotnet_metadata_hybrid_v1": lambda Xp, Xm: np.hstack([Xp, Xm])}


def main() -> None:
    recs = load_models()
    manifest = [json.loads(l) for l in open(CC / "splits" / "split_manifest_c.jsonl", encoding="utf-8")]
    n = len(manifest)
    Xp = np.fromfile(CC / "features" / "X_pe.f64", dtype="<f8").reshape(n, 373)
    Xm = np.fromfile(CC / "features" / "X_meta.f64", dtype="<f8").reshape(n, N_FEATURES)
    y = np.array([1 if m["label"] == "malicious" else 0 for m in manifest], dtype=np.int64)
    split = np.array([m["split"] for m in manifest])

    out = {}
    # ---- C locked test fold ----
    te = np.where(split == "test")[0]
    historical_mask = np.array([m["row_kind"] == "previous_corpus" for m in manifest])[te]
    out["locked_test"] = {"all": {}, "previous_corpus_rows_only": {}, "new_rows_only": {}}
    print("locked test n:", len(te), "| pos:", int(y[te].sum()),
          "| historical rows:", int(historical_mask.sum()))
    for name, (model, rec, schema) in recs.items():
        p = model.predict_proba(FEATS[schema](Xp[te], Xm[te]))[:, 1]
        out["locked_test"]["all"][name] = metrics(y[te], p, rec["threshold"])
        if historical_mask.any():
            out["locked_test"]["previous_corpus_rows_only"][name] = metrics(
                y[te][historical_mask], p[historical_mask], rec["threshold"])
        if (~historical_mask).any():
            out["locked_test"]["new_rows_only"][name] = metrics(
                y[te][~historical_mask], p[~historical_mask], rec["threshold"])
        m = out["locked_test"]["all"][name]
        print(f"{name:12} test: FPR={m['fpr']:.4f} FNR={m['fnr']:.4f} MCC={m['mcc']:.4f} AUC={m.get('roc_auc', 0):.4f}")

    # AMD64/I386 slices on test
    for tag, mach in (("i386", 332), ("amd64", 34404)):
        sel = np.array([(m.get("machine") == mach) for m in [manifest[i] for i in te]])
        if sel.sum() and ((y[te] == 1) & sel).sum() > 0:
            out[f"slice_{tag}"] = {}
            for name, (model, rec, schema) in recs.items():
                p = model.predict_proba(FEATS[schema](Xp[te], Xm[te]))[:, 1]
                out[f"slice_{tag}"][name] = metrics(y[te][sel], p[sel], rec["threshold"])
                s = out[f"slice_{tag}"][name]
                print(f"    {tag} {name}: n={s['n']} FPR={s['fpr']:.4f} FNR={s['fnr']:.4f}")

    # ---- previous NuGet holdout (reserved, 120) ----
    hm = json.load(open(CB / "external_holdout" / "nuget_holdout_manifest_v2.json", encoding="utf-8"))
    kept = [f for f in hm["files"] if f.get("saved_v2") and f.get("sha_verified")]
    Xp_h, Xm_h = featurize_files([f["saved_v2"] for f in kept])
    yh = np.zeros(len(kept), dtype=np.int64)
    out["prev_nuget_holdout"] = {"n": len(kept), "label": "benign-only", "models": {}}
    print("prev NuGet holdout (reserved):", len(kept))
    for name, (model, rec, schema) in recs.items():
        p = model.predict_proba(FEATS[schema](Xp_h, Xm_h))[:, 1]
        fpr = float((p >= rec["threshold"]).mean())
        out["prev_nuget_holdout"]["models"][name] = {"threshold": rec["threshold"], "fpr": fpr,
                                                     "fp": int((p >= rec["threshold"]).sum()),
                                                     "mean_p": float(p.mean())}
        print(f"{name:12} FPR={fpr:.4f} ({out['prev_nuget_holdout']['models'][name]['fp']}/{len(kept)})")

    # ---- fresh external holdout ----
    fh_rows = [m for m in manifest if m["split"] == "fresh_holdout"]
    paths = [m["path"] for m in fh_rows]
    Xp_f, Xm_f = featurize_files(paths)
    out["fresh_holdout"] = {"n": len(paths),
                            "sources": {s: sum(1 for m in fh_rows if m["row_kind"] == s)
                                        for s in {m["row_kind"] for m in fh_rows}},
                            "models": {}}
    print("fresh holdout:", len(paths))
    for name, (model, rec, schema) in recs.items():
        p = model.predict_proba(FEATS[schema](Xp_f, Xm_f))[:, 1]
        fpr = float((p >= rec["threshold"]).mean())
        out["fresh_holdout"]["models"][name] = {"threshold": rec["threshold"], "fpr": fpr,
                                                "fp": int((p >= rec["threshold"]).sum()),
                                                "mean_p": float(p.mean())}
        print(f"{name:12} FPR={fpr:.4f} ({out['fresh_holdout']['models'][name]['fp']}/{len(paths)})")

    (CC / "evaluation").mkdir(exist_ok=True)
    json.dump(out, open(CC / "evaluation" / "candidate_c_evaluation.json", "w"), indent=1)
    print("saved candidate_c_evaluation.json")


if __name__ == "__main__":
    main()
