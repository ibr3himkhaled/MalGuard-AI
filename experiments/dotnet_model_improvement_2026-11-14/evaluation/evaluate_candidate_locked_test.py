"""dotnet model improvement: evaluate an experimental candidate on LOCKED test data.

Targets (never used for selection):
  - new-corpus test split (Benign-NET + Canadian-AI, withheld from training)
  - EMBER test rows (59,950, via the audit recon split)
The 842-sample challenge set is handled separately (final locked eval only).

Usage: python train.py path <candidate_artifact.joblib> --record <record.json>
Reads candidate_record JSON for the threshold. Writes evaluation JSON.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import average_precision_score, brier_score_loss, confusion_matrix, roc_auc_score

ROOT = Path("D:/MalGuard")
sys.path.insert(0, str(ROOT))

BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
AUDIT = ROOT / "experiments" / "dotnet_pre_activation_audit_2026-11-14"


def full_metrics(y, p, yhat):
    tn, fp, fn, tp = confusion_matrix(y, yhat, labels=[0, 1]).ravel()
    n = y.size
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    spec = tn / (tn + fp) if tn + fp else None
    out = {
        "n": int(n), "positives": int(y.sum()), "negatives": int((y == 0).sum()),
        "tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }
    out["accuracy"] = (tp + tn) / n
    out["precision"] = prec
    out["recall"] = rec
    out["f1"] = 2 * prec * rec / (prec + rec) if prec is not None and rec is not None and prec + rec else None
    out["specificity"] = spec
    out["balanced_accuracy"] = (rec + spec) / 2 if rec is not None and spec is not None else None
    den = ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5
    out["mcc"] = (tp * tn - fp * fn) / den if den > 0 else None
    out["fpr"] = fp / (fp + tn) if fp + tn else None
    out["fnr"] = fn / (fn + tp) if fn + tp else None
    out["fdr"] = fp / (fp + tp) if fp + tp else None
    out["npv"] = tn / (tn + fn) if tn + fn else None
    out["roc_auc"] = roc_auc_score(y, p) if 0 < y.sum() < n else None
    out["pr_auc"] = average_precision_score(y, p) if 0 < y.sum() < n else None
    out["brier"] = brier_score_loss(y, p)
    bins = np.clip((p * 15).astype(int), 0, 14)
    ece = 0.0
    for b in range(15):
        mask = bins == b
        if mask.any():
            ece += mask.mean() * abs(p[mask].mean() - y[mask].mean())
    out["ece_15bin"] = ece
    return out


def main(art_path: str, rec_path: str) -> None:
    art = Path(art_path)
    rec = json.load(open(rec_path, encoding="utf-8"))
    thr = rec["threshold"]
    sha = hashlib.sha256(art.read_bytes()).hexdigest()
    assert sha == rec["artifact_sha256"], f"artifact hash mismatch: {sha}"
    model = joblib.load(art)

    out = {"artifact": art.name, "artifact_sha256": sha, "threshold": thr,
           "candidate": rec.get("candidate")}

    # ---- new-corpus test fold ----
    meta = [json.loads(l) for l in open(BASE / "splits" / "split_manifest.jsonl", encoding="utf-8")]
    # index X_new (rows.jsonl layout) via the preserved `row` field
    test_meta = [m for m in meta if m["split"] == "test"]
    test_rows_idx = np.array([m["row"] for m in test_meta], dtype=np.int64)
    X_new = np.memmap(BASE / "features" / "X_new.f64", dtype="<f8", mode="r", shape=(len(meta), 373))
    Xt = np.asarray(X_new[test_rows_idx])
    y = np.array([1 if m["label"] == "malicious" else 0 for m in test_meta], dtype=np.int64)
    p = np.empty(len(test_meta))
    for s in range(0, len(test_meta), 20000):
        p[s:s + 20000] = model.predict_proba(Xt[s:s + 20000])[:, 1]
    yhat = (p >= thr).astype(np.int64)
    out["new_corpus_test"] = full_metrics(y, p, yhat)
    m = out["new_corpus_test"]
    print("new-corpus test: n=%d FPR=%.4f FNR=%.4f MCC=%.4f AUC=%.4f PR-AUC=%.4f ECE=%.4f" % (
        m["n"], m["fpr"], m["fnr"], m["mcc"], m["roc_auc"], m["pr_auc"], m["ece_15bin"]))

    # slices: source, machine
    slices = {}
    srcs = sorted(set(m["source"] for m in test_meta))
    for sname in srcs:
        idx = [k for k, mm in enumerate(test_meta) if mm["source"] == sname]
        if idx:
            slices[sname] = full_metrics(y[idx], p[idx], yhat[idx])
    for mach in (332, 34404):
        idx = [k for k, mm in enumerate(test_meta) if mm.get("machine") == mach]
        if idx:
            slices[f"machine_{mach}"] = full_metrics(y[idx], p[idx], yhat[idx])
    out["new_corpus_test_slices"] = slices

    # ---- EMBER test rows (59,950) ----
    recon = np.load(AUDIT / "recon_split.npz", allow_pickle=True)
    lut = recon["lut"]
    test_rows = recon["test"]
    X1 = np.memmap(ROOT / "experiments" / "exp-001-dotnet-pe" / "cache" / "X-0699bcd0478898a7.f64",
                   dtype="<f8", mode="r", shape=(646315, 373))
    CACHE = ROOT / "experiments" / "exp-002-pe-dotnet-win64" / "cache"
    y_e = np.load(CACHE / "y-e412ee4ac6809f43.npy").astype(np.int64)
    NAMES = [n for n in json.loads((AUDIT / "recon_feature_names.json").read_text())] if (AUDIT / "recon_feature_names.json").exists() else None
    from malguard.ml.pe_schema import PE_SCHEMA
    NAMES = list(PE_SCHEMA.feature_names)
    MI, SI = NAMES.index("machine"), NAMES.index("subsystem")
    from malguard.ml.pe_constants import SUBSYSTEM_CODES
    from malguard.ml.universal_features import stable_string_key
    rev_s = {float(stable_string_key(n)): float(c) for n, c in SUBSYSTEM_CODES.items()}
    rev_s[0.0] = 0.0
    j = lut[test_rows]
    assert (j >= 0).all()
    Xte = np.asarray(X1[j], dtype=np.float64)
    Xte[:, MI] = recon["mach1"][j]
    Xte[:, SI] = np.array([rev_s.get(float(v), 0.0) for v in Xte[:, SI]])
    yte = y_e[test_rows]
    pte = np.empty(len(yte))
    for s in range(0, len(yte), 50000):
        pte[s:s + 50000] = model.predict_proba(Xte[s:s + 50000])[:, 1]
    yhat_te = (pte >= thr).astype(np.int64)
    out["ember_test"] = full_metrics(yte, pte, yhat_te)
    m = out["ember_test"]
    print("EMBER test: n=%d FPR=%.4f FNR=%.4f MCC=%.4f AUC=%.4f" % (
        m["n"], m["fpr"], m["fnr"], m["mcc"], m["roc_auc"]))
    # machine slices on EMBER test
    mach_rows = recon["mach1"][j]
    out["ember_test_slices"] = {}
    for mach in (332.0, 34404.0):
        mask = mach_rows == mach
        if mask.any():
            out[f"ember_test_slices"][f"machine_{int(mach)}"] = full_metrics(yte[mask], pte[mask], yhat_te[mask])
            mm = out["ember_test_slices"][f"machine_{int(mach)}"]
            print("  EMBER machine %d: n=%d FNR=%.4f FPR=%.4f" % (int(mach), mm["n"], mm["fnr"], mm["fpr"]))

    tag = art.stem
    np.savez_compressed(BASE / "evaluation" / f"{tag}_predictions.npz",
                        new_y=y, new_p=p, new_yhat=yhat,
                        emb_y=yte, emb_p=pte, emb_yhat=yhat_te)
    outpath = BASE / "evaluation" / f"{tag}_locked_test_eval.json"
    outpath.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print("saved", outpath)


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    rec = "candidate_a_record.json"
    for a in sys.argv[1:]:
        if a.startswith("--record="):
            rec = a.split("=", 1)[1]
    main(args[0], str(BASE / "candidate_a" / rec) if not Path(rec).is_absolute() else rec)
