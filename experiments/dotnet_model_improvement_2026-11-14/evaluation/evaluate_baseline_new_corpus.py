"""dotnet model improvement: evaluate the immutable baseline
dotnet_candidate v0.1.0 on the new corpus (original artifact, original
preprocessing, original 373-feature contract, original threshold).

Read-only with respect to production; writes evaluation JSON only.
"""
from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import average_precision_score, brier_score_loss, confusion_matrix, roc_auc_score

ROOT = Path("D:/MalGuard")
sys.path.insert(0, str(ROOT))

BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
ARTIFACT = ROOT / "experiments" / "dotnet_candidate_v0.1.0.joblib"
THRESHOLD = 0.5638518014236128

meta = [json.loads(l) for l in open(BASE / "features" / "rows.jsonl", encoding="utf-8")]
ok_meta = [m for m in meta if "extraction_failed" not in m]
X = np.memmap(BASE / "features" / "X_new.f64", dtype="<f8", mode="r", shape=(len(meta), 373))
# rows.jsonl is dense (row i = line i); failed rows were zero-filled and excluded
fail_rows = [m["row"] for m in meta if "extraction_failed" in m]
if fail_rows:
    keep = np.array([i for i in range(len(meta)) if "extraction_failed" not in meta[i]])
    X = np.asarray(X[keep])
    meta = ok_meta

model = joblib.load(ARTIFACT)
sha = hashlib.sha256(open(ARTIFACT, "rb").read()).hexdigest()
assert sha == "691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d47d3c33d88a2c", sha

y = np.array([1 if m["label"] == "malicious" else 0 for m in meta], dtype=np.int64)
p = np.empty(len(meta), dtype=np.float64)
for s in range(0, len(meta), 10000):
    p[s : s + 10000] = model.predict_proba(np.asarray(X[s : s + 10000]))[:, 1]
yhat = (p >= THRESHOLD).astype(np.int64)

def metrics(y, p, yhat, tag):
    tn, fp, fn, tp = confusion_matrix(y, yhat, labels=[0, 1]).ravel()
    n = y.size
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    spec = tn / (tn + fp) if tn + fp else None
    m = {
        "tag": tag, "n": int(n), "positives": int(y.sum()), "negatives": int((y == 0).sum()),
        "tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "threshold": THRESHOLD,
    }
    m["accuracy"] = (tp + tn) / n
    m["precision"] = prec
    m["recall"] = rec
    m["f1"] = 2 * prec * rec / (prec + rec) if prec and rec and (prec + rec) else None
    m["specificity"] = spec
    m["balanced_accuracy"] = (rec + spec) / 2 if rec is not None and spec is not None else None
    m["mcc"] = ((tp * tn - fp * fn) / ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5) if min(tp + fp, tp + fn, tn + fp, tn + fn) > 0 else None
    m["fpr"] = fp / (fp + tn) if fp + tn else None
    m["fnr"] = fn / (fn + tp) if fn + tp else None
    m["fdr"] = fp / (fp + tp) if fp + tp else None
    m["npv"] = tn / (tn + fn) if tn + fn else None
    if 0 < y.sum() < n:
        m["roc_auc"] = roc_auc_score(y, p)
        m["pr_auc"] = average_precision_score(y, p)
    else:
        m["roc_auc"] = None
        m["pr_auc"] = None
    m["brier"] = brier_score_loss(y, p)
    bins = np.clip((p * 15).astype(int), 0, 14)
    ece = 0.0
    for b in range(15):
        mask = bins == b
        if mask.any():
            ece += mask.mean() * abs(p[mask].mean() - y[mask].mean())
    m["ece_15bin"] = ece
    return m


out = {"model": "dotnet_candidate_v0.1.0 (immutable baseline)", "artifact_sha256": sha, "threshold": THRESHOLD}
out["overall"] = metrics(y, p, yhat, "new_corpus_overall")
print("overall:", json.dumps({k: (round(v, 4) if isinstance(v, float) else v) for k, v in out["overall"].items() if k not in ('confusion_matrix',)}))

# slices
def slice_by(mask_fn, tag):
    idx = mask_fn
    if idx.sum() == 0:
        return None
    return metrics(y[idx], p[idx], yhat[idx], tag)


slices = {}
by_source = set(m["source"] for m in meta)
for s in sorted(by_source):
    mask = np.array([m["source"] == s for m in meta])
    slices[s] = slice_by(mask, s)
for mach in (332, 34404):
    mask = np.array([m.get("machine") == mach for m in meta])
    slices[f"machine_{mach}"] = slice_by(mask, f"machine_{mach}")
out["slices"] = slices

# benign false positives detail
fp_rows = [
    {"sha256": meta[i]["sha256"][:16], "source": meta[i]["source"], "p": float(p[i]), "machine": meta[i].get("machine"), "signed": meta[i].get("signed"), "size": meta[i].get("size")}
    for i in np.where((y == 0) & (yhat == 1))[0]
]
fn_rows = [
    {"sha256": meta[i]["sha256"][:16], "source": meta[i]["source"], "p": float(p[i]), "machine": meta[i].get("machine"), "size": meta[i].get("size")}
    for i in np.where((y == 1) & (yhat == 0))[0]
]
out["false_positive_samples"] = fp_rows
out["false_negative_samples"] = fn_rows

np.savez_compressed(BASE / "evaluation" / "baseline_predictions.npz", y=y, p=p, yhat=yhat)
(BASE / "evaluation" / "baseline_on_new_corpus.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
print("saved baseline_on_new_corpus.json | FP:", len(fp_rows), "FN:", len(fn_rows))
