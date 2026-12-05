"""dotnet pre-activation audit, step 3: score the registered (inactive)
dotnet_candidate v0.1.0 on the reconstructed exp-006 evaluation splits and
produce the full metric suite.

Evaluation-only. No production file is modified; outputs go to the audit dir.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import (
    average_precision_score,
    brier_score_loss,
    confusion_matrix,
    roc_auc_score,
)

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from malguard.ml.pe_constants import MACHINE_CODES  # noqa: E402

AUDIT = Path(__file__).resolve().parent
EXP1 = ROOT / "experiments" / "exp-001-dotnet-pe" / "cache"
KEY1 = "0699bcd0478898a7"
ARTIFACT = ROOT / "experiments" / "dotnet_candidate_v0.1.0.joblib"
THRESHOLD = 0.5638518014236128

MACHINE_NAMES = {code: name for name, code in MACHINE_CODES.items()}


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ------------------------------------------------------------------ integrity
print("artifact sha256:", sha256_file(ARTIFACT))
print("expected        : 691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d473c33d88a2c")

# --------------------------------------------------------------- data assembly
meta1 = json.loads((EXP1 / f"meta-{KEY1}.json").read_text(encoding="utf-8"))
X1 = np.memmap(EXP1 / f"X-{KEY1}.f64", dtype="<f8", mode="r", shape=(meta1["n_rows"], 373))
names1 = list(meta1["feature_names"])
y1 = np.load(EXP1 / f"y-{KEY1}.npy").astype(np.int64)

# exp-001 cache row -> 1.2.0 semantics: machine/subsystem carry 1.1.0 digests.
# The recon step recorded the per-row canonical machine code under schema 1.2.0.
recon = np.load(AUDIT / "recon_split.npz", allow_pickle=True)
det1 = recon["det1"]  # subtype per exp-001 row (production detector)
mach1 = recon["mach1"]  # canonical machine code per exp-001 row

mi, si = names1.index("machine"), names1.index("subsystem")


def gather(rows: np.ndarray) -> np.ndarray:
    """Materialise X rows with the two re-encoded columns in 1.2.0 semantics."""
    X = np.asarray(X1[rows], dtype=np.float64)
    X[:, mi] = mach1[rows]
    # subsystem digest -> canonical code
    from malguard.ml.pe_constants import SUBSYSTEM_CODES
    from malguard.ml.universal_features import stable_string_key

    rev = {float(stable_string_key(n)): float(c) for n, c in SUBSYSTEM_CODES.items()}
    rev[0.0] = 0.0
    X[:, si] = np.array([rev.get(v, 0.0) for v in X[:, si]])
    return X


def predict(rows: np.ndarray, model) -> tuple[np.ndarray, np.ndarray]:
    proba = np.empty(rows.size, dtype=np.float64)
    chunk = 50_000
    for s in range(0, rows.size, chunk):
        Xb = gather(rows[s : s + chunk])
        proba[s : s + chunk] = model.predict_proba(Xb)[:, 1]
    return proba


# split membership for covered rows
lut = recon["lut"]  # e412 row -> exp-001 row
ids = np.load(ROOT / "experiments" / "exp-002-pe-dotnet-win64" / "cache" / f"id-e412ee4ac6809f43.npy")
codes = np.load(ROOT / "experiments" / "exp-002-pe-dotnet-win64" / "cache" / f"split-e412ee4ac6809f43.npy")
weeks = np.load(ROOT / "experiments" / "exp-002-pe-dotnet-win64" / "cache" / f"week-e412ee4ac6809f43.npy")

split_sets = {}
for name in ("train", "validation", "test", "challenge"):
    e_rows = recon[name]
    j = lut[e_rows]
    assert (j >= 0).all(), f"{name} has uncovered rows"
    y_e412 = np.load(ROOT / "experiments" / "exp-002-pe-dotnet-win64" / "cache" / f"y-e412ee4ac6809f43.npy").astype(np.int64)
    assert np.array_equal(y1[j], y_e412[e_rows]), f"{name} label mismatch"
    split_sets[name] = j

# ------------------------------------------------------------- model + scoring
model = joblib.load(ARTIFACT)
results = {}
pred_store = {}
for name in ("validation", "test", "challenge"):
    rows = split_sets[name]
    p = predict(rows, model)
    y = y1[rows]
    pred_store[name] = {"p": p, "y": y}
    yhat = (p >= THRESHOLD).astype(np.int64)
    tn, fp, fn, tp = confusion_matrix(y, yhat, labels=[0, 1]).ravel()
    m = {
        "n_rows": int(rows.size),
        "n_positive": int(y.sum()),
        "n_negative": int((y == 0).sum()),
        "threshold": THRESHOLD,
        "tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn),
    }
    m["confusion_matrix"] = [[int(tn), int(fp)], [int(fn), int(tp)]]  # [[TN,FP],[FN,TP]]
    m["accuracy"] = (tp + tn) / rows.size
    m["precision"] = tp / (tp + fp) if tp + fp else None
    m["recall"] = tp / (tp + fn) if tp + fn else None
    m["f1"] = 2 * m["precision"] * m["recall"] / (m["precision"] + m["recall"]) if m["precision"] and m["recall"] and (m["precision"] + m["recall"]) else None
    m["specificity"] = tn / (tn + fp) if tn + fp else None
    m["balanced_accuracy"] = (
        (m["recall"] + m["specificity"]) / 2
        if m["recall"] is not None and m["specificity"] is not None
        else None
    )
    m["mcc"] = (
        (tp * tn - fp * fn)
        / ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5
        if min(tp + fp, tp + fn, tn + fp, tn + fn) > 0
        else None
    )
    m["fpr"] = fp / (fp + tn) if fp + tn else None
    m["fnr"] = fn / (fn + tp) if fn + tp else None
    m["fdr"] = fp / (fp + tp) if fp + tp else None
    m["npv"] = tn / (tn + fn) if tn + fn else None
    if 0 < y.sum() < rows.size:
        m["roc_auc"] = roc_auc_score(y, p)
        m["pr_auc"] = average_precision_score(y, p)
    else:
        m["roc_auc"] = None
        m["pr_auc"] = None
    m["brier"] = brier_score_loss(y, p)
    # ECE, 15 equal-width bins
    bins = np.clip((p * 15).astype(int), 0, 14)
    ece = 0.0
    for b in range(15):
        mask = bins == b
        if mask.any():
            ece += mask.mean() * abs(p[mask].mean() - y[mask].mean())
    m["ece_15bin"] = ece
    results[name] = m
    print(f"{name}: n={m['n_rows']} pos={m['n_positive']} | AUC={m['roc_auc']} MCC={m['mcc']} FPR={m['fpr']} FNR={m['fnr']} CM={m['confusion_matrix']}")

# ------------------------------------------- validation-only threshold sweep
val_rows = split_sets["validation"]
pv, yv = pred_store["validation"]["p"], pred_store["validation"]["y"]
sweep = []
for t in np.round(np.arange(0.30, 0.951, 0.025), 4).tolist() + [THRESHOLD]:
    t = float(t)
    yh = (pv >= t).astype(np.int64)
    tn, fp, fn, tp = confusion_matrix(yv, yh, labels=[0, 1]).ravel()
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    mcc = ((tp * tn - fp * fn) / ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5) if min(tp + fp, tp + fn, tn + fp, tn + fn) > 0 else 0.0
    sweep.append({
        "threshold": t, "tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn),
        "precision": prec, "recall": rec, "f1": f1, "mcc": mcc,
        "fpr": fp / (fp + tn), "fnr": fn / (fn + tp),
    })
sweep.sort(key=lambda d: d["threshold"])

# ------------------------------------------------------------- subgroup slices
def slice_metrics(rows, mask_fn, label):
    r = rows[mask_fn]
    if r.size == 0:
        return None
    p = predict(r, model)
    y = y1[r]
    yh = (p >= THRESHOLD).astype(np.int64)
    if y.sum() == 0 or y.sum() == y.size:
        return {"n": int(r.size), "positives": int(y.sum()), "note": "single-class; rate metrics undefined"}
    tn, fp, fn, tp = confusion_matrix(y, yh, labels=[0, 1]).ravel()
    out = {
        "n": int(r.size), "positives": int(y.sum()), "negatives": int((y == 0).sum()),
        "tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn),
        "accuracy": (tp + tn) / r.size,
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": (2 * tp / (2 * tp + fp + fn)) if (2 * tp + fp + fn) else None,
        "mcc": ((tp * tn - fp * fn) / ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5)
        if min(tp + fp, tp + fn, tn + fp, tn + fn) > 0 else None,
        "fpr": fp / (fp + tn) if fp + tn else None,
        "fnr": fn / (fn + tp) if fn + tp else None,
    }
    if 0 < y.sum() < r.size:
        out["roc_auc"] = roc_auc_score(y, p)
    return out


subgroups = {}
for name in ("test", "challenge"):
    rows = split_sets[name]
    sg = {}
    for code in sorted(set(np.round(mach1[rows]).tolist())):
        key = str(int(code))
        nm = MACHINE_NAMES.get(int(code), f"code_{int(code)}")
        sg[f"{nm}({key})"] = slice_metrics(rows, np.isclose(mach1[rows], code), nm)
    # by week (test weeks only)
    w = weeks[recon["test"]] if name == "test" else None
    if w is not None:
        wk = {}
        for u in sorted(set(w.tolist())):
            r = rows[w == u]
            m = slice_metrics(rows, (weeks[recon["test"]] == u), f"week_{u}")
            wk[str(int(u))] = m
        sg["by_week"] = wk
    subgroups[name] = sg

# ---------------------------------------------------------------- persist
np.savez_compressed(AUDIT / "predictions.npz",
                    **{f"{n}_{k}": v for n, d in pred_store.items() for k, v in d.items()},
                    val_rows=split_sets["validation"],
                    test_rows=split_sets["test"],
                    challenge_rows=split_sets["challenge"])
out = {
    "artifact_sha256": sha256_file(ARTIFACT),
    "threshold": THRESHOLD,
    "threshold_source": "recorded in exp-006 subtype_run.json, selected on validation (youden_j)",
    "splits": results,
    "validation_threshold_sweep": sweep,
    "subgroups": subgroups,
    "coverage_note": {
        "exp006_full_split": {"train": 226441, "validation": 40378, "test": 60436, "challenge": 842},
        "covered": {k: int(v.size) for k, v in split_sets.items()},
        "missing": "7,313 non-challenge dotnet rows survive only as Win64-file representatives with no vector on disk; challenge coverage is 100%",
    },
}
(AUDIT / "evaluation_results.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
print("saved evaluation_results.json")
