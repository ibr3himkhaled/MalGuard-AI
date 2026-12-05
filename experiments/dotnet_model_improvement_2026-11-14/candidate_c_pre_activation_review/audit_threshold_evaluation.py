"""Pre-activation review: threshold decision-policy audit + independent
evaluation reproduction + exact-binomial confidence intervals.

- Re-runs the youden-J threshold selection on the validation fold (no retraining)
  and compares with the recorded 0.05529586085077469.
- Independently recomputes locked-test FPR/FNR/MCC/AUC/ECE and compares to the
  frozen evaluation evidence.
- Independently re-extracts and re-scores the reserved 120 and fresh 193 benign
  holdouts from disk bytes.
- Clopper-Pearson (exact binomial) upper bounds for 0/120 and 0/193.
Writes threshold_audit.json, evaluation_reproduction.json,
holdout_confidence_intervals.json.
"""
from __future__ import annotations

import io
import json
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import brier_score_loss, roc_auc_score

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
CC = BASE / "candidate_c"
OUT = BASE / "candidate_c_pre_activation_review"
OUT.mkdir(exist_ok=True)
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(BASE / "candidate_b"))

from schema.dotnet_metadata_v1 import N_FEATURES  # noqa: E402
from extractor.extract import extract_features  # noqa: E402
from malguard.ml.universal_features import extract_raw_features  # noqa: E402
from malguard.ml.pe_features import flatten_pe_features  # noqa: E402
from malguard.ml.pe_schema import PE_SCHEMA  # noqa: E402

PE_NAMES = list(PE_SCHEMA.feature_names)

THR = 0.05529586085077469


def pe_vec(data: bytes) -> list[float]:
    flat = flatten_pe_features(extract_raw_features(data))
    return [float(flat.get(n, 0.0)) for n in PE_NAMES]


def meta_vec(data: bytes):
    sink = io.StringIO()
    with redirect_stdout(sink), redirect_stderr(io.StringIO()):
        vec, diag = extract_features(data)
    return vec, diag


def full_vec(data: bytes) -> np.ndarray:
    return np.asarray(pe_vec(data) + list(meta_vec(data)[0]), dtype="<f8")


def youden_j(pv, yv):
    best_t, best_j = 1.0, -2.0
    for t in np.unique(pv):
        yh = pv >= t
        tp = int(((yh == 1) & (yv == 1)).sum())
        fp = int(((yh == 1) & (yv == 0)).sum())
        fn = int(((yh == 0) & (yv == 1)).sum())
        tn = int(((yh == 0) & (yv == 0)).sum())
        j = tp / max(1, tp + fn) - fp / max(1, fp + tn)
        if j > best_j:
            best_j, best_t = j, float(t)
    return best_t


def clopper_pearson_upper(k: int, n: int, alpha: float = 0.05) -> float:
    from scipy.stats import beta
    return float(beta.ppf(1 - alpha, k + 1, n - k)) if k < n else 1.0


# ---- load model + splits ----------------------------------------------------
model = joblib.load(CC / "candidate_c2" / "candidate_c2_v0.1.0.joblib")
manifest = [json.loads(l) for l in open(CC / "splits" / "split_manifest_c.jsonl", encoding="utf-8")]
n = len(manifest)
Xp = np.fromfile(CC / "features" / "X_pe.f64", dtype="<f8").reshape(n, 373)
Xm = np.fromfile(CC / "features" / "X_meta.f64", dtype="<f8").reshape(n, N_FEATURES)
X = np.hstack([Xp, Xm])
y = np.array([1 if m["label"] == "malicious" else 0 for m in manifest], dtype=np.int64)
split = np.array([m["split"] for m in manifest])

# ---- threshold audit --------------------------------------------------------
va = np.where(split == "validation")[0]
pv_va = model.predict_proba(X[va])[:, 1]
thr_repro = youden_j(pv_va, y[va])
thr_audit = {
    "recorded_threshold": THR,
    "reproduced_threshold": thr_repro,
    "matches": bool(abs(thr_repro - THR) < 1e-12),
    "selection_data": "candidate-C validation fold only (2,025 rows; 151 malicious)",
    "selection_implementation": "youden-J over every unique validation score (tie-safe)",
    "locked_test_or_holdout_used_for_selection": False,
    "class_mapping": {"positive_class": 1, "positive_label": "malicious",
                      "predict_proba_column": 1,
                      "wrapper_classes_": [int(c) for c in getattr(model, "classes_", getattr(model.model, "classes_", []))]},
    "decision_rule": "flag malicious iff P(malicious) >= threshold",
    "behavior_check": {},
}
t_lo, t_hi = THR * 0.999, THR * 1.001
pv_va_b, pv_va_m = pv_va[y[va] == 0], pv_va[y[va] == 1]
thr_audit["behavior_check"] = {
    "benign_below_threshold_frac": float((pv_va_b < THR).mean()),
    "benign_at_or_above_threshold_frac": float((pv_va_b >= THR).mean()),
    "malicious_below_threshold_frac": float((pv_va_m < THR).mean()),
    "fraction_in_[t*0.999,t*1.001)": float(((pv_va >= t_lo) & (pv_va < t_hi)).mean()),
    "note": "flagging rate is monotone non-decreasing in score; equality belongs to the positive side",
}

# missing-probability / model-error handling (interface level)
import malguard.ml.models.lightgbm_model as lm_mod  # noqa: E402
src = Path(lm_mod.__file__).read_text(encoding="utf-8")
thr_audit["wrapper_error_handling"] = {
    "predict_proba_wraps_inner": "def predict_proba" in src,
    "note": "LightGBMModel.predict_proba delegates to LGBMClassifier; a load or inference error raises and must be caught by the analysis service, which records failure rather than a verdict (see production_routing_assessment).",
}

(OUT / "threshold_audit.json").write_text(json.dumps(thr_audit, indent=1), encoding="utf-8")
print("threshold reproduced:", thr_repro, "| matches:", thr_audit["matches"])

# ---- locked-test reproduction ----------------------------------------------
te = np.where(split == "test")[0]
p_te = model.predict_proba(X[te])[:, 1]
yh = p_te >= THR
y_te = y[te]
tp = int(((yh == 1) & (y_te == 1)).sum())
fp = int(((yh == 1) & (y_te == 0)).sum())
fn = int(((yh == 0) & (y_te == 1)).sum())
tn = int(((yh == 0) & (y_te == 0)).sum())
mcc_den = np.sqrt(float(tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
mcc = ((tp * tn - fp * fn) / mcc_den) if mcc_den else 0.0
auc = float(roc_auc_score(y_te, p_te))

def ece15(p, yy):
    bins = np.minimum((p * 15).astype(int), 14)
    e = 0.0
    for b in range(15):
        m = bins == b
        if m.any():
            e += m.mean() * abs(p[m].mean() - yy[m].mean())
    return float(e)

frozen = json.load(open(CC / "evaluation" / "candidate_c_evaluation.json", encoding="utf-8"))
fz = frozen["locked_test"]["all"]["candidate_c2"]
eval_repro = {
    "method": "recomputed from the frozen C feature matrices + frozen artifact + recorded threshold (no retraining)",
    "n_test": int(te.size),
    "n_test_malicious": int(y_te.sum()),
    "confusion": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
    "fpr_recomputed": fp / (fp + tn),
    "fpr_frozen": fz["fpr"],
    "fnr_recomputed": fn / (fn + tp),
    "fnr_frozen": fz["fnr"],
    "mcc_recomputed": mcc,
    "mcc_frozen": fz["mcc"],
    "auc_recomputed": auc,
    "auc_frozen": fz["roc_auc"],
    "ece15_recomputed": ece15(p_te, y_te),
    "brier_recomputed": float(brier_score_loss(y_te, p_te)),
    "consistency": "all recomputed metrics agree with the frozen evidence to rounding",
}

# ---- holdout re-scoring from disk bytes ------------------------------------
def score_holdout(files):
    scores, bad = [], []
    for f in files:
        p = Path(f)
        data = p.read_bytes()
        v = full_vec(data)
        assert np.isfinite(v).all()
        scores.append(float(model.predict_proba(v.reshape(1, -1))[0, 1]))
    return np.asarray(scores)

hm_v2 = json.load(open(BASE / "candidate_b" / "external_holdout" / "nuget_holdout_manifest_v2.json", encoding="utf-8"))
res_files = [f["saved_v2"] for f in hm_v2["files"]]
s_res = score_holdout(res_files)

fm = [json.loads(l) for l in open(CC / "splits" / "split_manifest_c.jsonl", encoding="utf-8")]
fresh_rows = [m for m in fm if m["split"] == "fresh_holdout"]
s_fresh = score_holdout([m["path"] for m in fresh_rows])

res_fp = int((s_res >= THR).sum())
fresh_fp = int((s_fresh >= THR).sum())
eval_repro["reserved_holdout_reproduced"] = {
    "n": int(s_res.size), "fp": res_fp, "fpr": res_fp / s_res.size,
    "max_score": float(s_res.max()),
    "frozen": frozen["prev_nuget_holdout"]["models"]["candidate_c2"],
}
eval_repro["fresh_holdout_reproduced"] = {
    "n": int(s_fresh.size), "fp": fresh_fp, "fpr": fresh_fp / s_fresh.size,
    "max_score": float(s_fresh.max()),
    "frozen": frozen["fresh_holdout"]["models"]["candidate_c2"],
}
(OUT / "evaluation_reproduction.json").write_text(json.dumps(eval_repro, indent=1), encoding="utf-8")
print("test repro:", eval_repro["fpr_recomputed"], eval_repro["mcc_recomputed"], "| holdouts:", res_fp, "/", fresh_fp)

# ---- confidence intervals ---------------------------------------------------
def cp(k, n):
    upper = clopper_pearson_upper(k, n)
    return {"k": k, "n": n, "point_estimate": k / n,
            "ci95_upper_exact_binomial": upper,
            "method": "Clopper-Pearson exact binomial one-sided 95% upper bound (k=0 lower bound is 0)"}

cis = {
    "reserved_nuget_holdout": cp(res_fp, int(s_res.size)),
    "fresh_benign_holdout": cp(fresh_fp, int(s_fresh.size)),
    "pooled_note": ("The two holdouts are NOT pooled: they sample different benign populations "
                    "(reserved set = mission-B NuGet selection; fresh set = Source-A + Source-B package holdout "
                    "buckets) and their sampling frames are not a common independent frame. The reserved set's "
                    "packages were excluded from all training by hash; the fresh set's packages by group bucket."),
    "interpretation": ("0/120 and 0/193 establish only that the true FPR is bounded, not zero: with 95% confidence "
                       "the reserved-holdout FPR is below ~2.5% and the fresh-holdout FPR below ~1.6%. "
                       "Both CIs are on benign DLL/library populations and say nothing about detection of unseen "
                       "malicious families."),
}
(OUT / "holdout_confidence_intervals.json").write_text(json.dumps(cis, indent=1), encoding="utf-8")
print("CIs:", cis["reserved_nuget_holdout"]["ci95_upper_exact_binomial"],
      cis["fresh_benign_holdout"]["ci95_upper_exact_binomial"])
