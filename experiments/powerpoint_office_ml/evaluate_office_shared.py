"""Independent PowerPoint evaluation of office_shared_candidate_v0.3.0.

Recomputes the deterministic split from the training cache (same seed/order),
scores the held-out test slice once, and reports:
  - PowerPoint-declared slices (ppt OLE incl. mb-declared pps/ppa; pptx family
    incl. pptm/ppam) resolved from the corpus manifests, not the generic
    'ole' detection bucket
  - benign macro-enabled pptm FPR (the 7 unique benign pptm recovered earlier)
  - confusion matrix, PR-AUC, ROC-AUC, per-source metrics
"""
import json
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import (
    average_precision_score, confusion_matrix, roc_auc_score,
)

sys.path.insert(0, str(REPO_ROOT := r"D:\MalGuard"))
EXPERIMENT = Path(r"D:\MalGuard\experiments\powerpoint_office_ml")
CORPUS = Path(r"E:\MalGuard-Data\powerpoint")
SEED = 20261116

matrix = np.load(EXPERIMENT / "cache" / "features_office_shared.npy")
rows = json.loads((EXPERIMENT / "cache" / "rows_office_shared.json").read_text(
    encoding="utf-8"))
payload = joblib.load(EXPERIMENT / "office_shared_candidate_v0.3.0.joblib")
est = payload["estimator"]
threshold = payload["threshold"]

y = np.array([1 if r["label"] == "malicious" else 0 for r in rows])
keep = np.array([r["label"] in ("benign", "malicious") for r in rows])
matrix, rows, y = matrix[keep], [r for r, k in zip(rows, keep) if k], y[keep]

rng = np.random.default_rng(SEED)
groups: dict[tuple, list[int]] = {}
for i, r in enumerate(rows):
    groups.setdefault((int(y[i]), r["detected_type"]), []).append(i)
train_idx, val_idx, test_idx = [], [], []
for key in sorted(groups):
    idx = np.array(groups[key])
    rng.shuffle(idx)
    n = len(idx)
    n_train = int(n * 0.70)
    n_val = int(n * 0.15)
    train_idx += list(idx[:n_train])
    val_idx += list(idx[n_train:n_train + n_val])
    test_idx += list(idx[n_train + n_val:])
test_idx = np.array(sorted(test_idx))

X_test = matrix[test_idx]
y_test = y[test_idx]
proba = est.predict_proba(X_test)[:, 1]
pred = (proba >= threshold).astype(int)

# declared PowerPoint type from the corpus manifest (independent of detection)
declared = {}
for line in (CORPUS / "manifests" / "consolidated_corpus.jsonl").read_text(
        encoding="utf-8").splitlines():
    if not line.strip():
        continue
    r = json.loads(line)
    declared[r["sha256"]] = r.get("branch") or ""


def declared_ppt(row) -> str | None:
    d = declared.get(row["sha256"])
    if d == "ppt":
        return "ppt_ole"
    if d == "pptx":
        return "pptx_family"
    if row["detected_type"] == "ppt" and row["source"].startswith("powerpoint:"):
        return "ppt_ole"
    if row["detected_type"] == "ppt" and "NapierOne:PPT" in row["source"]:
        return "ppt_ole_benign"
    if row["detected_type"] in ("pptx", "pptm") and \
            ("NapierOne:PPTX" in row["source"] or row["source"].startswith("powerpoint:")):
        return "pptx_family_benign" if row["label"] == "benign" else "pptx_family"
    return None


def metrics(yy, pp, label):
    yy, pp = np.asarray(yy), np.asarray(pp)
    if len(yy) == 0:
        return
    p1 = (pp >= threshold).astype(int)
    tp = int(((p1 == 1) & (yy == 1)).sum())
    tn = int(((p1 == 0) & (yy == 0)).sum())
    fp = int(((p1 == 1) & (yy == 0)).sum())
    fn = int(((p1 == 0) & (yy == 1)).sum())
    denom = ((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn)) ** 0.5
    mcc = (((tp * tn) - (fp * fn)) / denom if denom else 0.0)
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = 2 * prec * rec / max(prec + rec, 1e-9)
    print(f"  {label:28s} n={len(yy):5d} mal={int(yy.sum()):4d} TP={tp:4d} FN={fn:3d} "
          f"FP={fp:4d} TN={tn:5d} | P={prec:.3f} R={rec:.3f} F1={f1:.3f} "
          f"MCC={mcc:.4f} FPR={fp / max(fp + tn, 1):.4f}")


print(f"threshold {threshold:.6f}; test n={len(y_test)}")
tn, fp, fn, tp = confusion_matrix(y_test, pred).ravel()
print(f"confusion: TP={tp} FN={fn} FP={fp} TN={tn}")
print(f"ROC-AUC {roc_auc_score(y_test, proba):.4f} "
      f"PR-AUC {average_precision_score(y_test, proba):.4f}")
print("overall:")
metrics(y_test, proba, "all test")
print("powerpoint-declared slices:")
ppt_idx, pptx_idx = [], []
for j, i in enumerate(test_idx):
    d = declared_ppt(rows[i])
    if d and d.startswith("ppt_ole"):
        ppt_idx.append(j)
    elif d and d.startswith("pptx_family"):
        pptx_idx.append(j)
print("  ppt OLE-declared n =", len(ppt_idx))
metrics(y_test[ppt_idx], proba[ppt_idx], "ppt (OLE declared)")
print("  pptx family-declared n =", len(pptx_idx))
metrics(y_test[pptx_idx], proba[pptx_idx], "pptx family (declared)")
print("by source (test):")
bysrc = {}
for j, i in enumerate(test_idx):
    bysrc.setdefault(rows[i]["source"], []).append(j)
for src in sorted(bysrc):
    ii = np.array(bysrc[src])
    metrics(y_test[ii], proba[ii], src)

# benign macro-enabled pptm FPR with the shared model
from malguard.ml.document_malware_features import (  # noqa: E402
    extract_document_malware_features,
)
from malguard.ml.document_features import detect_document_type  # noqa: E402
fpr_rows = json.loads(
    Path(r"D:\MalGuard\experiments\powerpoint_model\benign_pptm_fpr.json")
    .read_text(encoding="utf-8"))["fpr_rows"]
# unique by flagged set? use downloads manifest for unique files
bp = json.loads(
    Path(r"D:\MalGuard\experiments\powerpoint_model\benign_pptm_fpr.json")
    .read_text(encoding="utf-8"))
seen, flags = set(), 0
probs = []
for row in bp["downloaded"]:
    if row["status"] != "valid_benign_pptm" or row["sha256"] in seen:
        continue
    seen.add(row["sha256"])
    raw = Path(row["path"]).read_bytes()
    dt, _, _ = detect_document_type(raw)
    feats = extract_document_malware_features(raw)
    vec = [feats[k] for k in payload["feature_names"] if k != "document_type_code"]
    vec = vec + [float({"pptm": 2}.get(dt, 2))]
    p = float(est.predict_proba([vec])[0][1])
    hit = p >= threshold
    flags += hit
    probs.append(p)
    print(f"  benign pptm p={p:.4f} {'FLAG' if hit else 'ok'} {Path(row['path']).name[:60]}")
loc_pptm = Path(r"E:\MalGuard-Data\powerpoint\loc\dot-gov\powerpoint_data\data"
                r"\KN5MJRE2AWFTVUZMEH2GMH75TSXUY2D7.pptm")
raw = loc_pptm.read_bytes()
feats = extract_document_malware_features(raw)
vec = [feats[k] for k in payload["feature_names"] if k != "document_type_code"] + [2.0]
p = float(est.predict_proba([vec])[0][1])
hit = p >= threshold
flags += hit
probs.append(p)
print(f"  benign pptm p={p:.4f} {'FLAG' if hit else 'ok'} LOC pptm")
print(f"BENIGN PPTM FPR (shared model): {flags}/{len(probs)} unique")
