"""Benign pptm FPR measurement for pptx_candidate v0.4.0 (out-of-sample)."""
import json
import sys
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")
import joblib  # noqa: E402
from malguard.ml.powerpoint_features import extract_pptx_features  # noqa: E402

ART = Path(r"D:\MalGuard\experiments\powerpoint_model\pptx_candidate_v0.5.0.joblib")
payload = joblib.load(ART)
est = payload["estimator"] if isinstance(payload, dict) else payload
feat_names = payload["feature_names"] if isinstance(payload, dict) else None
sidecar = json.loads(Path(
    r"D:\MalGuard\experiments\powerpoint_model\pptx_candidate.sidecar.json")
    .read_text(encoding="utf-8"))
threshold = sidecar["threshold"]
print("threshold:", threshold)

bp = json.loads(Path(
    r"D:\MalGuard\experiments\powerpoint_model\benign_pptm_fpr.json")
    .read_text(encoding="utf-8"))
seen, flags, total = set(), 0, 0
for row in bp["downloaded"]:
    if row["status"] != "valid_benign_pptm" or row["sha256"] in seen:
        continue
    seen.add(row["sha256"])
    raw = Path(row["path"]).read_bytes()
    feats = extract_pptx_features(raw)
    vec = [feats[k] for k in feat_names]
    p = float(est.predict_proba([vec])[0][1])
    total += 1
    hit = p >= threshold
    flags += hit
    print(f"  p={p:.4f} {'FLAG' if hit else 'ok'} {Path(row['path']).name[:60]}")
loc_pptm = Path(r"E:\MalGuard-Data\powerpoint\loc\dot-gov\powerpoint_data\data"
                r"\KN5MJRE2AWFTVUZMEH2GMH75TSXUY2D7.pptm")
raw = loc_pptm.read_bytes()
feats = extract_pptx_features(raw)
vec = [feats[k] for k in feat_names]
p = float(est.predict_proba([vec])[0][1])
total += 1
hit = p >= threshold
flags += hit
print(f"  p={p:.4f} {'FLAG' if hit else 'ok'} LOC pptm (in-sample benign row)")
print(f"BENIGN PPTM FPR pptx_candidate v0.4.0: {flags}/{total} "
      f"(out-of-sample subset: {flags}/{total - 1})")
