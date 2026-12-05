"""Phase 4: analyze the v0.5.0 benign-pptm false positive.

Scores all 8 benign pptm samples with pptx_candidate v0.5.0, ranks the
features pushing the flagged sample toward malicious, and diffs the flagged
sample's feature vector against the correctly-classified benign pptm and
against the malicious ppam/pptm training population.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, r"D:\MalGuard")
import joblib  # noqa: E402
import numpy as np  # noqa: E402
from malguard.ml.powerpoint_features import extract_pptx_features  # noqa: E402

OUT = Path(r"D:\MalGuard\experiments\powerpoint_benign_macro_expansion")
ART = Path(r"D:\MalGuard\experiments\powerpoint_model\pptx_candidate_v0.5.0.joblib")
payload = joblib.load(ART)
est = payload["estimator"]
feat_names = payload["feature_names"]
sidecar = json.loads(Path(
    r"D:\MalGuard\experiments\powerpoint_model\pptx_candidate.sidecar.json")
    .read_text(encoding="utf-8"))
threshold = sidecar["threshold"]

bp = json.loads(Path(
    r"D:\MalGuard\experiments\powerpoint_model\benign_pptm_fpr.json")
    .read_text(encoding="utf-8"))
samples = []
seen = set()
for row in bp["downloaded"]:
    if row["status"] != "valid_benign_pptm" or row["sha256"] in seen:
        continue
    seen.add(row["sha256"])
    samples.append(("benign_pptm_folder", Path(row["path"])))
loc = Path(r"E:\MalGuard-Data\powerpoint\loc\dot-gov\powerpoint_data\data"
           r"\KN5MJRE2AWFTVUZMEH2GMH75TSXUY2D7.pptm")
samples.append(("loc", loc))

rows, scores = [], []
for src, p in samples:
    feats = extract_pptx_features(p.read_bytes())
    vec = [feats[k] for k in feat_names]
    proba = est.predict_proba([vec])[0][1]
    scores.append(proba)
    rows.append({"source_group": src, "path": str(p), "name": p.name,
                 "proba": float(proba), "flag": bool(proba >= threshold),
                 "features": feats})
    print(f"{proba:.4f} {'FLAG' if proba >= threshold else 'ok   '}"
          f" {src:18s} {p.name[:58]}")

flagged = max(rows, key=lambda r: r["proba"])
print("\nflagged sample:", flagged["name"], flagged["proba"])

# feature contributions for the flagged sample (permutation-free: use model
# feature_importances_ * feature value as a first-order attribution)
importances = est.feature_importances_
attr = sorted(zip(feat_names, importances,
                  [flagged["features"][k] for k in feat_names]),
              key=lambda x: -(x[1] * x[2]))
print("\ntop contributions (importance x value) for the flagged sample:")
for name, imp, val in attr[:15]:
    print(f"  {name:45s} imp={imp:.4f} value={val:.3f} contrib={imp * val:.4f}")

# compare against benign pptm that scored below threshold and vs ppam cluster
corpus = [json.loads(l) for l in Path(
    r"E:\MalGuard-Data\powerpoint\manifests\consolidated_corpus.jsonl")
    .read_text(encoding="utf-8").splitlines() if l.strip()]
mal_ppam = [r for r in corpus if r["branch"] == "pptx"
            and r["label"] == "malicious"
            and "MOD2SAD" in r["source"]][:30]
print("\nppam malicious cluster means for those same features:")
sums = {name: [] for name in feat_names}
for r in mal_ppam:
    p = Path(r["path"])
    if not p.exists():
        continue
    f = extract_pptx_features(p.read_bytes())
    for k in feat_names:
        sums[k].append(f[k])
ok_benign = [r for r in rows if not r["flag"]]
for name, imp, val in attr[:15]:
    m = np.mean(sums[name]) if sums[name] else float("nan")
    b = np.mean([r["features"][name] for r in ok_benign]) if ok_benign else float("nan")
    print(f"  {name:45s} flagged={val:.3f} benign-ok-mean={b:.3f} "
          f"ppam-mal-mean={m:.3f}")

(OUT / "fp_analysis.json").write_text(json.dumps({
    "threshold": threshold,
    "samples": [{k: v for k, v in r.items() if k != "features"} for r in rows],
    "flagged_top": [{"feature": n, "importance": i, "value": v}
                    for n, i, v in attr[:20]],
}, indent=1), encoding="utf-8")
print("\nfp_analysis.json written")
