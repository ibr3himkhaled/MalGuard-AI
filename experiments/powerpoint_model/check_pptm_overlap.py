"""Check: are the 8 benign pptm files inside the new pptx training corpus?
Then measure benign pptm FPR with the retrained pptx candidate.
"""
import json
import sys
from pathlib import Path

CORPUS = Path(r"E:\MalGuard-Data\powerpoint")
rows = [json.loads(l) for l in (CORPUS / "manifests" / "consolidated_corpus.jsonl")
        .read_text(encoding="utf-8").splitlines() if l.strip()]
corpus_shas = {r["sha256"] for r in rows}

bp = json.loads(Path(
    r"D:\MalGuard\experiments\powerpoint_model\benign_pptm_fpr.json")
    .read_text(encoding="utf-8"))
seen, in_corpus = set(), []
for row in bp["downloaded"]:
    if row["status"] != "valid_benign_pptm" or row["sha256"] in seen:
        continue
    seen.add(row["sha256"])
    in_corpus.append(row["sha256"] in corpus_shas)
loc_pptm = "KN5MJRE2AWFTVUZMEH2GMH75TSXUY2D7" in json.dumps(rows)[:0] or any(
    r.get("path", "").endswith("KN5MJRE2AWFTVUZMEH2GMH75TSXUY2D7.pptm")
    for r in rows)
print(f"benign pptm in training corpus: {sum(in_corpus)}/{len(in_corpus)}")
print(f"LOC pptm in corpus: {loc_pptm}")

# measure FPR with the retrained specialist (extractor = powerpoint_features)
sys.path.insert(0, r"D:\MalGuard")
from malguard.ml.powerpoint_features import extract_pptx_features  # noqa: E402
import joblib  # noqa: E402

sidecar = json.loads(Path(
    r"D:\MalGuard\experiments\powerpoint_model\pptx_candidate.sidecar.json")
    .read_text(encoding="utf-8"))
feat_names = sidecar["feature_names"]
threshold = sidecar["threshold"]
print(f"pptx sidecar: threshold={threshold:.6f} n_features={len(feat_names)}")

# the trainer's artifact is embedded in the training record
rec = json.loads(Path(
    r"D:\MalGuard\experiments\powerpoint_model\powerpoint_training_record.json")
    .read_text(encoding="utf-8"))
print("record branches:", list(rec.get("branches", {}).keys()))
pptx_rec = rec["branches"].get("pptx", {})
print("pptx record keys:", list(pptx_rec.keys())[:10])
print("test metrics:", pptx_rec.get("test_metrics") or pptx_rec.get("metrics"))
