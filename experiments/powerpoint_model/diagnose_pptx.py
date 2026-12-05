"""Diagnose the pptx model: per-format-type and per-source recall on the
enlarged corpus, plus a probability summary by sample type."""
import io
import json
import sys
import zipfile
from pathlib import Path

import joblib
import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.powerpoint_features import extract_pptx_features  # noqa: E402
from malguard.ml.powerpoint_schema import PPTX_SCHEMA  # noqa: E402

EXPERIMENT = REPO_ROOT / "experiments" / "powerpoint_model"
DATA = Path(r"E:\MalGuard-Data\powerpoint")
record = json.loads((EXPERIMENT / "powerpoint_training_record.json").read_text(encoding="utf-8"))
rec = record["branches"]["pptx"]
threshold = rec["threshold"]

# rebuild rows aligned with cache rows (branch cache)
cache_rows = json.loads((EXPERIMENT / "cache" / "rows_pptx.json").read_text(encoding="utf-8"))
matrix = np.load(EXPERIMENT / "cache" / "features_pptx.npy")
payload = joblib.load(EXPERIMENT / "pptx_candidate_v0.3.0.joblib")
model = payload["estimator"]

# dedup indices (same logic as trainer: first row per sha256)
seen, keep = set(), []
for i, r in enumerate(cache_rows):
    if r["sha256"] not in seen:
        seen.add(r["sha256"])
        keep.append(i)
keep = np.asarray(sorted(keep))

proba = model.predict_proba(matrix[keep])[:, 1]


def subtype(path: Path) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(path.read_bytes())) as zf:
            names = zf.namelist()
            if "ppt/vbaProject.bin" in names or any("vbaProject" in n for n in names):
                return "macro_enabled"
            if any(n.startswith("ppt/embeddings/") for n in names):
                return "embedded_ole"
            return "plain"
    except Exception:
        return "unreadable"


corpus = {json.loads(l)["sha256"]: json.loads(l) for l in
          (DATA / "manifests" / "consolidated_corpus.jsonl").read_text(
              encoding="utf-8").splitlines() if l.strip()}

groups = {}
for idx, row_i in enumerate(keep):
    r = cache_rows[row_i]
    r = corpus.get(r["sha256"])
    if r is None:
        continue
    p = Path(r["path"])
    st = subtype(p)
    label = r["label"]
    source = r["source"]
    key = (label, source if label == "benign" else st)
    groups.setdefault(key, []).append(proba[idx])

print(f"threshold: {threshold:.6f}")
for key in sorted(groups):
    a = np.asarray(groups[key])
    flagged = int((a >= threshold).sum())
    print(f"{str(key):55s} n={len(a):4d} mean_p={a.mean():.3f} "
          f"flagged={flagged:3d} ({flagged/len(a):.1%}) max_p={a.max():.3f}")
