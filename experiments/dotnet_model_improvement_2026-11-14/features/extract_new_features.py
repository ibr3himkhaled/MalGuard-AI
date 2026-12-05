"""dotnet model improvement: extract the production 373-feature contract from
the deduplicated, .NET-validated new corpus.

Path = the exp-006 training path, unchanged:
  thrember raw_features(bytes) -> flatten_pe_features() -> float64 in
  PE_SCHEMA.feature_names order. No extractor modification.

Input : dataset/dataset_manifest.jsonl
Output: features/X_new.f64 (memmap), features/rows.jsonl (metadata per row)
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path("D:/MalGuard")
sys.path.insert(0, str(ROOT))

from malguard.ml.pe_features import flatten_pe_features  # noqa: E402
from malguard.ml.pe_schema import PE_SCHEMA  # noqa: E402
from malguard.ml.universal_features import extract_raw_features  # noqa: E402

NAMES = list(PE_SCHEMA.feature_names)
N = len(NAMES)
DATASET = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14" / "dataset"
FEATURES = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14" / "features"

# dedup + acceptance pass over the manifest
rows = [json.loads(line) for line in open(DATASET / "dataset_manifest.jsonl", encoding="utf-8")]
print("manifest rows:", len(rows))

accepted: dict[str, dict] = {}
stats = {"non_pe": 0, "no_clr": 0, "pe_error": 0, "dup_within_manifest": 0,
         "historical_ember": 0, "accepted": 0}
for r in rows:
    if r.get("error") or not r.get("is_pe"):
        stats["non_pe"] += 1
        continue
    if not r.get("clr_present"):
        stats["no_clr"] += 1
        continue
    d = r["sha256"]
    if d in accepted:
        stats["dup_within_manifest"] += 1
        continue
    if r.get("matches_historical_ember_hash"):
        stats["historical_ember"] += 1
        continue
    accepted[d] = r
stats["accepted"] = len(accepted)
print("acceptance stats:", stats)

work = list(accepted.values())
# headerless .f64 (repo convention: plain memmap, no .npy header)
fpath = FEATURES / "X_new.f64"
with open(fpath, "wb") as f:
    f.truncate(len(work) * N * 8)
X = np.memmap(fpath, mode="r+", dtype="<f8", shape=(len(work), N))
meta = []
t0 = time.perf_counter()
ok = fail = 0
for i, r in enumerate(work):
    try:
        rec = extract_raw_features(Path(r["path"]).read_bytes())
        flat = flatten_pe_features(rec)
        X[i, :] = [float(flat.get(n, 0.0)) for n in NAMES]
        ok += 1
        meta.append({
            "row": i, "sha256": r["sha256"], "source": r["source"], "label": r["label"],
            "machine": r.get("machine"), "clr_size": r.get("clr_size"),
            "timestamp": r.get("timestamp"), "signed": r.get("signed"),
            "size": r.get("size"), "path": r["path"],
        })
    except Exception as exc:
        X[i, :] = 0.0
        meta.append({"row": i, "sha256": r["sha256"], "source": r["source"],
                     "label": r["label"], "extraction_failed": f"{type(exc).__name__}: {exc}"[:160]})
        fail += 1
    if (i + 1) % 250 == 0:
        print(f"  {i+1}/{len(work)} | {ok} ok | {fail} failed | {(i+1)/(time.perf_counter()-t0):.1f}/s")
X.flush()
with open(FEATURES / "rows.jsonl", "w", encoding="utf-8") as f:
    for m in meta:
        f.write(json.dumps(m) + "\n")
json.dump(stats, open(DATASET / "acceptance_stats.json", "w"), indent=1)
print(f"done: {ok} extracted, {fail} failed in {time.perf_counter()-t0:.0f}s")
print("features:", FEATURES / "X_new.f64", X.shape)
