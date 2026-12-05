import sys
import json

import numpy as np

sys.path.insert(0, r"D:\MalGuard")
from malguard.ml.pe_features import flatten_pe_features
from malguard.ml.pe_schema import PE_SCHEMA
from malguard.ml.universal_features import extract_raw_features

NAMES = list(PE_SCHEMA.feature_names)
BASE = r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14"
meta = [json.loads(l) for l in open(BASE + r"\features\rows.jsonl", encoding="utf-8")]
X = np.memmap(BASE + r"\features\X_new.f64", dtype="<f8", mode="r", shape=(len(meta), 373))

m0 = meta[0]
print("meta[0]:", {k: m0[k] for k in ("row", "sha256", "source", "label")})
rec = extract_raw_features(open(m0["path"], "rb").read())
flat = flatten_pe_features(rec)
vec = np.array([float(flat.get(n, 0.0)) for n in NAMES])
row0 = np.asarray(X[0])
diff = np.abs(vec - row0)
print("row0 vs live flatten: maxdiff", diff.max(), "ndiff", int((diff > 0).sum()))
idxs = np.argsort(-diff)[:6]
for ix in idxs:
    print("  ", NAMES[ix], "live", vec[ix], "stored", row0[ix])
# sample benign row medians again, directly
ben = [i for i, m in enumerate(meta) if m["label"] == "benign" and "extraction_failed" not in m][:200]
print("n benign rows:", len(ben))
for name in ("avg_string_length", "string_entropy", "sec_1_entropy", "str_process", "num_strings"):
    i = NAMES.index(name)
    print(name, "median", float(np.median(np.asarray(X[ben][:, i]))))
