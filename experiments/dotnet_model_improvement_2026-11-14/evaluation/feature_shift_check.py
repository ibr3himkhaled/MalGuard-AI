import sys
import json

import joblib
import numpy as np

sys.path.insert(0, r"D:\MalGuard")
from malguard.ml.pe_schema import PE_SCHEMA

NAMES = list(PE_SCHEMA.feature_names)
b = joblib.load(r"D:\MalGuard\experiments\dotnet_candidate_v0.1.0.joblib")
imp = b.get_feature_importance()
top = sorted(imp.items(), key=lambda kv: -kv[1])[:15]
print("top features:", [k for k, _ in top])

BASE = r"D:\MalGuard\experiments\dotnet_model_improvement_2026-11-14"
X = np.memmap(BASE + r"\features\X_new.f64", dtype="<f8", mode="r", shape=(1320, 373))
meta = [json.loads(l) for l in open(BASE + r"\features\rows.jsonl", encoding="utf-8")]
ben_idx = [i for i, m in enumerate(meta) if m["label"] == "benign"][:200]
reb = np.asarray(X[ben_idx])

recon = np.load(r"D:\MalGuard\experiments\dotnet_pre_activation_audit_2026-11-14\recon_split.npz", allow_pickle=True)
lut = recon["lut"]
val = recon["validation"]
X1 = np.memmap(r"D:\MalGuard\experiments\exp-001-dotnet-pe\cache\X-0699bcd0478898a7.f64", dtype="<f8", mode="r", shape=(646315, 373))
y_e = np.load(r"D:\MalGuard\experiments\exp-002-pe-dotnet-win64\cache\y-e412ee4ac6809f43.npy")
emb_ben = np.asarray(X1[lut[val]][y_e[val] == 0])

fmt = "{:28} {:>14.3f} {:>16.3f}"
print()
print("{:28} {:>14} {:>16}".format("feature", "new benign med", "EMBER benign med"))
for name, _ in top:
    i = NAMES.index(name)
    print(fmt.format(name, float(np.median(reb[:, i])), float(np.median(emb_ben[:, i]))))
