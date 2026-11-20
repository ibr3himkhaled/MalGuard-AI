# ruff: noqa: E501, E702, E402  # one-off diagnostic script
"""Temporal drift analysis + MaDroid identity crosscheck + integrity checks.

Outputs:
  experiments/apk_candidate/v020/drift_analysis.json
  experiments/apk_candidate/v020/madroid_identity_crosscheck.json
"""
import collections
import json
import os

import numpy as np
from scipy.sparse import csr_matrix

OUT = "experiments/apk_candidate/v020"
os.makedirs(OUT, exist_ok=True)

# ---- load ----
data = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline.npz", allow_pickle=True)
X = csr_matrix((data["data"], data["indices"], data["indptr"]), shape=data["shape"])
meta = np.load("E:/Malguard_External/android/lamda_baseline/processed/lamda_baseline_meta.npz", allow_pickle=True)
y = meta["y"].astype(np.int64)
hashes = np.array([str(h).lower() for h in meta["hashes"]])
years = np.array([str(v)[:4] for v in meta["year_months"]])
ym_full = np.array([str(v) for v in meta["year_months"]])

print(f"rows={X.shape[0]} feats={X.shape[1]} nnz={X.nnz}")
print(f"malware={(y==1).sum()} benign={(y==0).sum()}")
assert len(np.unique(hashes)) == len(hashes), "duplicate hashes in dataset"

drift = {"years": {}}
# per-year class prevalence
for yr in sorted(set(years)):
    m = years == yr
    drift["years"][yr] = {"n": int(m.sum()), "malware": int((y[m] == 1).sum()),
                          "benign": int((y[m] == 0).sum()),
                          "prevalence": float((y[m] == 1).mean())}

# activation statistics per year (streaming by year rows)
Xc = X.tocsr()
act_by_year = {}
for yr in sorted(set(years)):
    m = np.where(years == yr)[0]
    sub = Xc[m]
    # mean activation per feature, per class
    mal_rows = sub[np.where(y[m] == 1)[0]] if (y[m] == 1).sum() else None
    ben_rows = sub[np.where(y[m] == 0)[0]]
    def stats(rowsm):
        if rowsm is None or rowsm.shape[0] == 0:
            return {"n": 0}
        mean_act = np.asarray(rowsm.mean(axis=0)).ravel()  # fraction of rows with feature active
        return {"n": int(rowsm.shape[0]),
                "mean_active_per_row": float(rowsm.nnz / rowsm.shape[0]),
                "mean_activation": mean_act}
    act_by_year[yr] = {"malware": stats(mal_rows), "benign": stats(ben_rows)}

# PSI per feature per year vs 2013-2020 baseline, per class
train_mask = years <= "2020"
baseline_rows = {0: Xc[np.where(train_mask & (y == 0))[0]], 1: Xc[np.where(train_mask & (y == 1))[0]]}
psi = {0: {}, 1: {}}
for yr in sorted(set(years)):
    m = np.where(years == yr)[0]
    if m.size == 0:
        continue
    for cls in (0, 1):
        rows = Xc[m[(y[m] == cls)]]
        if rows.shape[0] == 0:
            continue
        p_year = np.asarray(rows.mean(axis=0)).ravel().astype(np.float64)
        p_base = np.asarray(baseline_rows[cls].mean(axis=0)).ravel().astype(np.float64)
        eps = 1e-6
        p1 = np.clip(p_year, eps, None); p0 = np.clip(p_base, eps, None)
        psi_val = (p1 - p0) * np.log(p1 / p0) + ((1 - p1) - (1 - p0)) * np.log((1 - p1) / (1 - p0))
        psi[cls][yr] = psi_val
        top = np.argsort(psi_val)[::-1][:20]
        drift["years"].setdefault(yr, {})[f"psi_top_{cls==1 and 'malware' or 'benign'}"] = [
            {"feat": int(i), "psi": float(psi_val[i]),
             "p_base": float(p_base[i]), "p_year": float(p_year[i])} for i in top]
        drift["years"].setdefault(yr, {})[f"psi_mean_{cls==1 and 'malware' or 'benign'}"] = float(psi_val.mean())

# vocabulary names for top drifting features
vocab = {}
try:
    vocab = {i: t for i, t in enumerate(open(
        "experiments/apk_lamda_parity/sources/vocabulary_selected.txt", encoding="utf-8").read().splitlines())}
except Exception as e:
    print("vocab load error:", e)

with open(f"{OUT}/drift_analysis.json", "w") as f:
    json.dump(drift, f, indent=2)

print("\n=== per-year prevalence ===")
for yr, d in drift["years"].items():
    if "n" in d:
        print(f"  {yr}: n={d['n']:<7} malware={d['malware']:<6} prev={d['prevalence']:.4f}")
print("\n=== mean PSI (benign / malware) vs 2013-2020 train ===")
for yr in sorted(set(years)):
    mb = drift["years"][yr].get("psi_mean_benign")
    mm = drift["years"].get(yr, {}).get("psi_mean_malware")
    print(f"  {yr}: benign={mb if mb is None else round(mb,5)} malware={mm if mm is None else round(mm,5)}")

# ---- integrity for new splits ----
def split_stats(mask):
    idx = np.where(mask)[0]
    h = hashes[idx]
    return {"n": int(idx.size), "dup_hashes": int(len(h) - len(set(h))),
            "malware": int((y[idx] == 1).sum())}

splits = {}
splits["expA"] = {"train": years <= "2020", "val": years == "2021", "test": years >= "2022"}
splits["expB"] = {"train": years <= "2021", "val": years == "2022", "test": years >= "2023"}
splits["expC"] = {"train": (years >= "2018") & (years <= "2022"), "val": years == "2023",
                  "test": years >= "2024"}
integrity = {}
for exp, sp in splits.items():
    integrity[exp] = {k: split_stats(m & True) for k, m in sp.items()}
    # cross-split hash overlap
    tr = set(hashes[np.where(sp["train"])[0]]); va = set(hashes[np.where(sp["val"])[0]]); te = set(hashes[np.where(sp["test"])[0]])
    integrity[exp]["overlap_train_val"] = len(tr & va)
    integrity[exp]["overlap_train_test"] = len(tr & te)
    integrity[exp]["overlap_val_test"] = len(va & te)
with open(f"{OUT}/split_integrity.json", "w") as f:
    json.dump(integrity, f, indent=2)
print("\n=== split integrity ===")
for exp, d in integrity.items():
    print(exp, {k: (v if not isinstance(v, dict) else (v["n"], v["malware"], v["dup_hashes"])) for k, v in d.items()})

# ---- MaDroid identity crosscheck ----
cross = {}
found = {}
for label, zpath in [("malware", r"C:\Users\Ibrahim\Downloads\Compressed\malware_apks_1mobile.zip"),
                     ("benign", r"C:\Users\Ibrahim\Downloads\Compressed\normal_apks_1mobile.zip")]:
    manual_archive = f"data/external/android/1mobile/manifests/{label}_entries.json"
    with open(manual_archive) as f:
        ents = json.load(f)
    names = [e["sha256_name"] for e in [x for k, v in ents.items() for x in v]]
    names = set(n.lower() for n in names)
    idx_of = {h: i for i, h in enumerate(hashes)}
    matched = [(n, idx_of[n]) for n in names if n in idx_of]
    recs = []
    for n, i in matched:
        recs.append({"sha256": n, "archive_label": label, "lamda_label": int(y[i]),
                     "label_agree": (int(y[i]) == (label == "malware")),
                     "year": years[i], "year_month": ym_full[i],
                     "expA_train": bool(splits["expA"]["train"][i]),
                     "expA_valtest": bool(splits["expA"]["val"][i] or splits["expA"]["test"][i]),
                     "expB_train": bool(splits["expB"]["train"][i]),
                     "expC_train": bool(splits["expC"]["train"][i])})
    cross[label] = {"n_archive_names": len(names), "n_matched_in_lamda": len(matched),
                    "n_by_year": dict(sorted(collections.Counter(r["year"] for r in recs).items())),
                    "n_label_conflicts": int(sum(1 for r in recs if not r["label_agree"])),
                    "n_expA_train_seen": int(sum(1 for r in recs if r["expA_train"])),
                    "n_expA_val_or_test": int(sum(1 for r in recs if r["expA_valtest"])),
                    "n_expB_train_seen": int(sum(1 for r in recs if r["expB_train"])),
                    "n_expC_train_seen": int(sum(1 for r in recs if r["expC_train"])),
                    "records": recs}
with open(f"{OUT}/madroid_identity_crosscheck.json", "w") as f:
    json.dump(cross, f, indent=2)
for label in ("malware", "benign"):
    c = cross[label]
    print(f"\n{label}: matched={c['n_matched_in_lamda']} conflicts={c['n_label_conflicts']}")
    print(f"  by year: {c['n_by_year']}")
    print(f"  expA train_seen={c['n_expA_train_seen']} val/test={c['n_expA_val_or_test']}")
    print(f"  expB train_seen={c['n_expB_train_seen']} expC train_seen={c['n_expC_train_seen']}")
