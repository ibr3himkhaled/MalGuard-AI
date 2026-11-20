# ruff: noqa: E501, E702, E402  # one-off correction script
"""Correct pooled-MCC comparison figures (bug found in first run) + health checks re-run."""
import hashlib
import json
import sys
from pathlib import Path

import joblib
import numpy as np
from scipy.sparse import csr_matrix

mpath = Path("experiments/apk_candidate/apk_candidate_v0.2.0.joblib")
spath = Path("experiments/apk_candidate/apk_candidate_v0.2.0.json")
fc_path = Path("experiments/apk_candidate/v020/final_comparison.json")

side = json.load(open(spath))
fc = json.load(open(fc_path))
fcm = fc["expC_xgb_final_metrics"]

A = side["comparison_v0.1.0_target_subset_2024_2025"]["v0.1.0"]
C = fcm["test"]
correct = {
    "v0.1.0": {"mcc": A["mcc"], "fpr": A["fpr"], "recall": A["recall"], "precision": A["precision"],
               "tp": A["tp"], "fp": A["fp"], "fn": A["fn"], "tn": A["tn"], "n": A["n"], "pos": A["pos"]},
    "v0.2.0": {"mcc": C["mcc"], "fpr": C["fpr"], "recall": C["recall"], "precision": C["precision"],
               "tp": C["tp"], "fp": C["fp"], "fn": C["fn"], "tn": C["tn"], "n": C["n"], "pos": C["pos"]},
    "note": "pooled MCC from exact pooled confusion matrices, identical 93,090-row 2024-2025 subset",
}
side["comparison_v0.1.0_target_subset_2024_2025"] = correct
side["sidecar_note"] = "pooled-C-MCC corrected in final sidecar (initial run had a construction bug)"
json.dump(side, open(spath, "w"), indent=2, default=str)
sh = hashlib.sha256(spath.read_bytes()).hexdigest()
print("sidecar sha256:", sh)

fc["combined_target_subset"] = {
    "A_v010": correct["v0.1.0"], "C_xgb": correct["v0.2.0"],
    "C_per_year": {yr: {"mcc": fcm["per_year_test"][yr]["mcc"],
                        "fpr": fcm["per_year_test"][yr]["fpr"],
                        "recall": fcm["per_year_test"][yr]["recall"],
                        "fpr1pct_fpr": fcm["per_year_test"][yr]["fpr1pct_thr"]["fpr"],
                        "fpr1pct_recall": fcm["per_year_test"][yr]["fpr1pct_thr"]["recall"]}
                   for yr in ("2024", "2025")},
}
json.dump(fc, open(fc_path, "w"), indent=2, default=str)

sys.path.insert(0, str(Path("D:/MalGuard").resolve()))
from experiments.apk_lamda_parity.extractors.apktool_lamda_extractor import (  # noqa: E402
    ApktoolLamdaExtractor,
)

model = joblib.load(mpath)
thr_main = side["threshold"]
adapter = ApktoolLamdaExtractor(
    Path("experiments/apk_lamda_parity/sources/feature_mapping.csv"),
    Path("experiments/apk_lamda_parity/sources/SmallCasePScoutPermApiDict.json"),
    Path("experiments/apk_lamda_parity/sources/vocabulary_selected.txt"))
APK_DIR = Path("E:/Malguard_External/android/lamda_parity/reference_apks")
probs = []
health = {"reference_apks": {}, "threshold": thr_main}
for apk in sorted(APK_DIR.glob("*.apk")):
    r = adapter.extract(apk)
    if not r.extraction_ok:
        health["reference_apks"][apk.name] = {"error": str(r.error_message)}
        print(f"{apk.name}: EXTRACTION FAIL")
        continue
    vec = np.asarray(r.vector, dtype=np.float32).ravel()
    act = np.where(vec != 0)[0]
    csr = csr_matrix((np.ones(act.size, dtype=np.float32), act, np.array([0, act.size])),
                     shape=(1, 4561))
    p = float(model.predict_proba(csr)[:, 1][0])
    health["reference_apks"][apk.name] = {"nnz": int(act.size), "prob": p,
                                          "pred": "MALICIOUS" if p >= thr_main else "BENIGN"}
    probs.append(p)
    print(f"  {apk.name:<22} nnz={act.size:<5} p_mal={p:.6f} "
          f"{'MALICIOUS' if p >= thr_main else 'BENIGN'}")
health["n_unique_probs"] = len(set(probs))
health["all_benign"] = all(p < thr_main for p in probs)
json.dump(health, open("experiments/apk_candidate/v020/v020_health_checks.json", "w"), indent=2)
print("n_unique reference probs:", len(set(probs)), "all benign:", health["all_benign"])
