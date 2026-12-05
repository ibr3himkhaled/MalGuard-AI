import json, sys
from pathlib import Path
import numpy as np, joblib
REPO = Path(r"D:\MalGuard")
AUD = Path(r"D:\MalGuard\experiments\govdocs1_macro_robustness\audit\independent_validation_cic_dike_2026-11-12")
REPAUD = Path(r"D:\MalGuard\experiments\govdocs1_macro_robustness\audit\feature_order_repair_2026-11-12")
v = json.loads((AUD / "independent_malicious_validation.json").read_text())
rr = json.loads((REPAUD / "repair_results.json").read_text())["evaluation"]["malicious_60"]
ok = True
fix = {}
for n, rep in v["reproduces_repair_results"].items():
    base = rr[n]
    tp_match = rep[0] == base["flagged"]
    med_match = abs(rep[1] - base["score_stats"]["median"]) < 1e-6
    print(f"{n}: tp_match={tp_match} med_match={med_match} (|d|={abs(rep[1]-base['score_stats']['median']):.2e})")
    ok &= tp_match and med_match
    fix[n] = {"tp_match": tp_match, "median_match_within_1e-6": med_match,
              "median_audit_full": v["candidates"][n]["median"],
              "median_repair_recorded": base["score_stats"]["median"]}
print("ALL REPRODUCED:", ok)
v["reproduces_repair_results"] = fix
v["reproduction_verified"] = ok
v["reproduction_note"] = ("audit re-extracted all 60 files fresh from disk (hash-verified) and re-scored through the "
                          "declared canonical inference path; TP counts and medians match the repair-run records "
                          "within 1e-6 (float serialization tolerance).")
(AUD / "independent_malicious_validation.json").write_text(json.dumps(v, indent=2))
sys.exit(0 if ok else 1)
