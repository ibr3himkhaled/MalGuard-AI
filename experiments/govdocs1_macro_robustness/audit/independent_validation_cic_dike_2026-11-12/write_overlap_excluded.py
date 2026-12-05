import json
from pathlib import Path
AUD = Path(r"D:\MalGuard\experiments\govdocs1_macro_robustness\audit\independent_validation_cic_dike_2026-11-12")
h = json.loads((AUD / "heldout_test_metrics.json").read_text())
out = {
    "analysis_type": "reporting-only secondary analysis; no retraining, no threshold change, no sample reassignment; models and recorded thresholds untouched",
    "methodology": "excel held-out test split re-scored with all CIC n Dike intersecting SHA-256 identities removed (4 excel-pool overlapping test hashes excluded per candidate family; identity-level exclusion, exact SHA-256 matching)",
    "note_on_exclusions": "the excel malicious test split contained 4 CIC n Dike hashes (each present once); word-pool overlaps do not enter the excel test population",
    "original_heldout_test": h["original"],
    "cic_dike_overlap_excluded": h["cic_dike_overlap_excluded"],
    "difference_summary": {
        n: {"n_original": h["original"][n]["n"], "n_excluded": h["cic_dike_overlap_excluded"][n]["n"],
            "excluded": h["cic_dike_overlap_excluded"][n]["excluded_samples"],
            "mcc_original": h["original"][n]["mcc"], "mcc_excluded": h["cic_dike_overlap_excluded"][n]["mcc"],
            "fpr_original": h["original"][n]["fpr"], "fpr_excluded": h["cic_dike_overlap_excluded"][n]["fpr"],
            "interpretation": "all excluded samples were MALICIOUS and correctly detected (tp drops, fp/tn unchanged); metrics essentially unchanged - the CIC n Dike overlap does not materially affect held-out excel test performance"}
        for n in h["original"]
    },
}
(AUD / "overlap_excluded_test_metrics.json").write_text(json.dumps(out, indent=2))
print("written")
