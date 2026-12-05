import csv, json
from pathlib import Path
REPO = Path(r"D:\MalGuard")
AUD = REPO / "experiments" / "govdocs1_macro_robustness" / "audit" / "independent_validation_cic_dike_2026-11-12"
REPAUD = REPO / "experiments" / "govdocs1_macro_robustness" / "audit" / "feature_order_repair_2026-11-12"
CIC_EXP = REPO / "experiments" / "cic_trap4phish_2025"
man = list(csv.DictReader((CIC_EXP / "manifest" / "dataset_manifest.csv").open(encoding="utf-8")))
by_sha = {}
for r in man:
    by_sha.setdefault(r["sha256"].lower(), []).append(r)
overlap = [r["sha256"] for r in csv.DictReader((AUD / "cic_dike_overlap_hashes.csv").open(encoding="utf-8"))]
inter = sorted(set(overlap))
se = {r["sha256"]: (r["pool"], r["split"]) for r in csv.DictReader((REPAUD / "split_manifest_excel.csv").open(encoding="utf-8"))}
sw = {r["sha256"]: (r["pool"], r["split"]) for r in csv.DictReader((REPAUD / "split_manifest_word.csv").open(encoding="utf-8"))}
epool = {h for h, (p, s) in se.items() if p == "malicious"}
wpool = {h for h, (p, s) in sw.items() if p == "malicious"}
outside = []
for h in inter:
    if h in epool or h in wpool:
        continue
    types = {r["detected_file_type"] for r in by_sha[h]}
    exts = {r["extension"] for r in by_sha[h]}
    fmts = {r["format_folder"] for r in by_sha[h]}
    outside.append({"sha256": h, "formats": sorted(fmts), "types": sorted(types), "exts": sorted(exts)})
print("outside pools:", len(outside))
from collections import Counter
print(Counter((tuple(o["formats"]), tuple(o["types"])) for o in outside))
# update reconciliation json with label-consistency + outside details
rec = json.loads((AUD / "cic_dike_overlap_reconciliation.json").read_text())
rec["dike_label_file_of_intersection"] = {
    "in_dike_benign_csv": 0, "in_dike_malware_csv": len(inter),
    "label_conflicts_cic_malicious_vs_dike_benign": 0,
    "conclusion": "all 413 CIC n Dike hashes are in Dike malware.csv; labels are CONSISTENT (malicious on both sides); no benign-label contamination",
}
rec["outside_pools_detail"] = {
    "n": len(outside),
    "reason": "the malicious pools are restricted to detected_file_type in (ole_cfb, legacy_office) and the original npz membership; these hashes are non-CFB (e.g. .xlsx/.docx OOXML) or otherwise outside the legacy pools",
    "breakdown": [{"sha256": o["sha256"], "formats": o["formats"], "types": o["types"], "exts": o["exts"]} for o in outside],
}
rec["external_evaluation_contamination_note"] = (
    "any EXTERNAL evaluation population drawn from Dike malware.csv that includes these 394 retained hashes "
    "is contaminated by CIC development data (cross-corpus generalization claims invalidated for those samples). "
    "The experiment's own benign populations (VAL_A/VAL_B/probe) contain 0 CIC hashes; the 4 Dike-sourced "
    "VAL_A holdout files are Dike BENIGN repo files (benign.csv) used as benign data by design, not contamination."
)
(AUD / "cic_dike_overlap_reconciliation.json").write_text(json.dumps(rec, indent=2))

# update benign membership json with dike label-file detail
import numpy as np
CACHE = REPO / "experiments" / "govdocs1_macro_robustness" / "repair_v2" / "cache"
macro_sha = np.load(CACHE / "vec_macro_benign_sha.npy", allow_pickle=False).tolist()
hold = macro_sha[2000:]; train = macro_sha[:2000]
dike_benign = {r["hash"].lower() for r in csv.DictReader((Path(r"E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup\DikeDataset\labels") / "benign.csv").open(encoding="utf-8"))}
dike_malware = {r["hash"].lower() for r in csv.DictReader((Path(r"E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup\DikeDataset\labels") / "malware.csv").open(encoding="utf-8"))}
ben = json.loads((AUD / "benign_population_membership.json").read_text())
ben["VAL_A_macro_holdout"]["dike_overlap_detail"] = {
    "n_in_dike_benign_csv": sum(h in dike_benign for h in hold),
    "n_in_dike_malware_csv": sum(h in dike_malware for h in hold),
    "shas_in_dike_benign_csv": [h for h in hold if h in dike_benign],
    "interpretation": "these 4 holdout files are Dike's own BENIGN repository files (files/benign), included by design as benign evaluation data; they are not in CIC and carry no label conflict",
}
ben["macro_train_pool"]["dike_overlap_detail"] = {
    "n_in_dike_benign_csv": sum(h in dike_benign for h in train),
    "n_in_dike_malware_csv": sum(h in dike_malware for h in train),
    "interpretation": "2 Dike benign repo files in the 2,000-file macro-train pool, by design; benign-labeled on both sides",
}
ben["dike_label_consistency_check"] = {
    "any_benign_population_file_in_dike_malware_csv":
        sum(h in dike_malware for h in hold) + sum(h in dike_malware for h in train)
        + sum(h in dike_malware for h in np.load(CACHE / "vec_valB_sha.npy", allow_pickle=False).tolist())
        + sum(h in dike_malware for h in np.load(CACHE / "vec_probe_sha.npy", allow_pickle=False).tolist()),
    "conclusion": "0 benign-population files appear in Dike malware.csv; no malicious-label contamination of benign populations",
}
(AUD / "benign_population_membership.json").write_text(json.dumps(ben, indent=2))
print("JSONs updated")
