import csv, json
from pathlib import Path
import numpy as np

REPO = Path(r"D:\MalGuard")
AUD = REPO / "experiments" / "govdocs1_macro_robustness" / "audit" / "independent_validation_cic_dike_2026-11-12"
REPAUD = REPO / "experiments" / "govdocs1_macro_robustness" / "audit" / "feature_order_repair_2026-11-12"
CIC_EXP = REPO / "experiments" / "cic_trap4phish_2025"
CACHE = REPO / "experiments" / "govdocs1_macro_robustness" / "repair_v2" / "cache"

# dike label-file split
dike_benign, dike_malware = set(), set()
db = Path(r"E:\MalGuard_Datasets\Govdocs1_MacroBenign_Followup\DikeDataset\labels")
for r in csv.DictReader((db / "benign.csv").open(encoding="utf-8")):
    dike_benign.add(r["hash"].lower())
for r in csv.DictReader((db / "malware.csv").open(encoding="utf-8")):
    dike_malware.add(r["hash"].lower())
overlap = [r["sha256"] for r in csv.DictReader((AUD / "cic_dike_overlap_hashes.csv").open(encoding="utf-8"))]
print("overlap n:", len(overlap))
print("  in dike benign.csv:", sum(h in dike_benign for h in overlap))
print("  in dike malware.csv:", sum(h in dike_malware for h in overlap))
print("  in both:", sum(h in dike_benign and h in dike_malware for h in overlap))
print("  in neither:", sum(h not in dike_benign and h not in dike_malware for h in overlap))

# the 60: split distribution from membership csv
rows = list(csv.DictReader((AUD / "sixty_sample_membership.csv").open(encoding="utf-8")))
print("\n60-sample splits:", {s: sum(r["split"] == s for r in rows) for s in ("train", "validation", "test")})
print("60-sample dike membership:", sum(r["dike_member"] == "True" for r in rows))
print("60-sample classifications:", {c: sum(r["classification"] == c for r in rows) for c in set(r["classification"] for r in rows)})

# VAL_A holdout dike files: benign or malware label?
macro_sha = np.load(CACHE / "vec_macro_benign_sha.npy", allow_pickle=False).tolist()
holdout = macro_sha[2000:]
val_a_dike = [h for h in holdout if h in dike_benign or h in dike_malware]
print("\nVAL_A holdout dike-overlapping files:", len(val_a_dike))
for h in val_a_dike:
    print("  ", h[:16], "in_benign_csv:", h in dike_benign, "in_malware_csv:", h in dike_malware)

# also check the excel/word benign pools and macro train vs dike MALWARE list (worst case)
split_excel = {r["sha256"]: (r["pool"], r["split"])
               for r in csv.DictReader((REPAUD / "split_manifest_excel.csv").open(encoding="utf-8"))}
ben_pools = {h for h, (p, s) in split_excel.items() if p in ("benign", "macro_benign")}
mal_pools = {h for h, (p, s) in split_excel.items() if p == "malicious"}
print("\nexcel BENIGN pools n dike_malware.csv hashes:", len(ben_pools & dike_malware))
print("excel BENIGN pools n dike_benign.csv hashes:", len(ben_pools & dike_benign))
print("excel MALICIOUS pool n dike_benign.csv hashes (LABEL CONFLICT):", len(mal_pools & dike_benign))
print("excel MALICIOUS pool n dike_malware.csv hashes (consistent labels):", len(mal_pools & dike_malware))
sw = {r["sha256"]: (r["pool"], r["split"])
      for r in csv.DictReader((REPAUD / "split_manifest_word.csv").open(encoding="utf-8"))}
wmal = {h for h, (p, s) in sw.items() if p == "malicious"}
wben = {h for h, (p, s) in sw.items() if p == "benign"}
print("word MALICIOUS pool n dike_benign.csv hashes (LABEL CONFLICT):", len(wmal & dike_benign))
print("word MALICIOUS pool n dike_malware.csv hashes (consistent):", len(wmal & dike_malware))
print("word BENIGN pool n dike hashes:", len(wben & (dike_benign | dike_malware)))

# excel-pool overlap detail: 13 rows vs 11 unique
cic_rows = {}
for r in csv.DictReader((CIC_EXP / "manifest" / "dataset_manifest.csv").open(encoding="utf-8")):
    if r["format_folder"] == "excel" and r["label"] == "malicious":
        cic_rows.setdefault(r["sha256"].lower(), []).append(r["relative_path"])
inter_excel = [h for h in overlap if h in mal_pools]
dupes = [h for h in inter_excel if len(cic_rows[h]) > 1]
print("\nexcel-pool overlap: unique=%d rows=%d hashes_with_multiple_cic_rows=%d"
      % (len(inter_excel), sum(len(cic_rows[h]) for h in inter_excel), len(dupes)))
# the 2 excel hashes outside the pool: which and why (not ole_cfb or not in npz)
outside = [h for h in overlap if h not in mal_pools and any("excel" in x for x in r["relative_path"] for r in [])]
import numpy as _np
npz_sha = set(_np.load(CIC_EXP / "features" / "document_malware_features.npz", allow_pickle=False)["sha256"].tolist())
for h in overlap:
    if h in cic_rows and h not in mal_pools:
        print("excel-side overlap hash NOT in pool:", h[:16], "cic_paths:", cic_rows[h], "in_npz:", h in npz_sha)
