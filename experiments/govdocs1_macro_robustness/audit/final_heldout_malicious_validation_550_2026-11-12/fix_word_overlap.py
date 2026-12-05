import csv, json
from pathlib import Path
REPO = Path(r"D:\MalGuard")
REPAUD = REPO / "experiments" / "govdocs1_macro_robustness" / "audit" / "feature_order_repair_2026-11-12"
AUD = REPO / "experiments" / "govdocs1_macro_robustness" / "audit" / "final_heldout_malicious_validation_550_2026-11-12"
sw = {r["sha256"]: (r["pool"], r["split"]) for r in csv.DictReader((REPAUD / "split_manifest_word.csv").open(encoding="utf-8"))}
mal_test = [r["sha256"] for r in csv.DictReader((AUD / "malicious_test_550_manifest.csv").open(encoding="utf-8"))]
word_all = set(sw)
inter = [h for h in mal_test if h in word_all]
print("malicious test n:", len(mal_test), "| overlap with ANY word pool:", len(inter), inter[:3])
# fix test_split_independence.json
d = json.loads((AUD / "test_split_independence.json").read_text())
d["overlap_word_pools"] = len(inter)
d["overlap_word_pools_note"] = "computed, not assumed; word-family pools are disjoint from the excel test population" if not inter else "OVERLAP FOUND - investigate"
(AUD / "test_split_independence.json").write_text(json.dumps(d, indent=2))
print("independence json updated")
