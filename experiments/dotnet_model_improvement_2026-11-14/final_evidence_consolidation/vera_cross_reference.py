"""Final evidence consolidation: VERA metadata-only corroboration.

Cross-references the three retrieved VERA label CSVs against the 384
Candidate C2 external malware samples. Metadata only - no VERA binaries
downloaded. Matches are recorded as label-corroboration evidence only;
no C2 prediction or metric changes.
"""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
EV = BASE / "candidate_c_external_validation"
FIN = BASE / "final_evidence_consolidation"

vera_active = {r["File Hash"].strip().lower(): r for r in csv.DictReader(open(r"I:\vera_vera_labels.csv", encoding="utf-8", errors="replace"))}
vera_final = {r["SHA256"].strip().lower(): r for r in csv.DictReader(open(r"I:\vera_Final_Family_Labels.csv", encoding="utf-8", errors="replace"))}
vera_cons = {r["SHA256"].strip().lower(): r for r in csv.DictReader(open(r"I:\vera_Family_Consensus_Labels.csv", encoding="utf-8", errors="replace"))}
print("vera rows: labels=%d final=%d consensus=%d" % (len(vera_active), len(vera_final), len(vera_cons)))
print("classification dist:", Counter(r["Classification"] for r in vera_active.values()))
print("label_source dist:", Counter(r["Label_Source"] for r in vera_final.values()))
print("consensus_type dist:", Counter(r["Consensus_Type"] for r in vera_cons.values()))

holdout = [json.loads(l) for l in open(EV / "external_holdout_manifest.jsonl", encoding="utf-8")]
c2_384 = {r["sha256"]: r for r in holdout if r["inclusion"] == "INCLUDED"}

matches = []
for h, m in c2_384.items():
    hl = h.lower()
    a = vera_active.get(hl)
    if not a:
        continue
    f = vera_final.get(hl)
    c = vera_cons.get(hl)
    classification = a["Classification"]
    source_stage = f["Label_Source"] if f else None
    if classification == "Active" and source_stage == "consensus":
        cat = 1
    elif classification == "Active":
        cat = 2
    elif source_stage == "consensus":
        cat = 3
    else:
        cat = 4
    matches.append({
        "sha256": h,
        "existing_source_cohort": m["source_cohort"],
        "existing_family": m.get("family"),
        "existing_tier": m.get("tier"),
        "vera_classification": classification,
        "vera_active_reason": a.get("Reason"),
        "vera_consensus_family": (c or {}).get("Final_Family"),
        "vera_consensus_type": (c or {}).get("Consensus_Type"),
        "vera_final_family": (f or {}).get("Final_Family"),
        "vera_final_label_source": source_stage,
        "corroboration_category": cat,
        "category_meaning": {1: "Active + consensus-family corroboration",
                             2: "Active + propagated-family label",
                             3: "Latent + consensus-family corroboration",
                             4: "Latent + propagated-family label"}[cat],
    })

print("matches:", len(matches))
for m in matches:
    print(" ", m["sha256"][:16], "|", m["existing_source_cohort"], "| c2 fam:", m["existing_family"],
          "| vera:", m["vera_classification"], "|", m["vera_final_family"], "|", m["category_meaning"])

out = {
    "retrieved": "2026-11-15",
    "method": "metadata-only retrieval via GitHub raw endpoints (Labels/*.csv); no VERA binaries downloaded; repository binary directory not cloned",
    "files": ["vera_vera_labels.csv", "vera_Final_Family_Labels.csv", "vera_Family_Consensus_Labels.csv"],
    "vera_scale": {"labeled_hashes": len(vera_active), "final_family_hashes": len(vera_final),
                   "consensus_hashes": len(vera_cons),
                   "classification_distribution": dict(Counter(r["Classification"] for r in vera_active.values())),
                   "label_source_distribution": dict(Counter(r["Label_Source"] for r in vera_final.values()))},
    "vera_upstream_collections": ["MalwareBazaar", "VX Underground", "VirusShare", "Malshare (per VERA documentation)"],
    "interpretation_rules": {
        "active": "verified through static detection consensus AND sandbox behavior",
        "latent": "did not demonstrate required behavior under recorded sandbox conditions; NOT treated as benign",
        "independence": "a metadata match strengthens the malicious label but does not establish an independent upstream source without sample-level provenance evidence",
    },
    "matches_with_c2_384": matches,
    "match_count": len(matches),
    "category_counts": dict(Counter(m["corroboration_category"] for m in matches)),
    "no_change_note": "no existing C2 prediction, metric, tier assignment, or blocker status was changed by this cross-reference",
}
with open(FIN / "vera_metadata_corroboration.json", "w", encoding="utf-8") as f:
    json.dump(out, f, indent=1)
print("saved vera_metadata_corroboration.json")
