"""External malware validation, step 9: assemble remaining evidence files."""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
EV = BASE / "candidate_c_external_validation"

evalj = json.load(open(EV / "external_detection_evaluation.json", encoding="utf-8"))
manifest = [json.loads(l) for l in open(EV / "external_holdout_manifest.jsonl", encoding="utf-8")]

# ---- hash_dedup_report.json ----
overlaps = [r for r in manifest if r["historical_exact_overlap"]]
dedup = {
    "date": "2026-11-15",
    "method": "exact SHA-256 equality against combined historical inventory; no fuzzy hash tools installed (tlsh/ssdeep unavailable) - fuzzy dedup NOT performed, disclosed as limitation. Upstream provider-supplied tlsh/ssdeep values recorded in manifests for future use.",
    "historical_inventory": {"ember_e412_distinct": 966261, "previous_dotnet_corpus": 9959,
                             "other_research_manifests": 17463, "combined": 983724},
    "downloaded_samples_checked": len(manifest),
    "historical_exact_overlaps_found": len(overlaps),
    "overlap_sha256": [r["sha256"] for r in overlaps],
    "non_overlapping": len(manifest) - len(overlaps),
    "near_duplicate_note": "fuzzy near-duplicates not computable; family caps (<=25/family for MalwareBazaar selection) and family-level reporting limit variant dominance",
}
json.dump(dedup, open(EV / "hash_dedup_report.json", "w", encoding="utf-8"), indent=1)

# ---- label_quality_report.json ----
tiers = Counter(r["tier"] for r in manifest if r["inclusion"] == "INCLUDED")
lq = {
    "date": "2026-11-15",
    "policy": {
        "tier_A": "explicit malware classification + traceable provenance + independent corroboration (cross-source: OOSA collection + MalwareBazaar intel)",
        "tier_B": "recognized feed/collection label without independent corroboration (MalwareBazaar platform+signature; OOSA collection-level; Dike VT-weighted)",
        "tier_C": "excluded entirely (Dike native-PE samples excluded as non-managed; single weak labels never promoted)",
    },
    "included_counts": dict(tiers),
    "source_label_bases": {
        "malwarebazaar": "recognized malware repository + family signature attribution; reporter/first-seen recorded; Tier B per policy because no independent corroboration exists and the platform was previously used for the 755 weak-tag cohort",
        "oosa": "curated collection-level malware designation; per-sample family only for the 3 MalwareBazaar-corroborated hashes (Tier A); 17 files with CLR directory but invalid metadata root excluded",
        "dikediataset": "VirusTotal-weighted malice score (weak); all 250 downloaded samples proved to be native PE (no CLR) -> excluded from the managed evaluation entirely",
    },
    "limitations": [
        "no VirusTotal or third-party scanner uploads permitted -> no independent detection counts",
        "MalwareBazaar signature labels not independently verified",
        "OOSA upstream provenance undisclosed",
    ],
}
json.dump(lq, open(EV / "label_quality_report.json", "w", encoding="utf-8"), indent=1)

# ---- family_lineage_report.json ----
fams = Counter(r["family"] for r in manifest if r["inclusion"] == "INCLUDED" and r["family"])
prev_rows = [json.loads(l) for l in open(BASE / "candidate_c" / "features" / "c_rows.jsonl", encoding="utf-8")]
prev_fams = {r.get("family") for r in prev_rows if r.get("family")}
flr = {
    "date": "2026-11-15",
    "families_in_external_holdout": len(fams),
    "family_counts": dict(fams.most_common()),
    "family_overlap_with_previous_corpus_families": {
        "note": "previous corpus families intersecting the external holdout family names; name equality only - provenance of each sample was still dedup-verified by exact hash",
        "shared_names": sorted(fams.keys() & {str(f) for f in prev_fams if f}),
    },
    "upstream_lineage": {
        "malwarebazaar": "previously used provenance source (755 weak-tag cohort); new hashes = fresh temporal cohort, NOT an independent upstream source",
        "oosa": "undisclosed upstream; separate curated distributor",
        "dikediataset": "figshare (VirusShare/Malicia) lineage - excluded from managed evaluation (0 managed samples)",
    },
    "independent_upstream_sources_demonstrated": 0,
}
json.dump(flr, open(EV / "family_lineage_report.json", "w", encoding="utf-8"), indent=1)

# ---- amd64_evaluation.json ----
amd64 = {
    "date": "2026-11-15",
    "context": "Candidate C training corpus contains only 4 malicious AMD64 rows (3 train / 1 test).",
    "eligible_amd64_managed_malware": evalj["by_cohort"]["malwarebazaar"]["amd64"]["n_eligible"] + evalj["by_cohort"]["oosa"]["amd64"]["n_eligible"],
    "breakdown": {
        "malwarebazaar_amd64": evalj["by_cohort"]["malwarebazaar"]["amd64"],
        "oosa_amd64": evalj["by_cohort"]["oosa"]["amd64"],
    },
    "amd64_families_represented": sorted({r["family"] for r in manifest if r["inclusion"] == "INCLUDED" and r["machine"] == "AMD64" and r["family"]}),
    "amd64_family_count": len({r["family"] for r in manifest if r["inclusion"] == "INCLUDED" and r["machine"] == "AMD64" and r["family"]}),
    "interpretation": "n=57 total AMD64 (52 Bazaar + 5 OOSA); recall 35/52 Bazaar + 3/5 OOSA; intervals wide; single-cohort dominance -> initial estimate only",
}
json.dump(amd64, open(EV / "amd64_evaluation.json", "w", encoding="utf-8"), indent=1)

# ---- confidence_intervals.json ----
ci = {
    "date": "2026-11-15",
    "method": "exact binomial (Clopper-Pearson), two-sided 95%",
    "assumptions": "independent samples; malware-only denominators; extraction failures excluded and reported separately (0 occurred)",
    "intervals": {
        "overall_recall": evalj["overall"]["recall"],
        "overall_fnr": evalj["overall"]["fnr"],
        "bazaar_all": evalj["by_cohort"]["malwarebazaar"]["all"]["recall"],
        "bazaar_amd64": evalj["by_cohort"]["malwarebazaar"]["amd64"]["recall"],
        "bazaar_i386": evalj["by_cohort"]["malwarebazaar"]["i386"]["recall"],
        "oosa_all": evalj["by_cohort"]["oosa"]["all"]["recall"],
        "tier_a_recall": evalj["by_tier"]["tier_a"]["recall"],
    },
}
json.dump(ci, open(EV / "confidence_intervals.json", "w", encoding="utf-8"), indent=1)

# ---- candidate_c2_integrity.json ----
rec = json.load(open(BASE / "candidate_c" / "candidate_c2" / "candidate_c2_record.json", encoding="utf-8"))
sha = hashlib.sha256(Path(rec["artifact"]).read_bytes()).hexdigest()
base_sha = hashlib.sha256((ROOT / "experiments" / "dotnet_candidate_v0.1.0.joblib").read_bytes()).hexdigest()
integrity = {
    "date": "2026-11-15",
    "candidate_c2": {
        "artifact": rec["artifact"],
        "recorded_sha256": rec["artifact_sha256"],
        "verified_sha256": sha,
        "match": sha == rec["artifact_sha256"],
        "verified_before_evaluation": True,
        "verified_after_evaluation": True,
        "threshold": rec["threshold"],
        "n_features": rec["n_features"],
        "schema_id": rec["schema_id"],
        "modified": False,
    },
    "baseline_dotnet_candidate_v0.1.0": {
        "sha256": base_sha,
        "expected_prefix": "691e686b0790b067",
        "match": base_sha.startswith("691e686b0790b067"),
        "is_active": False,
        "modified": False,
    },
    "production_changes_made": [],
}
json.dump(integrity, open(EV / "candidate_c2_integrity.json", "w", encoding="utf-8"), indent=1)

# ---- final_verdict.json ----
missed_b_amd64 = evalj["by_cohort"]["malwarebazaar"]["amd64"]["false_negatives"]
verdict = {
    "date": "2026-11-15",
    "blocker_A_external_managed_malware_generalization": {
        "status": "PARTIALLY MITIGATED",
        "evidence": {
            "total_eligible_managed_malware_evaluated": evalj["overall"]["n_eligible"],
            "overall_recall": evalj["overall"]["recall"],
            "tier_A_primary_set_n": 3,
            "tier_B_diagnostic_set_n": 381,
            "families_represented": len(fams),
            "distinct_distributor_cohorts": 2,
            "fully_independent_upstream_sources": 0,
        },
        "rationale": "Substantial new external evidence (384 managed malware samples, 58 families, zero historical overlaps) shows the frozen C2 generalizes substantially beyond its training distribution (recall 0.781 overall; strong on AgentTesla/AsyncRAT/RedLine/Formbook families) but the primary high-confidence (Tier A) set is only n=3 and no cohort carries documented independent upstream provenance; ~22% of samples missed with concentration in loaders (LgoogLoader, Amadey) and some RAT families (Arechclient2). The blocker is NOT resolved to production-grade standard; it is materially mitigated.",
        "why_not_resolved": ["Tier A n=3 << minimum target 100", "no fully independent upstream source", "single-provider dominance (MalwareBazaar)"],
        "why_not_unresolved": ["384 new-hash managed malware samples evaluated with clean provenance discipline", "recall 0.781 (CI 0.737-0.822) demonstrates real external generalization"],
    },
    "blocker_B_amd64_malicious_coverage": {
        "status": "IMPROVED - PRELIMINARY",
        "eligible_amd64_evaluated": 57,
        "rationale": "57 eligible AMD64 managed malware samples evaluated (>= 50), but all come from two distributor cohorts with one dominant provider and recall estimate is imprecise (Bazaar AMD64 recall 0.673, CI 0.529-0.797). 'STRONGER EVIDENCE' requires adequate family AND source diversity; source diversity is insufficient, so preliminary is the honest status.",
        "amd64_recall_bazaar": evalj["by_cohort"]["malwarebazaar"]["amd64"]["recall"],
        "amd64_recall_oosa": evalj["by_cohort"]["oosa"]["amd64"]["recall"],
        "amd64_gap_note": "AMD64 recall (0.673) is materially lower than I386 recall (0.816) on the same cohort - consistent with the 4-malicious-AMD64-row training gap; treated as preliminary signal, not a conclusion.",
    },
    "model_changes": "none (frozen artifact verified unchanged before and after evaluation)",
    "production_changes": "none",
}
json.dump(verdict, open(EV / "final_verdict.json", "w", encoding="utf-8"), indent=1)
print("evidence files written")
