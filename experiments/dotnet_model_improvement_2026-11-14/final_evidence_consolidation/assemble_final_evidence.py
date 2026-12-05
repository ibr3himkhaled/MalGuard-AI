"""Final evidence consolidation: assemble summary/status evidence files."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path("D:/MalGuard")
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
EV = BASE / "candidate_c_external_validation"
FIN = BASE / "final_evidence_consolidation"

evalj = json.load(open(EV / "external_detection_evaluation.json", encoding="utf-8"))
vera = json.load(open(FIN / "vera_metadata_corroboration.json", encoding="utf-8"))
bodmas = json.load(open(FIN / "bodmas_metadata_summary.json", encoding="utf-8"))

# ---- source_independence_summary.json ----
si = {
    "date": "2026-11-15",
    "definition": "independent upstream source = documented sample-level provenance traceable to a distinct original collection, not merely a different distributor",
    "cohorts": {
        "malwarebazaar_351": {
            "distributor": "abuse.ch MalwareBazaar (.NET tag, bounded get_file downloads)",
            "upstream": "MalwareBazaar contributors/reporters (multiple, per-sample reporters recorded)",
            "independence": "NOT fully independent - MalwareBazaar was the provenance source of the historical 755 weak-tag cohort; new hashes form a fresh temporal cohort only",
            "count": 351,
        },
        "oosa_33": {
            "distributor": "orderofsixangles.com curated managed-dotnet collection",
            "upstream": "UNDISCLOSED",
            "independence": "NOT established - distinct distributor but no documented upstream provenance",
            "count": 33,
        },
        "vera_metadata": {
            "distributor": "VERA (Purdue) - metadata-only corroboration this mission",
            "upstream": "multiple (MalwareBazaar, VX Underground, VirusShare, Malshare)",
            "independence": "NOT established - metadata match strengthens malicious labels but upstream lineage overlaps known collections; no sample-level provenance evidence for our hashes",
        },
        "bodmas": {
            "status": "metadata-only analysis this mission; binaries require email access request (NOT sent)",
            "potential": "curated family labels + timestamps + only 12 inventory overlaps among 134,435 hashes - the most credible path to a genuinely independent source",
            "independence": "pending binary access",
        },
    },
    "fully_independent_upstream_sources_established": 0,
    "tier_A_samples": 3,
    "conclusion": "Blocker A remains PARTIALLY MITIGATED; no metadata corroboration changes this",
}
json.dump(si, open(FIN / "source_independence_summary.json", "w", encoding="utf-8"), indent=1)

# ---- final_c2_evidence_summary.json ----
integ = json.load(open(EV / "candidate_c2_integrity.json", encoding="utf-8"))
c2 = {
    "date": "2026-11-15",
    "model": "candidate_c2_v0.1.0 (frozen, unregistered, inactive)",
    "authoritative_external_evaluation": {
        "source": "external_detection_evaluation.json (mission 2026-11-15, unchanged)",
        "evaluated_managed_malware": 384,
        "true_positives": 300,
        "false_negatives": 84,
        "recall": 0.781,
        "recall_ci95": [0.737, 0.822],
        "extraction_failures": 0,
        "inference_failures": 0,
        "abstentions": 0,
        "amd64_samples": 57,
        "amd64_recall": 0.673,
        "amd64_ci95": [0.529, 0.797],
        "cohort_split": {"malwarebazaar": 351, "oosa_managed_valid": 33},
        "tier_split": {"tier_A": 3, "tier_B": 381},
    },
    "integrity": integ,
    "label_corroboration_added_this_mission": {
        "vera_matches": vera["match_count"],
        "detail": vera["matches_with_c2_384"],
        "bodmas_matches": bodmas["c2_384_cross_reference"]["matches_in_metadata"],
        "effect_on_metrics": "none - corroboration evidence recorded separately; no prediction or metric changed",
    },
    "blockers": {
        "A_external_managed_malware_generalization": "PARTIALLY MITIGATED (unchanged)",
        "B_amd64_malicious_coverage": "IMPROVED - PRELIMINARY (unchanged)",
    },
}
json.dump(c2, open(FIN / "final_c2_evidence_summary.json", "w", encoding="utf-8"), indent=1)

# ---- final_project_status.json ----
st = {
    "date": "2026-11-15",
    "project": "MalGuard",
    "research_status": {
        "candidate_c_campaign": "complete (Candidates A/B/C, C1/C2)",
        "candidate_c2_pre_activation_review": "complete - CONDITIONAL GO (preserved)",
        "external_managed_malware_evaluation": "complete - 384 samples, recall 0.781 (CI 0.737-0.822)",
        "final_metadata_corroboration": "complete - VERA 1 match (Active, propagated label), BODMAS 0 matches",
        "independent_upstream_source": "not yet established; BODMAS binary access is the recommended next step (request NOT sent)",
    },
    "candidate_c2_deployment_state": {
        "registered": False,
        "active": False,
        "selectable_via_routing": False,
        "threshold": 0.05529586085077469,
        "feature_contract": "469 features (373 PE + 96 dotnet_metadata_v1)",
        "decision": "CONDITIONAL GO - remains research-grade until Blockers A/B close",
    },
    "blockers": {
        "A": "PARTIALLY MITIGATED",
        "B": "IMPROVED - PRELIMINARY",
    },
    "production_integrity_verified": True,
    "graduation_report": {
        "markdown": "docs/reports/MALGUARD_FINAL_GRADUATION_REPORT.md",
        "docx": r"I:\Graduation Project Report\MalGuard_Final_Report_Draft.docx",
        "template_modified": False,
    },
}
json.dump(st, open(FIN / "final_project_status.json", "w", encoding="utf-8"), indent=1)
print("saved source_independence_summary.json, final_c2_evidence_summary.json, final_project_status.json")
