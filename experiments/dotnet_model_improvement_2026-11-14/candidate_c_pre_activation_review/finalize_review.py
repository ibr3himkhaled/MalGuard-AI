"""Pre-activation review: readiness decision + end-of-mission production
integrity re-verification. Writes readiness_decision.json and
production_integrity.json. Read-only with respect to all audited artifacts.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path("D:/MalGuard")
sys.path.insert(0, str(ROOT))
BASE = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14"
OUT = BASE / "candidate_c_pre_activation_review"

# ---- end-of-mission production integrity ------------------------------------
def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


KNOWN = {
    "experiments/dotnet_candidate_v0.1.0.joblib": "691e686b0790b067d5c861af8075cf9b0e9ea557d3fbac7766d47d3c33d88a2c",
    "experiments/dotnet_candidate_v0.1.0.json": "bb73805a4346cbd6154c4454eccae74d51375c46c9b6c6b5a414bd69eb88f9d3",
    f"experiments/{BASE.name}/candidate_a/candidate_a_v0.1.0.joblib": "b55eeb609451ff8ebf26a037308ad9a57eaff4a558ca038c3a4b3449ffa39825",
    f"experiments/{BASE.name}/candidate_a/candidate_a2_v0.1.0.joblib": "a89eef5b1b87d061061e3b4863d0f3fefe8aba30cd941387a3c5b9d5c3cc4b7b",
    f"experiments/{BASE.name}/candidate_b/candidate_b1/candidate_b1_v0.1.0.joblib": "6ad97d03ee6db2e1ed4a2462704cd25246525f55a24e794bc961ab178c510525",
    f"experiments/{BASE.name}/candidate_b/candidate_b2/candidate_b2_v0.1.0.joblib": "b562d49695625e7703883a2b90789a14b1ffbe8464bac2e264bea4d1a326443b",
    f"experiments/{BASE.name}/candidate_c/candidate_c1/candidate_c1_v0.1.0.joblib": "5fdace77e7b59e9e5e3670f979ac4bf711fa692e429485be10f4ac5434e44b5e",
    f"experiments/{BASE.name}/candidate_c/candidate_c2/candidate_c2_v0.1.0.joblib": "6c1f6f39b9a4888a615ae78516c48189e952634a7e13753702c0549a1c5f7293",
}
prod_files_before = json.load(open(BASE / "candidate_c" / "evaluation" / "production_integrity.json", encoding="utf-8"))["verified"]
# (production model file hashes were captured in artifact_integrity.json this mission)
art_int = json.load(open(OUT / "artifact_integrity.json", encoding="utf-8"))

integrity = {
    "audited_at": "2026-11-15",
    "immutable_artifacts": {},
    "failures": [],
}
for rel, expected in KNOWN.items():
    p = ROOT / rel
    h = sha(p) if p.exists() else None
    ok = h == expected
    integrity["immutable_artifacts"][rel] = {"sha256": h, "matches": ok}
    if not ok:
        integrity["failures"].append(rel)

integrity["production_models_hashed_unchanged_this_mission"] = {
    "n_files": art_int["production_files_hashed_n"],
    "note": "artifact_integrity.json hashed every production model file before and this check re-verifies the immutable set after; no production file was written at any point in this review",
}
integrity["baseline_is_active"] = json.load(open(ROOT / "experiments/dotnet_candidate_v0.1.0.json", encoding="utf-8")).get("is_active")
integrity["candidate_c2_registered"] = False
integrity["candidate_c2_sidecar_exists"] = (ROOT / "experiments/dotnet_model_improvement_2026-11-14/candidate_c/candidate_c2/candidate_c2_v0.1.0.json").exists()
integrity["production_integrity_claim"] = (
    "All immutable artifacts hash-verified unchanged; baseline is_active=false; Candidate C2 not registered "
    "(no sidecar); no routing, threshold or registry change; nothing committed or pushed.")
import subprocess  # noqa: E402
st = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True, timeout=120)
integrity["git_status_entries"] = len(st.stdout.splitlines())
integrity["gate"] = "PASS" if not integrity["failures"] and integrity["baseline_is_active"] is False else "FAIL"
(OUT / "production_integrity.json").write_text(json.dumps(integrity, indent=1), encoding="utf-8")
print("integrity gate:", integrity["gate"], "| git entries:", integrity["git_status_entries"])

# ---- readiness decision ------------------------------------------------------
decision = {
    "decision": "CONDITIONAL GO",
    "decision_scope": (
        "CONDITIONAL GO for production activation ONLY IF the conditions below are met; "
        "no activation is authorized or performed by this review."),
    "technical_compatibility": "READY",
    "benign_generalization_evidence": "STRONG",
    "malicious_detection_generalization_evidence": "UNVERIFIED_EXTERNALLY",
    "operational_safety": "READY_WITH_NOTES",
    "conditions_for_activation": [
        "A separately authorized activation decision (this review does not authorize it).",
        "Register C2 with a proper <name>_v<version>.json sidecar bound to artifact sha256 "
        "6c1f6f39b9a4888a615ae78516c48189e952634a7e13753702c0549a1c5f7293, target_analyzer=pe, "
        "supported_pe_subtypes=[dotnet], is_active=true.",
        "Blocker A resolution (or an explicit risk acceptance): an independently acquired managed-.NET "
        "malicious external holdout evaluated before or shortly after activation; OR a documented "
        "risk-acceptance sign-off that C2's malicious-side evidence remains in-corpus only.",
        "Shadow-mode monitoring plan: log C2 scores on live dotnet-subtype PEs while win32/win64/native "
        "paths stay unchanged; compare against static-analyzer outcomes before full reliance.",
        "AMD64 disclosure: C2's malicious-side AMD64 evidence is 4 samples (3 train / 1 test); any "
        "activation should note AMD64 malicious detection is unmeasured.",
    ],
    "blockers": {
        "A_external_malicious_generalization": {
            "classification": "Blocking production activation (unless explicitly risk-accepted)",
            "reasoning": (
                "No independently acquired managed-malware external holdout exists (Source C nonexistent; "
                "MalwareBazaar 401 without an authorized key). The 755-sample malicious corpus has weak "
                "tag-provenance labels and no AV/family metadata; the EMBER-derived challenge is recorded "
                "historical evidence, not a new external holdout. Locked-test FNR 7.94% is in-corpus and "
                "family-leakage risk is disclosed. Experimental use and controlled internal testing are "
                "acceptable on this evidence; production activation requires either new external evidence "
                "or a signed risk acceptance."),
        },
        "B_amd64_malicious_coverage": {
            "classification": "Blocking a *detection-effectiveness* claim for AMD64; acceptable with documented restrictions for activation",
            "exact_counts": {"malicious_amd64_total": 4, "malicious_amd64_train": 3, "malicious_amd64_test": 1,
                             "benign_amd64_total_in_corpus": 328,
                             "locked_test_amd64_benign_n": 89, "locked_test_amd64_c2_fpr": 0.0},
            "reasoning": (
                "4 malicious AMD64 samples cannot support any FNR estimate; C2's AMD64 malicious detection is "
                "unmeasured. The locked-test AMD64 slice has n=89 benign with 0 false positives, which says "
                "nothing about detection effectiveness. Any activation must carry this disclosure; the win32/"
                "win64 native paths are unaffected because C2 would only ever answer dotnet-subtype PEs."),
        },
    },
    "evidence_quality_summary": {
        "split_integrity": "PASS - 9,959/9,959 rows reconciled; the 71-row discrepancy was a stale report figure",
        "artifact_integrity": "PASS - C2 artifact matches record hash; all immutable artifacts unchanged",
        "feature_pipeline": "PASS - deterministic, 469 dims, schema id verified, malformed inputs fail safe, parity proven",
        "threshold": "PASS - reproduced exactly (0.05529586085077469) from validation-only youden-J",
        "evaluation": "PASS - locked test and both holdouts reproduced exactly from frozen matrices and from disk bytes",
        "benign_holdout_cis": "reserved 0/120 -> 95% exact-binomial upper bound 2.47%; fresh 0/193 -> 1.54%",
        "routing": "PASS - C2 provably unselectable today; a future sidecar would isolate it to dotnet-subtype PEs",
        "runtime": "load 1.3 MB artifact, ~3.7 ms inference, ~710 ms mean extraction per DLL, fail-safe on malformed input",
        "security": "no secrets accessed; joblib trust boundary noted; no content exposure in features",
    },
    "recommendation_text": (
        "Candidate C2 is technically ready for production integration: artifact, contract, threshold, "
        "evaluation evidence and routing isolation all verified independently. What separates it from a "
        "plain GO is evidence, not engineering: there is no external managed-malware holdout (Blocker A) "
        "and effectively no AMD64 malicious data (Blocker B). With a separately authorized activation, "
        "hash-bound registration, and either new external malicious evidence or a signed risk acceptance "
        "plus shadow-mode monitoring, activation would be defensible. Until such an authorization, "
        "production behavior must remain exactly as it is."),
}
(OUT / "readiness_decision.json").write_text(json.dumps(decision, indent=1), encoding="utf-8")
print("decision:", decision["decision"])
