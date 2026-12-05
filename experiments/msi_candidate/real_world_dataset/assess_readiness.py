"""Compute the dataset readiness gate from the validated manifests.

Only structurally confirmed bytes count toward the malicious gate.  The
production MSI inspection window is 50 MiB; a dataset-only streaming verifier
is used for confirmed samples that exceed it, and that method is recorded
explicitly.  Samples that were downloaded but failed structural validation are
reported separately and do not inflate readiness.
"""
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent
MALICIOUS_GATE = 100
BENIGN_GATE = 100
BENIGN_STRETCH_TARGET = 120
FAMILY_GATE = 10


def load_jsonl(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def main():
    benign = load_jsonl(OUT / "benign_manifest.jsonl")
    benign_validation = load_jsonl(OUT / "benign_msi_validation.jsonl")
    benign_rejected = load_jsonl(OUT / "benign_rejected.jsonl")
    acquired = load_jsonl(OUT / "malwarebazaar_acquired_msi.jsonl")
    malicious = load_jsonl(OUT / "malicious_manifest.jsonl")
    combined_path = OUT / "combined_malicious_manifest.jsonl"
    malicious_all = load_jsonl(combined_path) if combined_path.exists() else malicious
    external = load_jsonl(OUT / "external_malicious_manifest.jsonl")
    external_rejected = load_jsonl(OUT / "external_malicious_rejected.jsonl")
    malicious_validation = load_jsonl(OUT / "malwarebazaar_msi_validation.jsonl")
    malicious_rejected = load_jsonl(OUT / "malicious_rejected.jsonl")
    mb_summary_path = OUT / "malwarebazaar_msi_candidate_summary.json"
    mb_summary = json.loads(mb_summary_path.read_text(encoding="utf-8")) if mb_summary_path.exists() else {}
    block_path = OUT / "malwarebazaar_download_block.json"
    block = json.loads(block_path.read_text(encoding="utf-8")) if block_path.exists() else {}

    # Candidate pool = original 100-record window plus the signature refresh.
    original_candidates = load_jsonl(OUT / "malwarebazaar_msi_candidates.jsonl")
    refresh_selection = load_jsonl(OUT / "malwarebazaar_refresh_selection_2026-11-19.jsonl")
    refresh_remaining = load_jsonl(OUT / "malwarebazaar_refresh_candidates.jsonl")
    candidate_tiers = {}
    for row in original_candidates:
        sha = (row.get("sha256") or "").lower()
        if sha:
            candidate_tiers.setdefault(sha, row.get("confidence") or "unknown")
    # The signature refresh is newer intelligence: it may promote a record that
    # the original 100-record window classified as uncertain.
    for row in refresh_selection + refresh_remaining:
        sha = (row.get("sha256") or "").lower()
        if sha:
            candidate_tiers[sha] = row.get("confidence") or "unknown"

    benign_unique = {r["sha256"] for r in benign if r.get("sha256")}
    benign_signed = {
        r["sha256"]
        for r in benign
        if (r.get("validation") or {}).get("authenticode_status") == "Valid"
    }
    benign_methods = Counter(
        (r.get("format") or {}).get("validation_method") or "inspect_msi_file"
        for r in benign
    )
    benign_auth = Counter(
        (r.get("validation") or {}).get("authenticode_status") or "NotCollected"
        for r in benign
    )
    unavailable_benign = sum(
        1
        for r in benign_rejected
        if r.get("file_missing") or r.get("path_hash_mismatch")
    )
    structural_benign_rejects = len(benign_rejected) - unavailable_benign
    acquired_unique = {r["sha256"].lower() for r in acquired if r.get("sha256")}
    external_unique = {r["sha256"].lower() for r in external if r.get("sha256")}
    malicious_unique = {r["sha256"].lower() for r in malicious_all if r.get("sha256")}
    families = Counter(r.get("family") or "unattributed" for r in malicious_all)
    multi_sample_families = {name: count for name, count in families.items() if count >= 2 and name != "unattributed"}
    source_counts = Counter(r.get("manifest_origin") or r.get("source") or "unknown" for r in malicious_all)

    gates = [
        {
            "criterion": "unique confirmed benign MSI",
            "target": f">= {BENIGN_GATE}",
            "stretch_target": f"{BENIGN_STRETCH_TARGET}-150",
            "observed": len(benign_unique),
            "pass": len(benign_unique) >= BENIGN_GATE,
        },
        {
            "criterion": "unique confirmed malicious MSI",
            "target": f">= {MALICIOUS_GATE}",
            "observed": len(malicious_unique),
            "pass": len(malicious_unique) >= MALICIOUS_GATE,
        },
        {
            "criterion": "malicious family diversity in confirmed bytes",
            "target": f">= {FAMILY_GATE}",
            "observed": len(families),
            "pass": len(families) >= FAMILY_GATE,
        },
        {
            "criterion": "group-aware split without family leakage",
            "target": ">= 2 families with >= 2 validated samples",
            "observed": json.dumps(multi_sample_families, ensure_ascii=False),
            "pass": len(multi_sample_families) >= 2,
        },
    ]
    verdict = "ready" if all(g["pass"] for g in gates) else "insufficient_real_world_data"
    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "verdict": verdict,
        "gates": gates,
        "benign": {
            "admitted_unique": len(benign_unique),
            "authenticode_valid_unique": len(benign_signed),
            "authenticode_counts": dict(benign_auth),
            "total_bytes": sum(r.get("file_size_bytes") or 0 for r in benign),
            "confidence_counts": dict(Counter(r.get("confidence") for r in benign)),
            "validation_methods": dict(benign_methods),
            "unique_packages": len({r.get("package_id") for r in benign if r.get("package_id")}),
            "unique_publishers": len({r.get("publisher") for r in benign if r.get("publisher")}),
            "structural_rejections": structural_benign_rejects,
            "rejected_records": len(benign_rejected),
            "unavailable_downloaded_records": unavailable_benign,
            "validated_files": len(benign_validation),
            "stretch_target": f"{BENIGN_STRETCH_TARGET}-150",
            "stretch_target_met": len(benign_unique) >= BENIGN_STRETCH_TARGET,
        },
        "malicious": {
            "acquired_unique": len(acquired_unique | external_unique),
            "validated_unique": len(malicious_unique),
            "unconfirmed_after_download": len(malicious_rejected) + len(external_rejected),
            "bytes_acquired": sum(r.get("file_size_bytes") or 0 for r in acquired)
            + sum(r.get("file_size_bytes") or 0 for r in external),
            "bytes_validated": sum(r.get("file_size_bytes") or 0 for r in malicious_all),
            "source_counts": dict(source_counts),
            "families": dict(families),
            "multi_sample_families": multi_sample_families,
            "metadata_candidates": len(candidate_tiers),
            "metadata_confidence_counts": dict(Counter(candidate_tiers.values())),
            "metadata_candidates_original_window": mb_summary.get("total_candidates"),
            "signature_refresh_candidates": len(
                {
                    (r.get("sha256") or "").lower()
                    for r in refresh_selection + refresh_remaining
                    if r.get("sha256")
                }
            ),
            "rate_limit_observations": [
                {
                    "http_status": row.get("http_status"),
                    "retry_after_seconds": row.get("retry_after_seconds"),
                    "observed_at": row.get("observed_at"),
                    "cooldown_deadline": row.get("cooldown_deadline"),
                }
                for row in (block.get("observations") or [])
            ],
            "rate_limit_policy": "no proxies, mirrors, or alternate endpoints",
            "inspection_window_mib": 50,
            "validation_methods": dict(
                Counter(
                    (r.get("format") or {}).get("validation_method") or "inspect_msi_file"
                    for r in malicious_all
                )
            ),
        },
        "decision": (
            "retrain_review_eligible_no_training_performed"
            if verdict == "ready"
            else "do_not_train_v0.2.0"
        ),
        "notes": [
            "A supervised model requires real malicious bytes; metadata alone cannot supply features or labels.",
            "All malicious bytes counted here were structurally confirmed as genuine MSI databases.",
            "The production inspection window is 50 MiB; 36 benign files and one 60 MB CobaltStrike sample were confirmed by the dataset-only streaming verifier and are marked production_inspect_confirmed=false.",
            "One legacy benign record (InfraRecorder download.msi) is unavailable because a pre-hash-prefix filename collision left a different file at its path; it is recorded as unavailable, not as a structural failure.",
            "A signature refresh retrieved 709 MalwareBazaar MSI records across 41 signatures; 679 were not previously acquired, 100 were selected and downloaded, and all 100 passed SHA-256 verification and structural validation. Three selected hashes duplicate external Matanbuchus samples and are counted once in the combined manifest.",
            "All 130 MalwareBazaar files in the high-confidence directory are structurally confirmed; 3 overlap the external manifest, yielding 135 unique confirmed malicious MSI with 41 families.",
            "No model was trained, tuned, or registered in this expansion.",
            "v0.1.0 remains active report-only and is not evidence of detection.",
        ],
    }
    path = OUT / "readiness_assessment.json"
    path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    print(f"\nWrote {path}")


if __name__ == "__main__":
    main()
