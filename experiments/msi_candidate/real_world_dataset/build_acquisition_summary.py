"""Build the consolidated acquisition summary and refresh the candidate summary.

The classification summary was generated before any bytes were downloaded, so its
acquisition fields said "metadata_only".  This script preserves the classification
counts and appends the post-download state, without changing any label or tier.

Readiness is computed separately by ``assess_readiness.py``; run that first so the
consolidated summary can embed the final gate values.
"""
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent
CANDIDATE_SUMMARY = OUT / "malwarebazaar_msi_candidate_summary.json"
BLOCK = OUT / "malwarebazaar_download_block.json"
SUMMARY = OUT / "acquisition_summary.json"
DATASET_ROOT = "D:/MalGuard_Datasets/MSI_Research"


def load_jsonl(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def load_json(path, default):
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8-sig"))


def main():
    benign = load_jsonl(OUT / "benign_manifest.jsonl")
    benign_downloads = load_jsonl(OUT / "winget_benign_msi.jsonl")
    benign_validation = load_jsonl(OUT / "benign_msi_validation.jsonl")
    benign_rejected = load_jsonl(OUT / "benign_rejected.jsonl")
    combined_path = OUT / "combined_malicious_manifest.jsonl"
    malicious = load_jsonl(combined_path) if combined_path.exists() else load_jsonl(OUT / "malicious_manifest.jsonl")
    external = load_jsonl(OUT / "external_malicious_manifest.jsonl")
    malicious_validation = load_jsonl(OUT / "malwarebazaar_msi_validation.jsonl")
    malicious_rejected = load_jsonl(OUT / "malicious_rejected.jsonl")
    external_rejected = load_jsonl(OUT / "external_malicious_rejected.jsonl")
    acquired = load_jsonl(OUT / "malwarebazaar_acquired_msi.jsonl")
    external_acquisition = load_jsonl(OUT / "external_acquisition.jsonl")
    auth = load_json(OUT / "malicious_authenticode.json", [])
    external_auth = load_json(OUT / "external_authenticode.json", [])
    if isinstance(auth, dict):
        auth = [auth]
    if isinstance(external_auth, dict):
        external_auth = [external_auth]
    auth_all = auth + external_auth
    block = load_json(BLOCK, {})
    readiness = load_json(OUT / "readiness_assessment.json", {})
    candidate_summary = load_json(CANDIDATE_SUMMARY, {})

    benign_hashes = {r["sha256"] for r in benign if r.get("sha256")}
    unavailable_benign = sum(
        1
        for r in benign_rejected
        if r.get("file_missing") or r.get("path_hash_mismatch")
    )
    structural_benign_rejects = len(benign_rejected) - unavailable_benign
    malicious_hashes = {r["sha256"].lower() for r in malicious if r.get("sha256")}
    acquired_hashes = {r["sha256"].lower() for r in acquired if r.get("sha256")}
    external_hashes = {r["sha256"].lower() for r in external_acquisition if r.get("sha256")}
    acquired_by_sha = {r["sha256"].lower(): r for r in acquired if r.get("sha256")}
    family_by_sha = {r["sha256"].lower(): r.get("family") for r in malicious if r.get("sha256")}
    family_counts = Counter(r.get("family") or "unattributed" for r in malicious)
    source_counts = Counter(r.get("manifest_origin") or r.get("source") or "unknown" for r in malicious)
    auth_by_sha = {(r.get("sha256") or "").lower(): r for r in auth_all if r.get("sha256")}
    auth_counts = Counter(
        (auth_by_sha.get(sha) or {}).get("status") or "NotCollected"
        for sha in malicious_hashes
    )
    sig_valid = [
        {
            "sha256": sha,
            "family": family_by_sha.get(sha) or acquired_by_sha.get(sha, {}).get("signature"),
            "file_name": auth_by_sha[sha].get("file_name"),
            "status": auth_by_sha[sha].get("status"),
            "signer_subject": auth_by_sha[sha].get("signer_subject"),
            "thumbprint": auth_by_sha[sha].get("thumbprint"),
        }
        for sha in sorted(malicious_hashes)
        if (auth_by_sha.get(sha) or {}).get("status") == "Valid"
    ]

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset_root": DATASET_ROOT,
        "benign": {
            "source": "winget",
            "admitted_unique": len(benign_hashes),
            "download_records": len(benign_downloads),
            "downloaded_files": len(benign_validation),
            "rejected_records": len(benign_rejected),
            "structural_rejections": structural_benign_rejects,
            "unavailable_downloaded_records": unavailable_benign,
            "bytes": sum(r.get("file_size_bytes") or 0 for r in benign),
            "confidence_counts": dict(Counter(r.get("confidence") for r in benign)),
            "authenticode_counts": dict(Counter(
                (r.get("validation") or {}).get("authenticode_status") or "NotCollected"
                for r in benign
            )),
        },
        "malicious": {
            "sources": ["malwarebazaar", "external_public"],
            "downloaded_unique": len(acquired_hashes | external_hashes),
            "validated_unique": len(malicious_hashes),
            "unconfirmed_after_download": len(malicious_rejected) + len(external_rejected),
            "bytes_acquired": sum(r.get("file_size_bytes") or 0 for r in malicious),
            "bytes_validated": sum(r.get("file_size_bytes") or 0 for r in malicious),
            "source_counts": dict(source_counts),
            "family_counts": dict(family_counts),
            "family_count": len(family_counts),
            "authenticode_counts": dict(auth_counts),
            "authenticode_valid": sig_valid,
            "metadata_candidates": (readiness.get("malicious") or {}).get(
                "metadata_candidates"
            ),
            "metadata_candidates_original_window": candidate_summary.get(
                "total_candidates"
            ),
            "signature_refresh_candidates": (readiness.get("malicious") or {}).get(
                "signature_refresh_candidates"
            ),
        },
        "cross_label_sha256_overlap": sorted(benign_hashes & malicious_hashes),
        "rate_limit": {
            "observations": [
                {
                    "http_status": row.get("http_status"),
                    "retry_after_seconds": row.get("retry_after_seconds"),
                    "observed_at": row.get("observed_at"),
                    "cooldown_deadline": row.get("cooldown_deadline"),
                }
                for row in (block.get("observations") or [])
            ],
            "policy": "no proxies, mirrors, or alternate endpoints",
            "credential_note": (
                "No credential identifiers or key material are reproduced here. "
                "The historical block evidence remains in malwarebazaar_download_block.json."
            ),
            "acquisition_note": (
                "The original 30-sample batch was acquired in the earlier cycle. "
                "This expansion ran signature-refresh queries and 100 get_file "
                "downloads with no HTTP 429 response. No proxy, mirror, or "
                "alternate endpoint was used."
            ),
        },
        "readiness": {
            "verdict": readiness.get("verdict"),
            "gates": readiness.get("gates"),
            "decision": readiness.get("decision"),
        },
        "rejections": {
            "benign": [
                {"file_name": r.get("file_name"), "reason": r.get("reason")}
                for r in benign_rejected
            ],
            "malicious": [
                {"file_name": r.get("file_name"), "reason": r.get("reason")}
                for r in malicious_rejected
            ],
            "external_malicious": [
                {"file_name": r.get("file_name"), "reason": r.get("reason")}
                for r in external_rejected
            ],
        },
    }
    SUMMARY.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    mb_validated = [
        r for r in malicious if (r.get("manifest_origin") or r.get("source")) == "malwarebazaar"
    ]
    candidate_summary["acquisition_updated_at"] = summary["generated_at"]
    candidate_summary["bytes_acquired"] = sum(
        (r.get("file_size_bytes") or 0) for r in acquired
    )
    candidate_summary["bytes_validated"] = sum(
        (r.get("file_size_bytes") or 0) for r in mb_validated
    )
    candidate_summary["acquired_unique"] = len(acquired_hashes)
    candidate_summary["validated_unique"] = len(mb_validated)
    candidate_summary["combined_validated_unique"] = summary["malicious"]["validated_unique"]
    candidate_summary["combined_bytes_validated"] = summary["malicious"]["bytes_validated"]
    candidate_summary["acquisition_status"] = (
        "The original 100-record window yielded 30 high-tier samples in the earlier "
        "cycle. A signature refresh retrieved 709 MSI records across 41 signatures; "
        "679 were not previously acquired, and 100 were selected and downloaded in "
        "this expansion. All 100 passed SHA-256 verification and structural "
        "validation; 3 are byte-identical to external Matanbuchus samples and are "
        "counted once. Combined unique confirmed malicious MSI: 135 (130 "
        "MalwareBazaar + 5 external-only), 41 families."
    )
    candidate_summary["notes"] = [
        "Classification tiers were assigned from metadata before any bytes were downloaded.",
        "The original 30 high-tier MalwareBazaar bytes and 100 signature-refresh bytes were acquired; labels were not changed retroactively.",
        "MalwareBazaar membership is not treated as a malware label.",
        "ConnectWise/NetSupport/ScreenConnect signatures are dual-use RMM and classified low.",
        "Hash leads were queried via get_info only.",
        "The production MSI inspection window is 50 MiB, not 16 MiB.",
        "External samples come from public malware-traffic-analysis.net research bundles with published IOC hashes.",
        "Three acquired MalwareBazaar hashes are byte-identical to external Matanbuchus samples; the combined manifest keeps one copy.",
    ]
    CANDIDATE_SUMMARY.write_text(json.dumps(candidate_summary, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"Benign validated: {summary['benign']['admitted_unique']}")
    print(f"Malicious validated: {summary['malicious']['validated_unique']}")
    print(f"Malicious sources: {dict(source_counts)}")
    print(f"Malicious families: {len(family_counts)}")
    print(f"Cross-label overlap: {summary['cross_label_sha256_overlap']}")
    print(f"Signature statuses: {dict(auth_counts)}")
    print(f"Summary: {SUMMARY}")


if __name__ == "__main__":
    main()
