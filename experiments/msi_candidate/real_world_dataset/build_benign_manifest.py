"""Build the canonical benign MSI manifest from WinGet, structural, and signature evidence.

Only files that pass a structural MSI identity check are admitted as benign.
The production ``inspect_msi_file`` result is preferred.  When the production
50 MiB window cannot reach the directory, the dataset-only streaming CFB
verifier may confirm the same MSI identity; that method is recorded explicitly
and never changes the production analyzer.

Confidence is:
  high   - confirmed structure + verified Authenticode signer
  medium - confirmed structure, unsigned or signature not validated

Rejected files are written separately for audit.  Newly admitted records are
written to ``benign_manifest_expanded.jsonl``; ``merge_benign_manifest.py``
appends them to the canonical manifest without rewriting existing records.
"""
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent
WINGET = OUT / "winget_benign_msi.jsonl"
VALIDATION = OUT / "benign_msi_validation.jsonl"
STREAMING = OUT / "benign_streaming_validation.jsonl"
AUTHENTICODE = OUT / "benign_authenticode.json"
MANIFEST = OUT / "benign_manifest_expanded.jsonl"
REJECTED = OUT / "benign_rejected.jsonl"


def load_jsonl(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def main():
    winget = {r["sha256"].lower(): r for r in load_jsonl(WINGET) if r.get("sha256")}
    validation = {r["sha256"].lower(): r for r in load_jsonl(VALIDATION) if r.get("sha256")}
    streaming = {r["sha256"].lower(): r for r in load_jsonl(STREAMING) if r.get("sha256") and r.get("sha256_matches_record")}
    auth_raw = json.loads(AUTHENTICODE.read_text(encoding="utf-8-sig")) if AUTHENTICODE.exists() else []
    if isinstance(auth_raw, dict):
        auth_raw = [auth_raw]
    authenticode = {
        (r.get("sha256") or "").lower(): r for r in auth_raw if r.get("sha256")
    }

    manifest = []
    rejected = []

    for sha256, entry in sorted(winget.items()):
        record = validation.get(sha256)
        structure = (record or {}).get("structure") or {}
        production_confirmed = bool(structure.get("confirmed"))
        fallback = streaming.get(sha256) or {}
        fallback_confirmed = bool(fallback.get("confirmed"))
        confirmed = production_confirmed or fallback_confirmed
        validation_method = (
            "inspect_msi_file"
            if production_confirmed
            else ("streaming_cfb_directory_v1" if fallback_confirmed else None)
        )
        auth = authenticode.get(sha256, {})
        auth_status = (auth.get("status") or "NotCollected")
        signer = auth.get("signer_subject")
        local_path = entry.get("local_path")
        file_missing = not bool(local_path) or not Path(local_path).exists()
        path_hash_mismatch = False
        if not file_missing:
            digest = hashlib.sha256()
            with open(local_path, "rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(chunk)
            path_hash_mismatch = digest.hexdigest() != sha256

        if not confirmed:
            rejected.append({
                "sha256": sha256,
                "file_name": entry.get("file_name"),
                "source": entry.get("source"),
                "file_missing": file_missing,
                "path_hash_mismatch": path_hash_mismatch,
                "reason": (
                    "downloaded path now contains a different file (legacy filename collision); this record is not admitted"
                    if (file_missing or path_hash_mismatch)
                    else "neither production nor streaming structural validation confirmed a genuine MSI database"
                ),
                "structure": structure,
                "streaming": fallback or None,
            })
            continue

        confidence = "high" if auth_status == "Valid" else "medium"
        evidence = [
            "WinGet manifest InstallerType=msi",
            "SHA-256 verified against manifest InstallerSha256",
            (
                "inspect_msi_file confirmed MSI database"
                if production_confirmed
                else "dataset-only streaming CFB verifier confirmed MSI database beyond the production 50 MiB window"
            ),
            f"Authenticode: {auth_status}",
        ]
        if signer:
            evidence.append(f"signer: {signer}")

        stream_fields = {
            "validation_method": validation_method,
            "production_inspect_confirmed": production_confirmed,
        }
        if fallback_confirmed:
            stream_fields.update({
                "streaming_metadata_bytes_read": fallback.get("metadata_bytes_read"),
                "streaming_directory_sector_count": fallback.get("directory_sector_count"),
                "streaming_fat_sectors_read": fallback.get("fat_sectors_read"),
                "streaming_stream_count": fallback.get("stream_count"),
                "streaming_storage_count": fallback.get("storage_count"),
                "streaming_sector_size": fallback.get("sector_size"),
            })

        manifest.append({
            "sha256": sha256,
            "file_name": entry.get("file_name"),
            "file_size_bytes": entry.get("file_size_bytes"),
            "source": "winget",
            "collected_at": entry.get("collected_at"),
            "package_id": entry.get("package_id"),
            "package_version": entry.get("package_version"),
            "publisher": signer or entry.get("publisher") or None,
            "installer_url": entry.get("installer_url"),
            "manifest_path": entry.get("manifest_path"),
            "format": {
                "container": "OLE/CFB",
                "msi_confirmed": True,
                "validation_method": validation_method,
                "production_inspect_confirmed": production_confirmed,
                "inventory_readable": structure.get("inventory_readable") if production_confirmed else fallback.get("inventory_readable"),
                "recognized_tables": structure.get("recognized_tables") if production_confirmed else fallback.get("recognized_tables"),
                "stream_count": structure.get("stream_count") if production_confirmed else fallback.get("stream_count"),
                "structural_warnings": structure.get("structural_warnings") if production_confirmed else fallback.get("structural_warnings"),
                **stream_fields,
            },
            "validation": {
                "sha256_verified": entry.get("sha256") == entry.get("verified_sha256"),
                "authenticode_status": auth_status,
                "authenticode_thumbprint": auth.get("thumbprint"),
            },
            "label": "benign",
            "confidence": confidence,
            "family": None,
            "evidence": "; ".join(evidence),
            "local_path": entry.get("local_path"),
            "deduped": bool((record or {}).get("duplicate")),
        })

    with open(MANIFEST, "w", encoding="utf-8") as f:
        for record in manifest:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    with open(REJECTED, "w", encoding="utf-8") as f:
        for record in rejected:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    methods = Counter((r.get("format") or {}).get("validation_method") for r in manifest)
    print(f"Admitted benign: {len(manifest)}")
    print(f"Confidence: {dict(Counter(r['confidence'] for r in manifest))}")
    print(f"Validation methods: {dict(methods)}")
    print(f"Rejected: {len(rejected)}")
    print(f"Total bytes: {sum(r['file_size_bytes'] or 0 for r in manifest)}")
    print(f"Manifest: {MANIFEST}")


if __name__ == "__main__":
    main()
