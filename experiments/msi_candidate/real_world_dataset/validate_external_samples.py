"""Validate externally acquired public MSI samples with MalGuard's analyzer.

Only hash-verified files from ``external_acquisition.jsonl`` are inspected.
Every admitted record keeps its public source, corroborating evidence, family,
and original filename.  No sample is executed, installed, or uploaded.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from malguard.analyzers.msi.package import inspect_msi_file

OUT = Path(__file__).resolve().parent
ACQUISITION = OUT / "external_acquisition.jsonl"
AUTHENTICODE = OUT / "external_authenticode.json"
MANIFEST = OUT / "external_malicious_manifest.jsonl"
VALIDATION = OUT / "external_malicious_validation.jsonl"
REJECTED = OUT / "external_malicious_rejected.jsonl"


def load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    acquisitions = load_jsonl(ACQUISITION)
    auth_raw = (
        json.loads(AUTHENTICODE.read_text(encoding="utf-8-sig"))
        if AUTHENTICODE.exists()
        else []
    )
    if isinstance(auth_raw, dict):
        auth_raw = [auth_raw]
    auth = {(r.get("sha256") or "").lower(): r for r in auth_raw if r.get("sha256")}

    manifest = []
    validation = []
    rejected = []
    for row in acquisitions:
        path = Path(row["local_path"])
        digest = sha256_file(path) if path.exists() else None
        sha_ok = digest == row["sha256"].lower()
        summary = inspect_msi_file(path) if path.exists() else None
        structure = {
            "inventory_readable": bool(summary.inventory_readable) if summary else False,
            "confirmed": bool(summary.confirmed) if summary else False,
            "summary_information_stream": bool(summary.summary_information_stream) if summary else False,
            "system_stream_names": list(summary.system_stream_names) if summary else [],
            "recognized_tables": list(summary.recognized_tables) if summary else [],
            "mangled_string_pool_present": bool(summary.mangled_string_pool_present) if summary else False,
            "mangled_table_streams_present": bool(summary.mangled_table_streams_present) if summary else False,
            "stream_count": summary.stream_count if summary else None,
            "storage_count": summary.storage_count if summary else None,
            "file_size": summary.file_size if summary else None,
            "window_truncated": bool(summary.window_truncated) if summary else False,
            "structural_warnings": list(summary.structural_warnings) if summary else [],
            "package_properties": dict(summary.package_properties) if summary else {},
            "package_properties_status": summary.package_properties_status if summary else None,
            "media_status": summary.media_inventory.get("status") if summary else None,
        }
        auth_row = auth.get((digest or "").lower()) or auth.get(row["sha256"].lower(), {})
        record = {
            **row,
            "sha256": digest or row["sha256"],
            "expected_sha256": row["sha256"],
            "sha256_matches_acquisition": sha_ok,
            "file_size_bytes": path.stat().st_size if path.exists() else row.get("file_size_bytes"),
            "structure": structure,
            "authenticode_status": auth_row.get("status") or "NotCollected",
            "authenticode_signer": auth_row.get("signer_subject"),
            "validated_at": datetime.now(timezone.utc).isoformat(),
        }
        validation.append(record)
        if not (sha_ok and structure["confirmed"]):
            rejected.append(
                {
                    "sha256": digest or row["sha256"],
                    "file_name": row["file_name"],
                    "family": row["family"],
                    "reason": (
                        "SHA-256 mismatch"
                        if not sha_ok
                        else "inspect_msi_file did not confirm a genuine MSI database"
                    ),
                    "structure": structure,
                }
            )
            continue
        manifest.append(
            {
                "sha256": digest,
                "file_name": row["file_name"],
                "file_size_bytes": record["file_size_bytes"],
                "source": row["source"],
                "source_url": row["source_url"],
                "source_page": row["source_page"],
                "corroborating_source": row.get("corroborating_source"),
                "archive_sha256": row.get("archive_sha256"),
                "archive_member": row.get("archive_member"),
                "collected_at": row.get("collected_at"),
                "family": row["family"],
                "additional_families": row.get("additional_families") or [],
                "campaign": row.get("campaign"),
                "installer_url": row["source_url"],
                "format": {
                    "container": "OLE/CFB",
                    "msi_confirmed": True,
                    "validation_method": "inspect_msi_file",
                    "inventory_readable": structure["inventory_readable"],
                    "recognized_tables": structure["recognized_tables"],
                    "stream_count": structure["stream_count"],
                    "structural_warnings": structure["structural_warnings"],
                },
                "package_properties": structure["package_properties"],
                "validation": {
                    "sha256_verified": sha_ok,
                    "published_hash_verified": row.get("sha256_verified", False),
                    "authenticode_status": record["authenticode_status"],
                },
                "label": "malicious",
                "confidence": "high",
                "evidence": (
                    row["evidence"]
                    + "; extracted MSI hash verified; inspect_msi_file confirmed "
                    "a genuine MSI database"
                ),
                "local_path": str(path),
                "note": "Static validation only; never installed, executed, or uploaded",
            }
        )

    with open(MANIFEST, "w", encoding="utf-8") as handle:
        for record in manifest:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    with open(VALIDATION, "w", encoding="utf-8") as handle:
        for record in validation:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    with open(REJECTED, "w", encoding="utf-8") as handle:
        for record in rejected:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    print(
        json.dumps(
            {
                "acquired": len(acquisitions),
                "confirmed": len(manifest),
                "rejected": len(rejected),
                "families": dict(Counter(r["family"] for r in manifest)),
                "bytes": sum(r["file_size_bytes"] for r in manifest),
                "authenticode": dict(Counter(r["validation"]["authenticode_status"] for r in manifest)),
                "manifest": str(MANIFEST),
            },
            indent=2,
        )
    )
    return 0 if len(manifest) == len(acquisitions) else 1


if __name__ == "__main__":
    raise SystemExit(main())
