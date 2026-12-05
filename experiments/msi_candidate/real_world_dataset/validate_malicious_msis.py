"""Validate acquired MalwareBazaar MSI files with MalGuard's structural analyzer.

Admission uses the same strict MSI identity rule as benign files.  The primary
check is ``inspect_msi_file`` over its bounded 50 MiB window.  When that window
truncates before the FAT/directory (possible on large installers), a
dataset-only streaming CFB verifier reads just the header, required FAT sectors,
and directory sectors.  It never reads stream bodies, extracts cabinets, or
changes production behavior.

SHA-256 is recomputed from the stored bytes and must match both the manifest and
the file name.  Nothing here executes, installs, or uploads a sample.
"""
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

try:
    from .verify_large_msi import verify_large_msi
except ImportError:  # direct script execution
    from verify_large_msi import verify_large_msi

REPO = Path(__file__).resolve().parents[3]
BASE = Path("D:/MalGuard_Datasets/MSI_Research")
OUT_DIR = Path(__file__).resolve().parent
ACQUIRED = OUT_DIR / "malwarebazaar_acquired_msi.jsonl"
AUTHENTICODE = OUT_DIR / "malicious_authenticode.json"
VALIDATION = OUT_DIR / "malwarebazaar_msi_validation.jsonl"
MANIFEST = OUT_DIR / "malicious_manifest.jsonl"
REJECTED = OUT_DIR / "malicious_rejected.jsonl"
PER_FILE_TIMEOUT_SECONDS = 30

TIER_DIRS = [
    ("high", BASE / "malicious_high_confidence"),
    ("medium", BASE / "malicious_medium_confidence"),
    ("uncertain", BASE / "uncertain"),
]

CHILD = r"""
import json, sys
from pathlib import Path
sys.path.insert(0, r'{repo}')
from malguard.analyzers.msi.package import inspect_msi_file
p = Path(sys.argv[1])
s = inspect_msi_file(p)
print(json.dumps({{
    "inventory_readable": bool(s.inventory_readable),
    "confirmed": bool(s.confirmed),
    "summary_information_stream": getattr(s, "summary_information_stream", None),
    "system_stream_names": list(getattr(s, "system_stream_names", []) or []),
    "recognized_tables": list(getattr(s, "recognized_tables", []) or []),
    "mangled_string_pool_present": bool(getattr(s, "mangled_string_pool_present", False)),
    "mangled_table_streams_present": bool(getattr(s, "mangled_table_streams_present", False)),
    "stream_count": getattr(s, "stream_count", None),
    "file_size": getattr(s, "file_size", None),
    "window_truncated": bool(getattr(s, "window_truncated", False)),
    "structural_warnings": list(getattr(s, "structural_warnings", []) or []),
}}))
""".format(repo=str(REPO).replace("\\", "\\\\"))


def safe_print(message):
    sys.stdout.buffer.write(str(message).encode("utf-8", errors="replace") + b"\n")
    sys.stdout.buffer.flush()


def load_jsonl(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def validate(path):
    try:
        proc = subprocess.run(
            [sys.executable, "-c", CHILD, str(path)],
            capture_output=True,
            timeout=PER_FILE_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "confirmed": False, "inventory_readable": False}
    if proc.returncode != 0:
        return {
            "status": "error",
            "confirmed": False,
            "inventory_readable": False,
            "error": proc.stderr.decode("utf-8", errors="replace")[-800:],
        }
    try:
        result = json.loads(proc.stdout.decode("utf-8", errors="replace").strip().splitlines()[-1])
    except Exception as exc:  # noqa: BLE001
        return {"status": "parse_error", "confirmed": False, "inventory_readable": False, "error": str(exc)}
    result["production_inspect_confirmed"] = bool(result.get("confirmed"))
    result["validation_method"] = "inspect_msi_file"
    if not result.get("confirmed"):
        streaming = verify_large_msi(path)
        result["streaming_verification"] = streaming
        if streaming.get("confirmed"):
            result["confirmed"] = True
            result["inventory_readable"] = True
            result["status"] = "confirmed_msi_streaming"
            result["validation_method"] = "streaming_cfb_directory_v1"
            for key in (
                "stream_count",
                "storage_count",
                "summary_information_stream",
                "system_stream_names",
                "recognized_tables",
                "mangled_string_pool_present",
                "mangled_table_streams_present",
                "duplicate_stream_names",
                "metadata_bytes_read",
                "directory_sector_count",
                "fat_sectors_read",
            ):
                if streaming.get(key) is not None:
                    result[key] = streaming[key]
            result["structural_warnings"] = (
                streaming.get("structural_warnings")
                or result.get("structural_warnings")
            )
            return result
    result["status"] = "confirmed_msi" if result.get("confirmed") else "not_confirmed_msi"
    return result


def main():
    meta = {r["sha256"].lower(): r for r in load_jsonl(ACQUIRED) if r.get("sha256")}
    auth_raw = json.loads(AUTHENTICODE.read_text(encoding="utf-8-sig")) if AUTHENTICODE.exists() else []
    if isinstance(auth_raw, dict):
        auth_raw = [auth_raw]
    authenticode = {(r.get("sha256") or "").lower(): r for r in auth_raw if r.get("sha256")}

    records = []
    manifest = []
    rejected = []
    seen = set()

    for tier, directory in TIER_DIRS:
        if not directory.exists():
            continue
        files = sorted(directory.glob("*.msi"))
        safe_print(f"Scanning {len(files)} files in {directory}")
        for index, path in enumerate(files, 1):
            try:
                digest = sha256_file(path)
            except OSError as exc:
                safe_print(f"[{index}/{len(files)}] {path.name}: unreadable ({exc})")
                continue

            result = validate(path)
            entry = meta.get(digest, {})
            auth = authenticode.get(digest, {})
            duplicate_of = digest if digest in seen else None
            seen.add(digest)

            record = {
                "sha256": digest,
                "expected_sha256": entry.get("sha256"),
                "sha256_matches_manifest": (entry.get("sha256") or "").lower() == digest,
                "sha256_matches_file_name": path.stem.lower() == digest,
                "file_name": entry.get("file_name") or path.name,
                "file_size_bytes": path.stat().st_size,
                "local_path": str(path),
                "tier": tier,
                "signature": entry.get("signature"),
                "tags": entry.get("tags"),
                "structure": result,
                "authenticode_status": auth.get("status"),
                "authenticode_signer": auth.get("signer_subject"),
                "duplicate": duplicate_of is not None,
                "validated_at": datetime.now(timezone.utc).isoformat(),
            }
            records.append(record)

            confirmed = bool(result.get("confirmed"))
            sha_ok = record["sha256_matches_manifest"] and record["sha256_matches_file_name"]
            if confirmed and sha_ok and duplicate_of is None:
                method = result.get("validation_method") or "inspect_msi_file"
                evidence = [
                    "MalwareBazaar get_file (AES-128 ZIP, password infected)",
                    "SHA-256 verified on extracted MSI bytes",
                    (
                        "inspect_msi_file confirmed MSI database"
                        if method == "inspect_msi_file"
                        else "streaming CFB directory verifier confirmed MSI database "
                        "(production window truncated before FAT/directory)"
                    ),
                    f"abuse.ch signature: {entry.get('signature') or 'none'}",
                ]
                if auth.get("status"):
                    evidence.append(f"Authenticode: {auth.get('status')}")
                manifest.append({
                    "sha256": digest,
                    "file_name": record["file_name"],
                    "file_size_bytes": record["file_size_bytes"],
                    "source": "malwarebazaar",
                    "collected_at": entry.get("collected_at"),
                    "family": entry.get("signature"),
                    "tags": entry.get("tags"),
                    "installer_url": None,
                    "format": {
                        "container": "OLE/CFB",
                        "msi_confirmed": True,
                        "validation_method": method,
                        "production_inspect_confirmed": result.get("production_inspect_confirmed"),
                        "inventory_readable": result.get("inventory_readable"),
                        "recognized_tables": result.get("recognized_tables"),
                        "stream_count": result.get("stream_count"),
                        "structural_warnings": result.get("structural_warnings"),
                    },
                    "validation": {
                        "sha256_verified": sha_ok,
                        "authenticode_status": auth.get("status") or "NotCollected",
                        "authenticode_thumbprint": auth.get("thumbprint"),
                    },
                    "label": "malicious",
                    "confidence": tier,
                    "evidence": "; ".join(evidence),
                    "local_path": record["local_path"],
                    "note": "Static validation only; never installed, executed, or uploaded",
                })
            else:
                reasons = []
                if not confirmed:
                    reasons.append("structural verification did not confirm a genuine MSI database")
                    if result.get("window_truncated"):
                        reasons.append("file exceeds the production analyzer's 50 MiB inspection window")
                if not sha_ok:
                    reasons.append("SHA-256 mismatch against manifest or file name")
                if duplicate_of is not None:
                    reasons.append("duplicate byte stream")
                rejected.append({
                    "sha256": digest,
                    "file_name": record["file_name"],
                    "tier": tier,
                    "signature": record["signature"],
                    "reason": "; ".join(reasons) or "not admitted",
                    "structure": result,
                })

            safe_print(
                f"[{index}/{len(files)}] {record['file_name'][:44]:44} "
                f"tier={tier:8} status={result.get('status')} dup={record['duplicate']} "
                f"window_truncated={bool(result.get('window_truncated'))}"
            )

    with open(VALIDATION, "w", encoding="utf-8") as f:
        for record in records:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    with open(MANIFEST, "w", encoding="utf-8") as f:
        for record in manifest:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
    with open(REJECTED, "w", encoding="utf-8") as f:
        for record in rejected:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    families = sorted({r["family"] for r in manifest if r.get("family")})
    safe_print("")
    safe_print(f"Files scanned: {len(records)}")
    safe_print(f"Unique confirmed malicious MSI: {len(manifest)}")
    safe_print(f"Families in confirmed bytes: {len(families)} ({', '.join(families)})")
    safe_print(f"Confirmed bytes: {sum(r['file_size_bytes'] for r in manifest)}")
    safe_print(f"Rejected/unconfirmed: {len(rejected)}")
    safe_print(f"Validation: {VALIDATION}")
    safe_print(f"Manifest: {MANIFEST}")


if __name__ == "__main__":
    main()
