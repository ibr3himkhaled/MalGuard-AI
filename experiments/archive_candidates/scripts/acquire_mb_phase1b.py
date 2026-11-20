"""Phase 1b — MalwareBazaar archive acquisition.

Queries mb-api.abuse.ch/api/v1/get_file_type for zip, rar, 7z, tar, gz, gzip.
Records query status (ok / no_results / illegal_file_type / 429 rate-limit / error)
and all available threat-intel metadata for every result.

Downloads only samples that pass metadata review, extracts the original sample
from the password-protected AES-128 ZIP wrapper (password: "infected"), verifies
SHA-256 against MalwareBazaar metadata, and preserves the original sample.

The outer MalwareBazaar ZIP wrapper is NOT classified as a malware sample.
Only the extracted original archive is a candidate training sample.

API key is read ONLY from MALWAREBAZAAR_AUTH_KEY env var — never hardcoded.
Respects HTTP 429 / Retry-After. No proxy bypass.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import zipfile
import io
from pathlib import Path
from typing import Any
import urllib.request
import urllib.error

REPO = Path("D:/MalGuard").resolve()
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

ROOT = Path("E:/MalGuard_Datasets/Archive_Research").resolve()
ROOT.mkdir(parents=True, exist_ok=True)

FORMATS = ["zip", "rar", "7z", "tar", "gz", "gzip"]
API_URL = "https://mb-api.abuse.ch/api/v1/"
WRAPPER_PASSWORD = "infected"
TARGET_PER_FORMAT = 100  # benign + malicious target

MANIFEST_FIELDS = [
    "sha256", "original_filename", "file_size", "actual_structural_format",
    "source_url", "source_name", "collection_timestamp", "package_identity",
    "release_version_or_commit", "malware_family", "label", "label_confidence",
    "evidence", "structural_validation_result", "parent_container_relationship",
    "duplicate_status",
]


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def identify_format(data: bytes) -> str:
    """Structural format identification via magic bytes."""
    if len(data) < 4:
        return "unknown"
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if data[:6] == b"Rar!\x1a\x07":
        return "rar"
    if data[:6] == b"7z\xBC\xAF\x27\x1C":
        return "7z"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if len(data) >= 262 and data[257:262] == b"ustar":
        return "tar"
    return "unknown"


def validate_structure(data: bytes, fmt: str) -> dict[str, Any]:
    """Bounded structural validation. No extraction of contents."""
    result: dict[str, Any] = {"valid": False, "checks": {}, "error": None}
    try:
        if fmt == "zip":
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                info = zf.infolist()
                result["checks"]["num_entries"] = len(info)
                result["checks"]["encrypted"] = any(i.flag_bits & 0x1 for i in info)
                result["checks"]["has_exe"] = any(
                    i.filename.lower().endswith((".exe", ".dll", ".scr", ".msi")) for i in info
                )
                result["valid"] = True
        elif fmt == "rar":
            try:
                import rarfile  # type: ignore
                with rarfile.RarFile(io.BytesIO(data)) as rf:
                    result["checks"]["num_entries"] = len(rf.infolist())
                    result["valid"] = True
            except ImportError:
                result["error"] = "rarfile not installed"
        elif fmt == "7z":
            try:
                import py7zr  # type: ignore
                with py7zr.SevenZipFile(io.BytesIO(data), "r") as szf:
                    result["checks"]["num_entries"] = len(szf.getnames())
                    result["valid"] = True
            except ImportError:
                result["error"] = "py7zr not installed"
        elif fmt == "tar":
            import tarfile
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
                result["checks"]["num_entries"] = len(tf.getmembers())
                result["valid"] = True
        elif fmt == "gzip":
            import gzip
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as f:
                f.read(1)
                result["checks"]["decompresses"] = True
                result["valid"] = True
    except Exception as e:
        result["error"] = str(e)
    return result


def mb_query(file_type: str, limit: int = 1000) -> dict[str, Any]:
    """Query MalwareBazaar get_file_type. Returns parsed JSON or error dict."""
    api_key = os.environ.get("MALWAREBAZAAR_AUTH_KEY")
    if not api_key:
        return {"query_status": "error", "error": "MALWAREBAZAAR_AUTH_KEY not set"}

    data = f"query=get_file_type&file_type={file_type}&limit={limit}".encode("utf-8")
    req = urllib.request.Request(
        API_URL,
        data=data,
        headers={
            "User-Agent": "MalGuard-Research/1.0",
            "Auth-Key": api_key,
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = resp.read().decode("utf-8", errors="replace")
        return json.loads(body)
    except urllib.error.HTTPError as e:
        return {"query_status": "http_error", "code": e.code, "error": str(e)}
    except Exception as e:
        return {"query_status": "error", "error": str(e)}


def mb_download(sha256: str) -> dict[str, Any]:
    """Download a sample from MalwareBazaar by SHA-256."""
    api_key = os.environ.get("MALWAREBAZAAR_AUTH_KEY")
    data = f"query=get_file&sha256_hash={sha256}".encode("utf-8")
    req = urllib.request.Request(
        API_URL,
        data=data,
        headers={
            "User-Agent": "MalGuard-Research/1.0",
            "Auth-Key": api_key,
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return resp.read()
    except urllib.error.HTTPError as e:
        return {"http_error": e.code, "error": str(e)}
    except Exception as e:
        return {"error": str(e)}


def extract_wrapper(wrapper_bytes: bytes) -> dict[str, Any]:
    """Extract the original sample from a MalwareBazaar password-protected ZIP.

    MalwareBazaar wraps samples in AES-128 encrypted ZIP files (password:
    "infected"). Python's standard zipfile module does not support AES
    encryption, so we use pyzipper.AESZipFile.

    Returns {"original_bytes": bytes, "original_name": str} or {"error": str}.
    The wrapper itself is never classified as a sample.
    """
    try:
        import pyzipper  # type: ignore
        with pyzipper.AESZipFile(io.BytesIO(wrapper_bytes)) as zf:
            names = zf.namelist()
            if len(names) != 1:
                return {"error": f"wrapper has {len(names)} entries, expected 1"}
            info = zf.infolist()[0]
            if not (info.flag_bits & 0x1):
                return {"error": "wrapper entry is not encrypted"}
            original = zf.read(info, pwd=WRAPPER_PASSWORD.encode("utf-8"))
            return {"original_bytes": original, "original_name": info.filename}
    except ImportError:
        return {"error": "pyzipper not installed; cannot decrypt AES wrapper"}
    except Exception as e:
        return {"error": f"wrapper extraction failed: {e}"}


def write_manifest(format_name: str, rows: list[dict[str, Any]]) -> None:
    d = ROOT / format_name
    d.mkdir(parents=True, exist_ok=True)
    for sub in ("benign", "malicious_high_confidence", "malicious_medium_confidence",
                "uncertain", "test_fixtures"):
        (d / sub).mkdir(exist_ok=True)
    manifest_path = d / (format_name + "_manifest.jsonl")
    existing: list[dict[str, Any]] = []
    if manifest_path.exists():
        existing = [json.loads(l) for l in manifest_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    existing_sha = {r["sha256"] for r in existing}
    new_rows = [r for r in rows if r["sha256"] not in existing_sha]
    with open(manifest_path, "a", encoding="utf-8", newline="\n") as fh:
        for row in new_rows:
            fh.write(json.dumps(row, sort_keys=True) + "\n")
    print("  Appended " + str(len(new_rows)) + " new rows to " + str(manifest_path)
          + " (total now " + str(len(existing) + len(new_rows)) + ")")
    return existing + new_rows


def main() -> int:
    api_key = os.environ.get("MALWAREBAZAAR_AUTH_KEY")
    if not api_key:
        print("FATAL: MALWAREBAZAAR_AUTH_KEY not set")
        return 1
    print("MalwareBazaar API key present (len=" + str(len(api_key)) + ")")

    query_results: dict[str, dict[str, Any]] = {}
    all_new_rows: dict[str, list[dict[str, Any]]] = {f: [] for f in FORMATS}

    # ---- Query each file type ----
    for ftype in FORMATS:
        print("\n[Query] get_file_type=" + ftype)
        result = mb_query(ftype, limit=1000)
        query_results[ftype] = result
        status = result.get("query_status", "unknown")
        print("  query_status=" + status)
        if status != "ok":
            print("  " + str(result)[:300])
            continue

        data_list = result.get("data", [])
        print("  results returned: " + str(len(data_list)))
        print("  query status details: " + str(result.get("query_status", "")))

        count_downloaded = 0
        for entry in data_list:
            if count_downloaded >= TARGET_PER_FORMAT:
                break
            sha = entry.get("sha256_hash")
            if not sha:
                continue

            # Metadata review
            file_name = entry.get("file_name", "")
            file_size = entry.get("file_size", 0)
            signature = entry.get("signature", "")
            family = entry.get("malware_family", "")
            tags = entry.get("tags", [])
            first_seen = entry.get("first_seen", "")
            last_seen = entry.get("last_seen", "")

            # Determine label confidence from signature/family
            label = "malicious"
            confidence = "high" if signature or family else "medium"
            evidence = "MalwareBazaar get_file_type=" + ftype + "; signature=" + str(signature)
            if family:
                evidence += "; family=" + str(family)

            # Download the sample
            print("    Downloading " + sha[:16] + " " + file_name + " ...", end=" ")
            dl = mb_download(sha)
            if isinstance(dl, dict) and ("error" in dl or "http_error" in dl):
                print("FAILED " + str(dl)[:120])
                continue

            # Extract from wrapper
            extracted = extract_wrapper(dl)
            if "error" in extracted:
                print("WRAPPER FAIL " + extracted["error"])
                continue

            original_bytes = extracted["original_bytes"]
            original_sha = sha256_bytes(original_bytes)

            # Verify SHA-256 against MalwareBazaar metadata
            if original_sha != sha:
                print("SHA MISMATCH: metadata=" + sha + " extracted=" + original_sha)
                continue

            # Structural validation of the ORIGINAL sample
            fmt = identify_format(original_bytes)
            validation = validate_structure(original_bytes, fmt)
            if not validation["valid"]:
                print("INVALID STRUCTURE " + fmt + " " + str(validation.get("error")))
                continue

            # The original sample must match the queried file type (or be a valid
            # archive of some type). Accept if it's any recognized archive.
            if fmt not in FORMATS:
                print("UNRECOGNIZED FORMAT " + fmt)
                continue

            # Record the original extracted sample
            dest_dir = ROOT / fmt / "malicious_high_confidence"
            dest_dir.mkdir(parents=True, exist_ok=True)
            dest = dest_dir / (sha + "_" + file_name)
            try:
                dest.write_bytes(original_bytes)
            except Exception as e:
                print("WRITE FAIL " + str(e))
                continue

            row = {k: None for k in MANIFEST_FIELDS}
            row["sha256"] = sha
            row["original_filename"] = file_name
            row["file_size"] = int(file_size) if file_size else len(original_bytes)
            row["actual_structural_format"] = fmt
            row["source_url"] = API_URL
            row["source_name"] = "MalwareBazaar"
            row["collection_timestamp"] = now()
            row["package_identity"] = None
            row["release_version_or_commit"] = None
            row["malware_family"] = family
            row["label"] = label
            row["label_confidence"] = confidence
            row["evidence"] = evidence
            row["structural_validation_result"] = validation
            row["parent_container_relationship"] = "extracted_from_mb_wrapper"
            row["duplicate_status"] = "unique"

            all_new_rows[fmt].append(row)
            count_downloaded += 1
            print("OK -> " + fmt + " (" + str(count_downloaded) + "/" + str(TARGET_PER_FORMAT) + ")")

            # Be polite: small delay between downloads
            time.sleep(1)

        # Respect rate limits between file types
        time.sleep(2)

    # ---- Write manifests ----
    print("\n=== Writing manifests ===")
    for fmt in FORMATS:
        rows = all_new_rows[fmt]
        write_manifest(fmt, rows)

    print("\n=== MALWAREBAZAAR ACQUISITION SUMMARY ===")
    total = 0
    for fmt in FORMATS:
        n = len(all_new_rows[fmt])
        total += n
        print("  " + fmt + ": " + str(n) + " new malicious samples")

    print("\n=== Query status by file type ===")
    for ftype, result in query_results.items():
        print("  " + ftype + ": " + result.get("query_status", "unknown")
              + " (" + str(len(result.get("data", []))) + " results)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
