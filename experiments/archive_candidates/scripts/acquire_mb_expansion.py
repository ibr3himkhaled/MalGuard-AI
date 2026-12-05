"""Phase 2 — MalwareBazaar malicious archive expansion.

Metadata first: queries get_file_type plus a bounded set of tag/signature queries,
compares every SHA-256 against the preserved E: manifests, the D: reconciled
manifests and the derived expansion manifests, then selects only genuinely new
archive-typed candidates.

Download phase: fetches each selected sample through the MalwareBazaar API,
extracts the original file from the AES ZIP wrapper (password "infected"),
verifies the SHA-256, identifies the actual format by magic, validates the
container structure within fixed bounds, and appends one manifest row per new
sample to the preserved per-format manifest.

The outer AES wrapper is never counted as a ZIP sample. No archive content is
executed, installed, or recursively unpacked. The API key is read only from
MALWAREBAZAAR_AUTH_KEY and is never written to disk or printed.

Usage:
  python acquire_mb_expansion.py --metadata-only
  python acquire_mb_expansion.py --download
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[3]
E_ROOT = Path("E:/MalGuard_Datasets/Archive_Research")
D_ROOT = Path("D:/MalGuard_Datasets/Archive_Research/reconciled")
OUT = REPO / "experiments" / "archive_candidates" / "malicious_dataset_expansion"
META_DIR = OUT / "metadata"
FORMATS = ("zip", "rar", "7z", "tar", "gzip")
ARCHIVE_TYPES = {
    "zip": "zip",
    "rar": "rar",
    "7z": "7z",
    "tar": "tar",
    "gz": "gzip",
    "gzip": "gzip",
}
TAG_QUERIES = (
    "zip",
    "rar",
    "7z",
    "7zip",
    "tar",
    "gz",
    "gzip",
    "archive",
    "compressed",
    "tarball",
)
SIGNATURE_QUERIES = (
    "AgentTesla",
    "GuLoader",
    "RemcosRAT",
    "CoinMiner",
    "Formbook",
    "ACRStealer",
    "WARDENStealer",
    "VIPKeylogger",
    "XWorm",
    "PureLogsStealer",
    "PhantomStealer",
    "Gh0stRAT",
    "KongTuke",
    "MassLogger",
    "AsyncRAT",
)
MAX_BYTES = 50 * 1024 * 1024
MAX_ENTRIES = 10_000
DEFAULT_CAP = {"zip": 40, "rar": 40, "7z": 80, "tar": 60, "gzip": 40}
API_URL = "https://mb-api.abuse.ch/api/v1/"
WRAPPER_PASSWORD = b"infected"
MANIFEST_FIELDS = (
    "sha256",
    "original_filename",
    "file_size",
    "actual_structural_format",
    "source_url",
    "source_name",
    "collection_timestamp",
    "package_identity",
    "release_version_or_commit",
    "malware_family",
    "label",
    "label_confidence",
    "evidence",
    "structural_validation_result",
    "parent_container_relationship",
    "duplicate_status",
)


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def known_hashes() -> dict[str, str]:
    known: dict[str, str] = {}
    for fmt in FORMATS:
        for row in load_jsonl(E_ROOT / fmt / f"{fmt}_manifest.jsonl"):
            sha = str(row.get("sha256") or "")
            if sha:
                known[sha] = fmt
    for path in sorted(D_ROOT.glob("*_train_manifest.jsonl")):
        for row in load_jsonl(path):
            sha = str(row.get("sha256") or "")
            if sha:
                known.setdefault(sha, path.stem.split("_")[0])
    for path in sorted((OUT / "manifests").glob("*_malicious_baseline.jsonl")):
        for row in load_jsonl(path):
            sha = str(row.get("sha256") or "")
            if sha:
                known.setdefault(sha, path.stem.split("_")[0])
    return known


def api_key() -> str:
    key = os.environ.get("MALWAREBAZAAR_AUTH_KEY", "")
    if not key:
        raise SystemExit("MALWAREBAZAAR_AUTH_KEY is not set")
    return key


def mb_post(params: dict[str, Any], timeout: int = 90, attempts: int = 4) -> dict[str, Any]:
    data = urllib.parse.urlencode(params).encode("utf-8")
    last: dict[str, Any] = {}
    for attempt in range(attempts):
        req = urllib.request.Request(
            API_URL,
            data=data,
            headers={
                "User-Agent": "MalGuard-Research/1.0",
                "Auth-Key": api_key(),
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
            return json.loads(body)
        except urllib.error.HTTPError as exc:
            retry_after = exc.headers.get("Retry-After")
            last = {"query_status": "http_error", "code": exc.code, "error": str(exc)}
            if exc.code == 429:
                time.sleep(int(retry_after) if retry_after and retry_after.isdigit() else 30)
                continue
            if 500 <= exc.code < 600:
                time.sleep(5 * (attempt + 1))
                continue
            return last
        except Exception as exc:  # network failure: bounded retry, then report
            last = {"query_status": "error", "error": str(exc)}
            time.sleep(3 * (attempt + 1))
    return last


def mb_download(sha: str) -> bytes | dict[str, Any]:
    data = urllib.parse.urlencode({"query": "get_file", "sha256_hash": sha}).encode("utf-8")
    for attempt in range(4):
        req = urllib.request.Request(
            API_URL,
            data=data,
            headers={
                "User-Agent": "MalGuard-Research/1.0",
                "Auth-Key": api_key(),
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            retry_after = exc.headers.get("Retry-After")
            if exc.code == 429:
                time.sleep(int(retry_after) if retry_after and retry_after.isdigit() else 60)
                continue
            if 500 <= exc.code < 600:
                time.sleep(5 * (attempt + 1))
                continue
            return {"http_error": exc.code, "error": str(exc)}
        except Exception as exc:
            if attempt == 3:
                return {"error": str(exc)}
            time.sleep(3 * (attempt + 1))
    return {"error": "download retries exhausted"}


def extract_wrapper(wrapper_bytes: bytes) -> dict[str, Any]:
    try:
        import pyzipper  # type: ignore

        with pyzipper.AESZipFile(io.BytesIO(wrapper_bytes)) as zf:
            names = zf.namelist()
            if len(names) != 1:
                return {"error": f"wrapper has {len(names)} entries, expected 1"}
            info = zf.infolist()[0]
            if not (info.flag_bits & 0x1):
                return {"error": "wrapper entry is not encrypted"}
            return {
                "original_bytes": zf.read(info, pwd=WRAPPER_PASSWORD),
                "original_name": info.filename,
            }
    except ImportError:
        return {"error": "pyzipper is not installed"}
    except Exception as exc:
        return {"error": f"wrapper extraction failed: {exc}"}


def identify_format(data: bytes) -> str:
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if data[:6] == b"Rar!\x1a\x07":
        return "rar"
    if data[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if len(data) >= 262 and data[257:262] == b"ustar":
        return "tar"
    if len(data) >= 512:
        import tarfile

        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
                tf.getmembers()
            return "tar"
        except Exception:
            pass
    return "unknown"


def validate_structure(data: bytes, fmt: str) -> dict[str, Any]:
    result: dict[str, Any] = {"valid": False, "checks": {}, "error": None}
    try:
        if fmt == "zip":
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                info = zf.infolist()
                compressed = sum(max(0, item.compress_size) for item in info)
                uncompressed = sum(max(0, item.file_size) for item in info)
                result["checks"] = {
                    "num_entries": len(info),
                    "encrypted": any(item.flag_bits & 0x1 for item in info),
                    "compression_ratio": (uncompressed / compressed) if compressed else None,
                }
                result["valid"] = len(info) <= MAX_ENTRIES
        elif fmt == "rar":
            import rarfile  # type: ignore

            with rarfile.RarFile(io.BytesIO(data)) as rf:
                info = rf.infolist()
                result["checks"] = {"num_entries": len(info)}
                result["valid"] = len(info) <= MAX_ENTRIES
        elif fmt == "7z":
            import struct
            import zlib

            try:
                import py7zr  # type: ignore

                with py7zr.SevenZipFile(io.BytesIO(data), "r") as szf:
                    names = szf.getnames()
                    result["checks"] = {
                        "num_entries": len(names),
                        "header_encrypted_or_unreadable": False,
                    }
                    result["valid"] = len(names) <= MAX_ENTRIES
            except Exception as exc:
                # An encrypted 7z header is still a genuine 7z container. The
                # 32-byte start header is not encrypted, so its CRC and bounds
                # can be verified without a password or any unpacking.
                if len(data) >= 32 and data[:6] == b"7z\xbc\xaf\x27\x1c":
                    start_crc = struct.unpack("<I", data[8:12])[0]
                    calc_crc = zlib.crc32(data[12:32]) & 0xFFFFFFFF
                    offset = struct.unpack("<Q", data[12:20])[0]
                    size = struct.unpack("<Q", data[20:28])[0]
                    result["checks"] = {
                        "header_encrypted_or_unreadable": True,
                        "start_header_crc_valid": start_crc == calc_crc,
                        "next_header_offset": offset,
                        "next_header_size": size,
                    }
                    result["error"] = f"{type(exc).__name__}: {exc}"
                    result["valid"] = (
                        start_crc == calc_crc
                        and 0 < size <= 16 * 1024 * 1024
                        and 32 + offset + size <= len(data)
                    )
                else:
                    result["error"] = f"{type(exc).__name__}: {exc}"
        elif fmt == "tar":
            import tarfile

            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
                members = tf.getmembers()
                result["checks"] = {"num_entries": len(members)}
                result["valid"] = len(members) <= MAX_ENTRIES
        elif fmt == "gzip":
            import gzip

            with gzip.GzipFile(fileobj=io.BytesIO(data)) as fh:
                fh.read(1)
                result["checks"] = {"decompresses": True}
                result["valid"] = True
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


def canonical_type(entry: dict[str, Any]) -> str | None:
    declared = str(entry.get("file_type") or "").lower()
    if declared in ARCHIVE_TYPES:
        return ARCHIVE_TYPES[declared]
    name = str(entry.get("file_name") or "").lower()
    if name.endswith((".zip", ".xpi", ".jar")):
        return "zip"
    if name.endswith(".rar"):
        return "rar"
    if name.endswith(".7z"):
        return "7z"
    if name.endswith((".tar", ".tar.gz", ".tgz")):
        return "tar"
    if name.endswith((".gz", ".gzip")):
        return "gzip"
    return None


def safe_name(value: str, fallback: str) -> str:
    name = Path(value or "").name
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    return (name or fallback)[:120]


def metadata_mode() -> int:
    META_DIR.mkdir(parents=True, exist_ok=True)
    known = known_hashes()
    queries: dict[str, Any] = {}
    records: dict[str, dict[str, Any]] = {}

    def collect(label: str, params: dict[str, Any]) -> None:
        result = mb_post(params)
        data = result.get("data")
        if not isinstance(data, list):
            data = []
        queries[label] = {
            "params": {k: v for k, v in params.items() if k != "query"},
            "query_status": result.get("query_status"),
            "returned": len(data),
            "error": result.get("data") if not isinstance(result.get("data"), list) else None,
        }
        (META_DIR / f"{label}.json").write_text(
            json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        for entry in data:
            if not isinstance(entry, dict):
                continue
            sha = str(entry.get("sha256_hash") or "")
            if not sha:
                continue
            record = records.setdefault(
                sha,
                {"metadata": entry, "discovered_by": []},
            )
            record["discovered_by"].append(label)
        time.sleep(1.0)

    for file_type in ARCHIVE_TYPES:
        collect(f"type_{file_type}", {"query": "get_file_type", "file_type": file_type, "limit": 1000})
    for tag in TAG_QUERIES:
        collect(f"tag_{tag}", {"query": "get_taginfo", "tag": tag, "limit": 100})
    for signature in SIGNATURE_QUERIES:
        collect(f"sig_{signature}", {"query": "get_siginfo", "signature": signature, "limit": 100})

    candidates: dict[str, list[dict[str, Any]]] = defaultdict(list)
    skipped = Counter()
    for sha, record in records.items():
        entry = record["metadata"]
        fmt = canonical_type(entry)
        if fmt is None:
            skipped["not_archive_type"] += 1
            continue
        if sha in known:
            skipped["already_known"] += 1
            continue
        size = int(entry.get("file_size") or 0)
        if size <= 0 or size > MAX_BYTES:
            skipped["size_out_of_bounds"] += 1
            continue
        candidates[fmt].append(
            {
                "sha256": sha,
                "file_name": entry.get("file_name"),
                "file_size": size,
                "file_type": entry.get("file_type"),
                "signature": entry.get("signature"),
                "first_seen": entry.get("first_seen"),
                "last_seen": entry.get("last_seen"),
                "reporter": entry.get("reporter"),
                "tags": entry.get("tags"),
                "discovered_by": sorted(set(record["discovered_by"])),
            }
        )

    selection: dict[str, list[dict[str, Any]]] = {}
    for fmt in FORMATS:
        pool = candidates.get(fmt, [])
        by_family: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for item in pool:
            by_family[str(item.get("signature") or "UNKNOWN")].append(item)
        for items in by_family.values():
            items.sort(key=lambda item: str(item.get("first_seen") or ""), reverse=True)
        order = sorted(by_family, key=lambda fam: (fam == "UNKNOWN", -len(by_family[fam])))
        chosen: list[dict[str, Any]] = []
        while len(chosen) < DEFAULT_CAP[fmt]:
            progressed = False
            for fam in order:
                if by_family[fam] and len(chosen) < DEFAULT_CAP[fmt]:
                    chosen.append(by_family[fam].pop(0))
                    progressed = True
            if not progressed:
                break
        selection[fmt] = chosen

    summary = {
        "generated_at": now(),
        "known_hashes": len(known),
        "metadata_records": len(records),
        "queries": queries,
        "skipped": dict(skipped),
        "pool_by_format": {fmt: len(candidates.get(fmt, [])) for fmt in FORMATS},
        "selected_by_format": {fmt: len(selection.get(fmt, [])) for fmt in FORMATS},
        "selected_total": sum(len(selection.get(fmt, [])) for fmt in FORMATS),
        "caps": DEFAULT_CAP,
    }
    (OUT / "metadata_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    (OUT / "selection.json").write_text(
        json.dumps(selection, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary, indent=2))
    return 0


def download_mode() -> int:
    selection_path = OUT / "selection.json"
    if not selection_path.is_file():
        raise SystemExit("selection.json is missing; run --metadata-only first")
    selection = json.loads(selection_path.read_text(encoding="utf-8"))
    known = known_hashes()
    summary: dict[str, Any] = {
        "generated_at": now(),
        "selected": {fmt: len(selection.get(fmt, [])) for fmt in FORMATS},
        "downloaded": Counter(),
        "duplicates_skipped": 0,
        "invalid": [],
        "download_errors": [],
        "routed_to_other_format": [],
        "records": [],
    }

    for fmt in FORMATS:
        for item in selection.get(fmt, []):
            sha = str(item["sha256"])
            if sha in known:
                summary["duplicates_skipped"] += 1
                continue
            print(f"[{fmt}] downloading {sha[:16]} {item.get('file_name')} ...", end=" ", flush=True)
            wrapper = mb_download(sha)
            if isinstance(wrapper, dict):
                summary["download_errors"].append({"sha256": sha, "error": wrapper})
                print("FAILED")
                continue
            extracted = extract_wrapper(wrapper)
            if "error" in extracted:
                summary["invalid"].append({"sha256": sha, "reason": extracted["error"]})
                print("WRAPPER FAIL")
                continue
            original = extracted["original_bytes"]
            actual_sha = sha256_bytes(original)
            if actual_sha != sha:
                summary["invalid"].append(
                    {"sha256": sha, "reason": f"sha256 mismatch: {actual_sha}"}
                )
                print("SHA MISMATCH")
                continue
            actual_fmt = identify_format(original)
            if actual_fmt not in FORMATS:
                summary["invalid"].append(
                    {"sha256": sha, "reason": f"unrecognized actual format: {actual_fmt}"}
                )
                print("UNRECOGNIZED")
                continue
            validation = validate_structure(original, actual_fmt)
            if not validation["valid"]:
                summary["invalid"].append(
                    {"sha256": sha, "reason": validation.get("error") or "invalid structure"}
                )
                print("INVALID")
                continue
            if actual_fmt != fmt:
                summary["routed_to_other_format"].append(
                    {"sha256": sha, "declared": fmt, "actual": actual_fmt}
                )

            name = safe_name(str(item.get("file_name") or ""), sha)
            dest_dir = E_ROOT / actual_fmt / "malicious_high_confidence"
            dest_dir.mkdir(parents=True, exist_ok=True)
            dest = dest_dir / f"{sha}_{name}"
            if dest.exists():
                summary["duplicates_skipped"] += 1
                continue
            dest.write_bytes(original)

            family = item.get("signature")
            confidence = "high" if family else "medium"
            evidence = (
                f"MalwareBazaar get_file_type={item.get('file_type')}; "
                f"signature={family}; first_seen={item.get('first_seen')}"
            )
            row = {key: None for key in MANIFEST_FIELDS}
            row.update(
                {
                    "sha256": sha,
                    "original_filename": name,
                    "file_size": len(original),
                    "actual_structural_format": actual_fmt,
                    "source_url": API_URL,
                    "source_name": "MalwareBazaar",
                    "collection_timestamp": now(),
                    "malware_family": family,
                    "label": "malicious",
                    "label_confidence": confidence,
                    "evidence": evidence,
                    "structural_validation_result": validation,
                    "parent_container_relationship": "extracted_from_mb_wrapper",
                    "duplicate_status": "unique",
                    "repository_identifier": f"malwarebazaar:{sha}",
                    "publisher_or_reporter": item.get("reporter"),
                    "threat_intelligence_evidence": {
                        "signature": family,
                        "first_seen": item.get("first_seen"),
                        "last_seen": item.get("last_seen"),
                        "tags": item.get("tags"),
                        "discovered_by": item.get("discovered_by"),
                    },
                    "original_sample_identifier": sha,
                    "acquisition_mission": "2026-11-20_malicious_archive_expansion",
                    "new_in_this_mission": True,
                    "source_folder_group": f"mb_family:{family}" if family else f"mb_sha:{sha}",
                    "first_seen": item.get("first_seen"),
                    "last_seen": item.get("last_seen"),
                    "tags": item.get("tags"),
                }
            )
            manifest_path = E_ROOT / actual_fmt / f"{actual_fmt}_manifest.jsonl"
            with open(manifest_path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps(row, sort_keys=True) + "\n")
            known[sha] = actual_fmt
            summary["downloaded"][actual_fmt] += 1
            summary["records"].append(
                {
                    "sha256": sha,
                    "format": actual_fmt,
                    "family": family,
                    "confidence": confidence,
                    "file_name": name,
                    "declared_format": fmt,
                    "discovered_by": item.get("discovered_by"),
                }
            )
            print(f"OK -> {actual_fmt}")
            time.sleep(1.0)

    summary["downloaded"] = dict(summary["downloaded"])
    (OUT / "acquisition_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps({k: v for k, v in summary.items() if k != "records"}, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--metadata-only", action="store_true")
    group.add_argument("--download", action="store_true")
    args = parser.parse_args()
    return metadata_mode() if args.metadata_only else download_mode()


if __name__ == "__main__":
    raise SystemExit(main())
