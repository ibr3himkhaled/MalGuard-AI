"""Acquire NapierOne tiny archive subsets as provenance-verified benign samples.

Downloads the official S3 distribution ZIPs, verifies each outer package
SHA-256 against NapierOne's published hash file, extracts only the inner
archive samples, and records a manifest. Inner archive contents are never
extracted, executed, or installed.

New data is written under D: per operator instruction. Existing E: inventory
is read-only.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import sys
import time
import urllib3
import zipfile
from pathlib import Path
from typing import Any

import requests

REPO = Path("D:/MalGuard").resolve()
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from malguard.ml.archive_7z_features import extract_sevenzip_features
from malguard.ml.archive_gzip_features import extract_gzip_features
from malguard.ml.archive_rar_features import extract_rar_features
from malguard.ml.archive_tar_features import extract_tar_features
from malguard.ml.archive_zip_features import extract_zip_features

urllib3.disable_warnings()

BASE = "https://napierone.com.s3.eu-north-1.amazonaws.com/NapierOne/Data/"
ROOT = Path("D:/MalGuard_Datasets/Archive_Research/napierone").resolve()
DOWNLOADS = ROOT / "downloads"
DOCS = ROOT / "docs"
HASHES = ROOT / "hashes"

PACKAGES: dict[str, dict[str, Any]] = {
    "zip": {
        "key": "ZIP/ZIP-DEFLATE-tiny.zip",
        "hash_key": "ZIP/ZIP-DEFLATE-tiny_zip_hashes.txt",
        "sha256": "7702aa20914462aa39798c5c4659a2fa53e9ea90cf2cd9274cd433d03dbde8a2",
        "doc": "ZIP/DEFLATE.pdf",
        "extensions": {".zip"},
        "extractor": extract_zip_features,
        "readable_key": "zip_archive_readable",
        "entries_key": "zip_entry_count",
    },
    "rar": {
        "key": "RAR/RAR-tiny.zip",
        "hash_key": "RAR/RAR-tiny_zip_hashes.txt",
        "sha256": "9e55960b1591334b7b74f2aa746a3b658c774fe478d89c208ec4e2f3575f355b",
        "doc": "RAR/RAR.pdf",
        "extensions": {".rar"},
        "extractor": extract_rar_features,
        "readable_key": "rar_archive_readable",
        "entries_key": "rar_entry_count",
    },
    "7z": {
        "key": "7ZIP/7ZIP-LZMA2-tiny.zip",
        "hash_key": "7ZIP/7ZIP-LZMA2-tiny_zip_hashes.txt",
        "sha256": "fb6a702a81e2a28dd9b34513a5ac33a119e1449b5b9306e44f9a459a3aee73a6",
        "doc": "7ZIP/LZMA2.pdf",
        "extensions": {".7z"},
        "extractor": extract_sevenzip_features,
        "readable_key": "sevenzip_archive_readable",
        "entries_key": "sevenzip_entry_count",
    },
    "tar": {
        "key": "TAR/TAR-tiny.zip",
        "hash_key": "TAR/TAR-tiny_zip_hashes.txt",
        "sha256": "5479eff18c537990c5e138a0772275dd13aaa19e2ea8921c98f9af21df1b5a3b",
        "doc": "TAR/TAR.pdf",
        "extensions": {".tar"},
        "extractor": extract_tar_features,
        "readable_key": "tar_archive_readable",
        "entries_key": "tar_entry_count",
    },
    "gzip": {
        "key": "GZIP/GZIP-tiny.zip",
        "hash_key": "GZIP/GZIP-tiny_zip_hashes.txt",
        "sha256": "12ff7081683d02a5e5b02eacd4a665af296b6d8a4e35f93bdb4654536a369911",
        "doc": "GZIP/GZ.pdf",
        "extensions": {".gz"},
        "extractor": extract_gzip_features,
        "readable_key": "gzip_archive_readable",
        "entries_key": "gzip_archive_readable",
    },
}

MAX_MEMBER_BYTES = 512 * 1024 * 1024
MAX_TOTAL_BYTES = 4 * 1024 * 1024 * 1024
CHUNK = 1024 * 1024
LICENSE = "Edinburgh Napier University License Agreement"
ATTRIBUTION = "Davies, Macfarlane & Buchanan (2022), doi:10.1016/j.fsidi.2021.301330"


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download(url: str, dest: Path, expected_sha: str | None = None) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists() and expected_sha and sha256_file(dest) == expected_sha:
        print(f"  cached {dest.name}")
        return dest
    # Keep a partial file so the Range request below resumes it; a server that
    # ignores Range answers 200 and the write mode falls back to "wb".
    headers = {"User-Agent": "MalGuard-Research/1.0"}
    existing = dest.stat().st_size if dest.exists() else 0
    if existing:
        headers["Range"] = f"bytes={existing}-"

    with requests.get(url, stream=True, timeout=120, verify=False, headers=headers) as response:
        if response.status_code == 416:
            return dest
        response.raise_for_status()
        mode = "ab" if existing and response.status_code == 206 else "wb"
        total = int(response.headers.get("Content-Length", "0")) + (existing if mode == "ab" else 0)
        written = existing if mode == "ab" else 0
        with open(dest, mode) as handle:
            for chunk in response.iter_content(CHUNK):
                if not chunk:
                    continue
                handle.write(chunk)
                written += len(chunk)
                if total and written % (100 * CHUNK) < CHUNK:
                    print(f"    {dest.name}: {written / total * 100:.0f}%", flush=True)
    return dest


def published_sha256(text: str) -> str | None:
    """Read the SHA256 line from NapierOne's Hash Console output."""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == "SHA256" and re.fullmatch(r"[0-9a-f]{64}", parts[2]):
            return parts[2]
    return None


def identify_format(head: bytes) -> str:
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if head[:6] == b"Rar!\x1a\x07":
        return "rar"
    if head[:6] == b"7z\xBC\xAF\x27\x1C":
        return "7z"
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if len(head) >= 262 and head[257:262] == b"ustar":
        return "tar"
    return "unknown"


def safe_member_name(name: str) -> str:
    """Use only the basename so an outer wrapper cannot write outside ROOT."""
    return Path(name.replace("\\", "/")).name


def extract_package(package_path: Path, fmt: str, package_key: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    cfg = PACKAGES[fmt]
    out_dir = ROOT / fmt / "samples"
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = ROOT / fmt / f"{fmt}_napierone_manifest.jsonl"
    rows: list[dict[str, Any]] = []
    stats: dict[str, Any] = {
        "format": fmt,
        "outer_package": package_key,
        "outer_sha256": sha256_file(package_path),
        "members_seen": 0,
        "members_selected": 0,
        "members_extracted": 0,
        "members_invalid": 0,
        "members_duplicate": 0,
        "members_skipped": 0,
        "total_bytes": 0,
        "errors": [],
    }

    existing_hashes: set[str] = set()
    if manifest_path.exists():
        for line in manifest_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                existing_hashes.add(json.loads(line)["sha256"])

    with zipfile.ZipFile(package_path) as zf:
        infos = zf.infolist()
        stats["members_seen"] = len(infos)
        total_written = 0
        for info in infos:
            if info.is_dir():
                continue
            basename = safe_member_name(info.filename)
            suffix = Path(basename).suffix.lower()
            if suffix not in cfg["extensions"]:
                stats["members_skipped"] += 1
                continue
            stats["members_selected"] += 1
            if info.file_size > MAX_MEMBER_BYTES:
                stats["members_invalid"] += 1
                stats["errors"].append(f"{basename}: member exceeds size cap")
                continue
            if total_written + info.file_size > MAX_TOTAL_BYTES:
                stats["members_invalid"] += 1
                stats["errors"].append(f"{basename}: package exceeds total extraction cap")
                continue

            data = zf.read(info)
            digest = hashlib.sha256(data).hexdigest()
            if digest in existing_hashes:
                stats["members_duplicate"] += 1
                continue

            actual = identify_format(data)
            if actual != fmt:
                stats["members_invalid"] += 1
                stats["errors"].append(f"{basename}: magic={actual}, expected={fmt}")
                continue

            dest = out_dir / basename
            if dest.exists():
                dest = out_dir / f"{digest[:16]}_{basename}"
            dest.write_bytes(data)
            total_written += len(data)

            features = cfg["extractor"](dest)
            readable = float(features.get(cfg["readable_key"], 0.0)) == 1.0
            if not readable:
                stats["members_invalid"] += 1
                stats["errors"].append(f"{basename}: extractor could not read structure")
                dest.unlink(missing_ok=True)
                continue

            match = re.match(r"^(\d{4})", basename)
            sequence = match.group(1) if match else None
            row = {
                "sha256": digest,
                "original_filename": basename,
                "file_size": len(data),
                "actual_structural_format": actual,
                "source_url": BASE + cfg["key"],
                "source_name": "NapierOne",
                "collection_timestamp": now(),
                "package_identity": f"NapierOne {fmt.upper()} tiny",
                "release_version_or_commit": "tiny (sequence 0001-0100)",
                "malware_family": None,
                "label": "benign",
                "label_confidence": "provenance_verified_benign",
                "evidence": (
                    "NapierOne curated archive subset generated from the NapierOne "
                    "document/image source folders; outer distribution SHA-256 verified; "
                    "inner archive structurally validated by MalGuard extractor"
                ),
                "structural_validation_result": {
                    "valid": True,
                    "checks": {
                        "magic_format": actual,
                        "readable": True,
                        "entry_count": features.get(cfg["entries_key"]),
                    },
                    "error": None,
                },
                "parent_container_relationship": "extracted_from_napierone_distribution_zip",
                "duplicate_status": "unique",
                "sequence_id": sequence,
                "source_folder_group": f"napierone:{sequence}" if sequence else f"napierone:{digest[:16]}",
                "subset": "tiny",
                "license": LICENSE,
                "attribution": ATTRIBUTION,
            }
            rows.append(row)
            existing_hashes.add(digest)
            stats["members_extracted"] += 1
            stats["total_bytes"] += len(data)
            print(f"  {basename} -> {actual} ({len(data)} bytes)", flush=True)

    with open(manifest_path, "a", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
    stats["manifest"] = str(manifest_path)
    return rows, stats


def main() -> int:
    for directory in (DOWNLOADS, DOCS, HASHES):
        directory.mkdir(parents=True, exist_ok=True)

    summary: dict[str, Any] = {"started_at": now(), "packages": {}}
    for fmt, cfg in PACKAGES.items():
        print(f"\n=== {fmt.upper()} ===")
        package_path = DOWNLOADS / Path(cfg["key"]).name
        hash_path = HASHES / Path(cfg["hash_key"]).name
        doc_path = DOCS / f"{fmt}-{Path(cfg['doc']).name}"

        download(BASE + cfg["hash_key"], hash_path)
        published = published_sha256(hash_path.read_text(encoding="utf-8", errors="replace"))
        if published and published != cfg["sha256"]:
            print(f"  NOTE: configured sha differs from published; using {published}")
        expected = published or cfg["sha256"]

        print(f"  downloading {cfg['key']}")
        download(BASE + cfg["key"], package_path, expected)
        actual_sha = sha256_file(package_path)
        if actual_sha != expected:
            print(f"  SHA MISMATCH: expected {expected} got {actual_sha}")
            summary["packages"][fmt] = {"error": "outer sha256 mismatch", "actual": actual_sha}
            continue

        download(BASE + cfg["doc"], doc_path)

        rows, stats = extract_package(package_path, fmt, cfg["key"])
        stats["new_rows"] = len(rows)
        summary["packages"][fmt] = stats
        print(
            f"  extracted={stats['members_extracted']} invalid={stats['members_invalid']} "
            f"duplicate={stats['members_duplicate']} bytes={stats['total_bytes']}"
        )

    summary["finished_at"] = now()
    summary_path = ROOT / "napierone_acquisition.json"
    summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"\nSummary: {summary_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
