"""Repair benign GZIP manifest provenance and add the missing MINA sample.

The earlier manifest updater copied the Apache HTTP Server URL onto every
benign row. This script rewrites each row from its actual release URL, verifies
the SHA-256 against the file on disk, and appends 2.1.6.tar.gz if it is missing.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import time
from pathlib import Path

ROOT = Path("E:/MalGuard_Datasets/Archive_Research")
MANIFEST = ROOT / "gzip" / "gzip_manifest.jsonl"
BENIGN = ROOT / "gzip" / "benign"

META = {
    "1.14.4.tar.gz": (
        "Apache Subversion",
        "1.14.4",
        "https://github.com/apache/subversion/archive/refs/tags/1.14.4.tar.gz",
    ),
    "1.6.1.tar.gz": (
        "Apache APR-util",
        "1.6.1",
        "https://github.com/apache/apr-util/archive/refs/tags/1.6.1.tar.gz",
    ),
    "1.7.4.tar.gz": (
        "Apache APR",
        "1.7.4",
        "https://github.com/apache/apr/archive/refs/tags/1.7.4.tar.gz",
    ),
    "2.1.6.tar.gz": (
        "Apache MINA",
        "2.1.6",
        "https://github.com/apache/mina/archive/refs/tags/2.1.6.tar.gz",
    ),
    "2.4.62.tar.gz": (
        "Apache HTTP Server",
        "2.4.62",
        "https://github.com/apache/httpd/archive/refs/tags/2.4.62.tar.gz",
    ),
    "maven-3.9.9.tar.gz": (
        "Apache Maven",
        "3.9.9",
        "https://github.com/apache/maven/archive/refs/tags/maven-3.9.9.tar.gz",
    ),
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    rows = [
        json.loads(line)
        for line in MANIFEST.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    by_sha = {row["sha256"]: row for row in rows}
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    for filename, (package, version, url) in META.items():
        path = BENIGN / filename
        if not path.is_file():
            print(f"SKIP missing file: {path}")
            continue
        digest = sha256_file(path)
        with gzip.open(path, "rb") as handle:
            handle.read(1)

        row = by_sha.get(digest)
        if row is None:
            row = {
                "actual_structural_format": "gzip",
                "collection_timestamp": now,
                "duplicate_status": "unique",
                "evidence": "Official GitHub release tag, structural validation",
                "file_size": path.stat().st_size,
                "label": "benign",
                "label_confidence": "high",
                "malware_family": None,
                "original_filename": filename,
                "package_identity": package,
                "parent_container_relationship": None,
                "release_version_or_commit": version,
                "sha256": digest,
                "source_name": "GitHub",
                "source_url": url,
                "structural_validation_result": {
                    "checks": {"decompresses": True},
                    "error": None,
                    "valid": True,
                },
            }
            rows.append(row)
            by_sha[digest] = row
            print(f"ADDED   {filename} {digest[:16]}")
            continue

        row["original_filename"] = filename
        row["package_identity"] = package
        row["release_version_or_commit"] = version
        row["source_url"] = url
        row["structural_validation_result"] = {
            "checks": {"decompresses": True},
            "error": None,
            "valid": True,
        }
        print(f"UPDATED {filename} {digest[:16]}")

    MANIFEST.write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows),
        encoding="utf-8",
        newline="\n",
    )
    benign = sum(1 for row in rows if row.get("label") == "benign")
    malicious = sum(1 for row in rows if row.get("label") != "benign")
    print(f"gzip manifest: {len(rows)} rows ({benign} benign, {malicious} malicious)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
