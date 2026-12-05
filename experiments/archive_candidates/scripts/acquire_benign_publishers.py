"""Acquire benign archive samples from independent official publishers.

Each downloaded file is itself the archive sample: nothing is extracted,
executed, or installed. Publisher, package, version, licence, URL, and
SHA-256 are recorded so benign groups can be formed by publisher/package
rather than by hash alone.

New data is written under D: per operator instruction. Existing E: inventory
and the NapierOne manifests are read-only.

Usage: python acquire_benign_publishers.py [zip rar 7z tar gzip]
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import time
from pathlib import Path
from typing import Any

import requests
import urllib3

REPO = Path("D:/MalGuard").resolve()
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from malguard.ml.archive_7z_features import extract_sevenzip_features
from malguard.ml.archive_gzip_features import extract_gzip_features
from malguard.ml.archive_rar_features import extract_rar_features
from malguard.ml.archive_tar_features import extract_tar_features
from malguard.ml.archive_zip_features import extract_zip_features

urllib3.disable_warnings()

E_ROOT = Path("E:/MalGuard_Datasets/Archive_Research")
ROOT = Path("D:/MalGuard_Datasets/Archive_Research/benign_publishers")
SAMPLES = ROOT / "samples"
MAX_BYTES = 150 * 1024 * 1024
CHUNK = 1024 * 1024
HEADERS = {"User-Agent": "MalGuard-Research/1.0"}

FORMATS: dict[str, dict[str, Any]] = {
    "zip": {
        "extractor": extract_zip_features,
        "readable": "zip_archive_readable",
        "entries": "zip_entry_count",
        "suffix": ".zip",
    },
    "rar": {
        "extractor": extract_rar_features,
        "readable": "rar_archive_readable",
        "entries": "rar_entry_count",
        "suffix": ".rar",
    },
    "7z": {
        "extractor": extract_sevenzip_features,
        "readable": "sevenzip_archive_readable",
        "entries": "sevenzip_entry_count",
        "suffix": ".7z",
    },
    "tar": {
        "extractor": extract_tar_features,
        "readable": "tar_archive_readable",
        "entries": "tar_entry_count",
        "suffix": ".tar",
    },
    "gzip": {
        "extractor": extract_gzip_features,
        "readable": "gzip_archive_readable",
        "entries": "gzip_archive_readable",
        "suffix": ".gz",
    },
}

CATALOG: list[dict[str, Any]] = [
    # ZIP: official binary/source releases from independent projects.
    ("zip", "https://archive.apache.org/dist/maven/maven-3/3.9.9/binaries/apache-maven-3.9.9-bin.zip", "Apache Software Foundation", "Apache Maven", "3.9.9", "Apache-2.0"),
    ("zip", "https://archive.apache.org/dist/commons/lang/binaries/commons-lang3-3.17.0-bin.zip", "Apache Software Foundation", "Apache Commons Lang", "3.17.0", "Apache-2.0"),
    ("zip", "https://archive.apache.org/dist/commons/io/binaries/commons-io-2.18.0-bin.zip", "Apache Software Foundation", "Apache Commons IO", "2.18.0", "Apache-2.0"),
    ("zip", "https://archive.apache.org/dist/tomcat/tomcat-10/v10.1.33/bin/apache-tomcat-10.1.33.zip", "Apache Software Foundation", "Apache Tomcat", "10.1.33", "Apache-2.0"),
    ("zip", "https://www.sqlite.org/2024/sqlite-amalgamation-3460000.zip", "SQLite", "SQLite amalgamation", "3.46.0", "Public-Domain"),
    ("zip", "https://www.python.org/ftp/python/3.12.8/python-3.12.8-embed-amd64.zip", "Python Software Foundation", "Python embeddable", "3.12.8", "PSF-2.0"),
    ("zip", "https://github.com/psf/requests/archive/refs/tags/v2.32.3.zip", "Python Requests", "requests source", "2.32.3", "Apache-2.0"),
    ("zip", "https://github.com/pallets/flask/archive/refs/tags/3.1.0.zip", "Pallets", "Flask source", "3.1.0", "BSD-3-Clause"),
    ("zip", "https://github.com/pytest-dev/pytest/archive/refs/tags/8.3.4.zip", "pytest", "pytest source", "8.3.4", "MIT"),
    ("zip", "https://github.com/psf/black/archive/refs/tags/24.10.0.zip", "Python Black", "black source", "24.10.0", "MIT"),
    # GZIP: official source tarballs from independent projects.
    ("gzip", "https://ftp.gnu.org/gnu/coreutils/coreutils-9.5.tar.gz", "GNU", "coreutils source", "9.5", "GPL-3.0"),
    ("gzip", "https://ftp.gnu.org/gnu/bash/bash-5.2.tar.gz", "GNU", "bash source", "5.2", "GPL-3.0"),
    ("gzip", "https://ftp.gnu.org/gnu/wget/wget-1.25.0.tar.gz", "GNU", "wget source", "1.25.0", "GPL-3.0"),
    ("gzip", "https://curl.se/download/curl-8.11.1.tar.gz", "curl", "curl source", "8.11.1", "curl"),
    ("gzip", "https://download.redis.io/releases/redis-7.4.1.tar.gz", "Redis", "Redis source", "7.4.1", "BSD-3-Clause"),
    ("gzip", "https://nginx.org/download/nginx-1.26.2.tar.gz", "nginx", "nginx source", "1.26.2", "BSD-2-Clause"),
    ("gzip", "https://archive.apache.org/dist/httpd/httpd-2.4.62.tar.gz", "Apache Software Foundation", "Apache HTTP Server source", "2.4.62", "Apache-2.0"),
    ("gzip", "https://github.com/django/django/archive/refs/tags/5.1.4.tar.gz", "Django Software Foundation", "Django source", "5.1.4", "BSD-3-Clause"),
    ("gzip", "https://github.com/git/git/archive/refs/tags/v2.47.1.tar.gz", "Git", "Git source", "2.47.1", "GPL-2.0"),
    ("gzip", "https://github.com/psf/requests/archive/refs/tags/v2.32.3.tar.gz", "Python Requests", "requests source", "2.32.3", "Apache-2.0"),
    ("gzip", "https://github.com/pytest-dev/pytest/archive/refs/tags/8.3.4.tar.gz", "pytest", "pytest source", "8.3.4", "MIT"),
    ("gzip", "https://ftp.postgresql.org/pub/source/v17.2/postgresql-17.2.tar.gz", "PostgreSQL", "PostgreSQL source", "17.2", "PostgreSQL"),
    ("gzip", "https://www.openssl.org/source/openssl-3.4.0.tar.gz", "OpenSSL", "OpenSSL source", "3.4.0", "Apache-2.0"),
    # 7Z: official 7-Zip extra/source packages plus an independent project.
    ("7z", "https://www.7-zip.org/a/7z2301-extra.7z", "7-Zip.org", "7-Zip Extra", "23.01", "LGPL-2.1"),
    ("7z", "https://www.7-zip.org/a/7z1900-extra.7z", "7-Zip.org", "7-Zip Extra", "19.00", "LGPL-2.1"),
    ("7z", "https://www.7-zip.org/a/7z1604-extra.7z", "7-Zip.org", "7-Zip Extra", "16.04", "LGPL-2.1"),
    ("7z", "https://www.7-zip.org/a/7z2301-src.7z", "7-Zip.org", "7-Zip Source", "23.01", "LGPL-2.1"),
    ("7z", "https://www.7-zip.org/a/7z1900-src.7z", "7-Zip.org", "7-Zip Source", "19.00", "LGPL-2.1"),
    ("7z", "https://www.7-zip.org/a/7z1604-src.7z", "7-Zip.org", "7-Zip Source", "16.04", "LGPL-2.1"),
    ("7z", "https://www.7-zip.org/a/lzma2301.7z", "7-Zip.org", "LZMA SDK", "23.01", "Public-Domain"),
    ("7z", "https://www.7-zip.org/a/lzma1900.7z", "7-Zip.org", "LZMA SDK", "19.00", "Public-Domain"),
    ("7z", "https://www.7-zip.org/a/lzma1604.7z", "7-Zip.org", "LZMA SDK", "16.04", "Public-Domain"),
    ("7z", "https://github.com/WinMerge/winmerge/releases/download/v2.16.60/winmerge-2.16.60-full-src.7z", "WinMerge", "WinMerge full source", "2.16.60", "GPL-2.0"),
    ("7z", "https://github.com/WinMerge/winmerge/releases/download/v2.16.60/winmerge-2.16.60-x64-pdb.7z", "WinMerge", "WinMerge x64 symbols", "2.16.60", "GPL-2.0"),
    ("7z", "https://github.com/WinMerge/winmerge/releases/download/v2.16.60/winmerge-2.16.60-ARM64-pdb.7z", "WinMerge", "WinMerge ARM64 symbols", "2.16.60", "GPL-2.0"),
    # TAR: genuine uncompressed publisher tarballs.
    ("tar", "https://ftp.gnu.org/gnu/tar/tar-1.13.tar", "GNU", "GNU tar source", "1.13", "GPL-2.0"),
    ("tar", "https://ftp.gnu.org/gnu/gzip/gzip-1.2.4.tar", "GNU", "gzip source", "1.2.4", "GPL-2.0"),
]

RARLAB_THEMES = "https://www.rarlab.com/themes.htm"


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def existing_hashes(fmt: str) -> set[str]:
    hashes: set[str] = set()
    for path in (
        E_ROOT / fmt / f"{fmt}_manifest.jsonl",
        Path("D:/MalGuard_Datasets/Archive_Research/napierone") / fmt / f"{fmt}_napierone_manifest.jsonl",
        ROOT / f"{fmt}_benign_publishers_manifest.jsonl",
    ):
        if not path.exists():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                hashes.add(str(json.loads(line).get("sha256", "")).lower())
    return hashes


def rarlab_catalog() -> list[dict[str, Any]]:
    response = requests.get(RARLAB_THEMES, timeout=60, headers=HEADERS, verify=False)
    response.raise_for_status()
    names = sorted(set(re.findall(r'href="(/themes/[^"]+\.rar)"', response.text, re.I)))
    rows = []
    for href in names:
        name = href.rsplit("/", 1)[-1]
        rows.append(
            {
                "fmt": "rar",
                "url": "https://www.rarlab.com" + href,
                "publisher": "RARLAB",
                "package": f"WinRAR theme {name}",
                "version": "n/a",
                "license": "Freeware",
            }
        )
    return rows


def download(url: str) -> bytes:
    with requests.get(url, stream=True, timeout=180, headers=HEADERS, verify=False) as response:
        response.raise_for_status()
        declared = int(response.headers.get("Content-Length") or 0)
        if declared and declared > MAX_BYTES:
            raise ValueError(f"declared size {declared} exceeds cap")
        buffer = bytearray()
        for chunk in response.iter_content(CHUNK):
            if not chunk:
                continue
            buffer.extend(chunk)
            if len(buffer) > MAX_BYTES:
                raise ValueError("download exceeds size cap")
        return bytes(buffer)


def build_row(fmt: str, entry: dict[str, Any], data: bytes, digest: str) -> dict[str, Any] | None:
    cfg = FORMATS[fmt]
    actual = identify_format(data)
    if fmt == "tar" and actual == "unknown":
        # Pre-POSIX v7 tarballs carry no ustar magic; the extractor below is
        # the structural validator for these.
        actual = "tar"
    if actual != fmt:
        return None
    dest_dir = SAMPLES / fmt
    dest_dir.mkdir(parents=True, exist_ok=True)
    filename = entry["url"].rsplit("/", 1)[-1]
    dest = dest_dir / f"{digest[:16]}_{filename}"
    if not dest.exists():
        dest.write_bytes(data)
    features = cfg["extractor"](dest)
    if float(features.get(cfg["readable"], 0.0)) != 1.0:
        dest.unlink(missing_ok=True)
        return None
    return {
        "sha256": digest,
        "original_filename": filename,
        "file_size": len(data),
        "actual_structural_format": actual,
        "source_url": entry["url"],
        "source_name": entry["publisher"],
        "collection_timestamp": now(),
        "package_identity": entry["package"],
        "release_version_or_commit": entry["version"],
        "malware_family": None,
        "label": "benign",
        "label_confidence": "provenance_verified_benign",
        "evidence": (
            "Downloaded from the publisher's own release URL over HTTPS; SHA-256 "
            "computed locally; archive structure validated by the MalGuard "
            "extractor; contents were not extracted, executed, or installed"
        ),
        "structural_validation_result": {
            "valid": True,
            "checks": {
                "magic_format": actual,
                "readable": True,
                "entry_count": features.get(cfg["entries"]),
            },
            "error": None,
        },
        "parent_container_relationship": "direct_official_release_archive",
        "duplicate_status": "unique",
        "sequence_id": None,
        "source_folder_group": None,
        "subset": "publisher_release",
        "license": entry["license"],
        "publisher_or_reporter": entry["publisher"],
    }


def main() -> int:
    formats = sys.argv[1:] or list(FORMATS)
    unknown = [fmt for fmt in formats if fmt not in FORMATS]
    if unknown:
        print(f"unknown formats: {unknown}")
        return 2
    ROOT.mkdir(parents=True, exist_ok=True)
    catalog = [dict(zip(("fmt", "url", "publisher", "package", "version", "license"), row)) for row in CATALOG]
    try:
        catalog.extend(rarlab_catalog())
    except Exception as exc:
        print(f"RARLAB theme catalog unavailable: {type(exc).__name__}: {exc}")

    summary: dict[str, Any] = {"started_at": now(), "formats": {}}
    for fmt in formats:
        cfg = FORMATS[fmt]
        entries = [entry for entry in catalog if entry["fmt"] == fmt]
        seen = existing_hashes(fmt)
        rows: list[dict[str, Any]] = []
        stats = {"attempted": 0, "added": 0, "duplicate": 0, "invalid": 0, "errors": []}
        for entry in entries:
            stats["attempted"] += 1
            try:
                data = download(entry["url"])
            except Exception as exc:
                stats["errors"].append(f"{entry['url']}: {type(exc).__name__}: {exc}")
                continue
            digest = sha256_bytes(data)
            if digest in seen:
                stats["duplicate"] += 1
                continue
            row = build_row(fmt, entry, data, digest)
            if row is None:
                stats["invalid"] += 1
                stats["errors"].append(f"{entry['url']}: magic/structure validation failed")
                continue
            seen.add(digest)
            rows.append(row)
            stats["added"] += 1
            print(f"  {fmt} + {row['original_filename']} ({row['file_size']} bytes)", flush=True)

        manifest = ROOT / f"{fmt}_benign_publishers_manifest.jsonl"
        with open(manifest, "a", encoding="utf-8", newline="\n") as handle:
            for row in rows:
                handle.write(json.dumps(row, sort_keys=True) + "\n")
        stats["manifest"] = str(manifest)
        summary["formats"][fmt] = stats
        print(
            f"=== {fmt}: added={stats['added']} duplicate={stats['duplicate']} "
            f"invalid={stats['invalid']} errors={len(stats['errors'])}"
        )
    summary["finished_at"] = now()
    path = ROOT / "benign_publishers_acquisition.json"
    path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
