"""Fetch the NapierOne document-format subsets selected for the document-type sprint.

    python -m scripts.datasets.fetch_napierone_documents

NapierOne (simonrdavies/NapierOne, GitHub) is served publicly from the AWS Open
Data S3 bucket ``napierone.com`` (region ``eu-north-1``). Each file type is a
separate archive per cardinality tier; this sprint uses the ``small`` tier,
1,000 real-world examples per type, for the nine document formats that are both
in the sprint's class list and actually present in NapierOne:

    DOC, DOCX, ODS, OXPS, PDF, PPT, PPTX, XLS, XLSX

(DOCM/XLSM/PPTM/RTF/ODT/ODP are *not* shipped by NapierOne and so are excluded
from the first candidate rather than fabricated: see
docs/ml/DOCUMENT_TYPE_CLASSIFICATION_REPORT.md section 2.)

Each archive is downloaded into ``datasets/napierone_documents/raw/`` as the
S3 object with its original name. Downloads are resumable (a ``.part`` file is
continued with an HTTP Range request), a SHA-256 is computed while streaming,
and the publisher's *own* published archive digest is fetched from the
accompanying ``*-small_zip_hashes.txt`` and compared. Everything is recorded in
``PROVENANCE.json`` next to the archives. Nothing here unzips a file to disk,
runs a sample, or renders a document: the bytes are only ever streamed to disk
under the destination directory.

Expected sizes (from the S3 bucket listing) pin completeness, because a file of
any other length cannot be the published archive even when it happens to have
the same path:

    DOC 145,990,003     DOCX 343,477,392     ODS 326,262,048
    OXPS 2,189,646,962  PDF 1,009,183,011    PPT 2,102,959,991
    PPTX 2,761,644,052  XLS 127,314,754      XLSX 452,398,076
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

import requests

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

#: Bucket + object prefix used by the AWS Open Data distribution of NapierOne.
#: Path-style addressing is required: the bucket name contains a dot, so
#: virtual-host style fails TLS certificate validation for that domain.
S3_BASE = "https://s3.eu-north-1.amazonaws.com/napierone.com/NapierOne/Data"
DATASET_NAME = "simonrdavies/NapierOne (AWS Open Data: s3://napierone.com eu-north-1)"
DATASET_README = "https://github.com/simonrdavies/NapierOne"
LICENSE = (
    "Edinburgh Napier University License Agreement (MIT-style, permissive; the "
    "dataset README requires attribution when any part of the dataset is used) "
    "plus per-subset license and attribution requirements documented in each "
    "subset's accompanying description pdf"
)

#: The nine selected document formats. Order is deterministic and is the class
#: order the classifier uses everywhere else in this sprint.
SUBSETS: tuple[tuple[str, str, int], ...] = (
    # (type, S3 key, expected_bytes)
    ("doc", "DOC", 145_990_003),
    ("docx", "DOCX", 343_477_392),
    ("ods", "ODS", 326_262_048),
    ("oxps", "OXPS", 2_189_646_962),
    ("pdf", "PDF", 1_009_183_011),
    ("ppt", "PPT", 2_102_959_991),
    ("pptx", "PPTX", 2_761_644_052),
    ("xls", "XLS", 127_314_754),
    ("xlsx", "XLSX", 452_398_076),
)

DEFAULT_DEST = REPO_ROOT / "datasets" / "napierone_documents" / "raw"
CHUNK = 8 * 1024 * 1024
MAX_ATTEMPTS = 3
#: The publisher's per-archive hash report is a plain-text table; this is the
#: SHA-256 row. A row that cannot be parsed is recorded as unavailable rather
#: than silently trusted.
PUBLISHED_SHA256_RE = re.compile(r"SHA256\s+\d+\s+([0-9a-f]{64})", re.IGNORECASE)


def _published_sha256(type_key: str) -> tuple[str | None, str | None]:
    """Fetch the publisher's published SHA-256 for an archive.

    Returns ``(sha256, url)``. A download or parse failure returns
    ``(None, url)`` -- the fetch must not fail because a *provenance aide* is
    unreachable, but the record must say the comparison did not happen.
    """
    url = f"{S3_BASE}/{type_key}/{type_key}-small_zip_hashes.txt"
    try:
        resp = requests.get(url, timeout=(30, 60))
        resp.raise_for_status()
        text = resp.content.decode("utf-8", errors="replace")
        match = PUBLISHED_SHA256_RE.search(text)
        if not match:
            return None, url
        return match.group(1).lower(), url
    except requests.RequestException:
        return None, url


def fetch_archive(
    type_name: str, type_key: str, expected_bytes: int, dest: Path
) -> dict[str, object]:
    """Download one archive (resumable), hashing while streaming."""
    final = dest / f"{type_key}-small.zip"
    partial = dest / f"{type_key}-small.zip.part"
    url = f"{S3_BASE}/{type_key}/{type_key}-small.zip"

    def column(level: int, message: str) -> None:
        print(f"   {'  ' * level}{message}", flush=True)

    if final.exists() and final.stat().st_size == expected_bytes:
        column(0, f"[{type_name}] already present ({expected_bytes:,} bytes); verifying digest")
        digest = hashlib.sha256()
        with final.open("rb") as handle:
            while chunk := handle.read(CHUNK):
                digest.update(chunk)
        return _archive_record(type_name, url, final, expected_bytes, digest.hexdigest())

    attempt = 0
    start = partial.stat().st_size if partial.exists() else 0
    while attempt < MAX_ATTEMPTS:
        attempt += 1
        headers = {"Accept-Encoding": "identity"}
        if start:
            headers["Range"] = f"bytes={start}-"
        column(0, f"[{type_name}] attempt {attempt}/{MAX_ATTEMPTS} resuming at {start:,} bytes")
        try:
            with requests.get(
                url, stream=True, timeout=(30, 120), headers=headers
            ) as resp:
                resp.raise_for_status()
                if start and resp.status_code != 206:
                    column(1, "server ignored Range; restarting from byte 0")
                    start = 0
                digest = hashlib.sha256()
                if start:
                    with partial.open("rb") as handle:
                        while chunk := handle.read(CHUNK):
                            digest.update(chunk)

                written = start
                started = time.time()
                with partial.open("ab" if start else "wb") as handle:
                    for chunk in resp.iter_content(CHUNK):
                        if not chunk:
                            continue
                        handle.write(chunk)
                        digest.update(chunk)
                        written += len(chunk)
                        if (written // (256 * 1024 * 1024)) != (
                            (written - len(chunk)) // (256 * 1024 * 1024)
                        ):
                            elapsed = max(time.time() - started, 0.001)
                            rate = (written - start) / elapsed / 1e6
                            column(
                                1,
                                f"{written:,} / {expected_bytes:,} bytes "
                                f"({rate:.1f} MB/s)",
                            )
                if written != expected_bytes:
                    raise requests.ConnectionError(
                        f"incomplete: {written:,} bytes, expected {expected_bytes:,}"
                    )
                partial.replace(final)
                return _archive_record(
                    type_name, url, final, expected_bytes, digest.hexdigest()
                )
        except requests.RequestException as exc:
            if attempt >= MAX_ATTEMPTS:
                raise SystemExit(
                    f"[{type_name}] download failed after {MAX_ATTEMPTS} attempts: {exc}"
                )
            column(1, f"transient failure ({exc}); retrying")
            time.sleep(2)

    raise RuntimeError(f"[{type_name}] unreachable")  # pragma: no cover


def _archive_record(
    type_name: str, url: str, final: Path, expected_bytes: int, sha256: str
) -> dict[str, object]:
    return {
        "type": type_name,
        "name": final.name,
        "url": url,
        "path": str(final.relative_to(REPO_ROOT)),
        "bytes": final.stat().st_size,
        "expected_bytes": expected_bytes,
        "sha256": sha256,
        "retrieved_utc": datetime.now(timezone.utc).isoformat(),
    }


def fetch(dest: Path, *, quiet: bool = False, strict_hashes: bool = False) -> dict[str, object]:
    """Download every selected subset and write the provenance record."""
    dest.mkdir(parents=True, exist_ok=True)
    record_path = dest / "PROVENANCE.json"

    archives: dict[str, dict[str, object]] = {}
    size_total = 0
    for type_name, type_key, expected_bytes in SUBSETS:
        if not quiet:
            print(f"[{type_name}] fetching", flush=True)
        start = time.time()
        record = fetch_archive(type_name, type_key, expected_bytes, dest)
        size_total += int(record["bytes"])

        published, hash_url = _published_sha256(type_key)
        record["publisher_sha256"] = published
        record["publisher_sha256_url"] = hash_url
        record["publisher_sha256_match"] = None if published is None else (
            published == record["sha256"]
        )
        if published is not None and published != record["sha256"]:
            message = (
                f"[{type_name}] local sha256 {record['sha256']} does not match "
                f"publisher's published {published}"
            )
            if strict_hashes:
                raise SystemExit(message)
            if not quiet:
                print(f"   WARNING: {message}", flush=True)
        if not quiet:
            print(
                f"   {record['bytes']:,} bytes in "
                f"{max(time.time() - start, 0.001):.1f}s "
                f"sha256={record['sha256'][:16]}… "
                f"publisher_hash={record['publisher_sha256_match']}",
                flush=True,
            )
        archives[type_name] = record

    payload: dict[str, object] = {
        "dataset": DATASET_NAME,
        "readme": DATASET_README,
        "license": LICENSE,
        "tier": "small (1,000 files per type)",
        "archive_count": len(archives),
        "bytes_total": size_total,
        "source_pattern": f"{S3_BASE}/<TYPE>/<TYPE>-small.zip",
        "integrity_policy": (
            "downloaded from AWS Open Data S3 bucket with the object names "
            "published in the NapierOne dataset structure; every archive's byte "
            "length is pinned to the bucket listing and its SHA-256 is compared "
            "with the publisher's published per-archive hash where that file is "
            "parseable"
        ),
        "retrieved_utc": datetime.now(timezone.utc).isoformat(),
        "archives": archives,
    }
    record_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if not quiet:
        print(
            f"provenance written to {record_path} "
            f"({size_total:,} bytes across {len(archives)} archives)",
            flush=True,
        )
    return payload


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dest", type=Path, default=DEFAULT_DEST)
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument(
        "--strict-hashes",
        action="store_true",
        help="fail on a publisher-hash mismatch instead of recording it",
    )
    args = parser.parse_args(argv)
    fetch(args.dest, quiet=args.quiet, strict_hashes=args.strict_hashes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
