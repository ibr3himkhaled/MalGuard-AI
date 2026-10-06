"""Fetch the PowerShell script corpus selected for the script ML foundation sprint.

    python -m scripts.datasets.fetch_powershell_corpus

Streams ``ast_ps1_by_label.tar.gz`` from Hugging Face to
``datasets/powershell/raw/``. The download is resumable: a partial ``.part``
file is continued with an HTTP Range request rather than restarted, because the
archive is ~4.85 GiB and a dropped connection should not cost the whole fetch.

The bytes are treated strictly as data. Nothing here extracts to a location where
anything could execute it, and nothing here runs a sample: the archive is only
ever decompressed by ``tarfile`` in the training pipeline, member by member, in
memory.

Provenance (source URL, byte length, SHA-256) is written next to the download so
the dataset has an identity a later run can verify instead of trusting that the
file on disk is still the file that was fetched.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

import requests

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

#: The dataset selected by the discovery phase (see
#: docs/ml/SCRIPT_ML_FOUNDATION_REPORT.md section 2 for why).
DATASET_URL = (
    "https://huggingface.co/datasets/wwe123/Benign_and_malicious_PowerShell_scripts"
    "/resolve/main/ast_ps1_by_label.tar.gz"
)
DATASET_NAME = "wwe123/Benign_and_malicious_PowerShell_scripts"
#: Published size of the archive; a file of any other length is incomplete.
EXPECTED_BYTES = 5_211_688_057
DEFAULT_DEST = REPO_ROOT / "datasets" / "powershell" / "raw"
CHUNK = 8 * 1024 * 1024


def fetch(dest: Path, *, quiet: bool = False) -> dict[str, object]:
    """Download the archive to ``dest``, resuming any partial file."""
    dest.mkdir(parents=True, exist_ok=True)
    final = dest / "ast_ps1_by_label.tar.gz"
    partial = final.with_suffix(final.suffix + ".part")
    record = dest / "PROVENANCE.json"

    def log(message: str) -> None:
        if not quiet:
            print(message, flush=True)

    log(f"source          : {DATASET_URL}")

    if final.exists() and final.stat().st_size == EXPECTED_BYTES:
        log("already present : verifying digest only")
        digest = hashlib.sha256()
        with final.open("rb") as handle:
            while chunk := handle.read(CHUNK):
                digest.update(chunk)
        payload = _record(digest.hexdigest(), final)
        record.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        log(f"sha256          : {payload['sha256']}")
        return payload

    start = partial.stat().st_size if partial.exists() else 0
    headers = {"Accept-Encoding": "identity"}
    if start:
        headers["Range"] = f"bytes={start}-"
    log(f"destination     : {final}")
    log(f"resuming at     : {start:,} bytes")

    with requests.get(DATASET_URL, stream=True, timeout=(30, 120), headers=headers) as resp:
        resp.raise_for_status()
        # A server that ignores Range answers 200; the prefix must then be
        # discarded or the concatenation would not be the published archive.
        if start and resp.status_code != 206:
            log("server ignored Range; restarting from byte 0")
            start = 0

        # Hash the bytes already on disk first, so the resumed file is still
        # hashed from byte 0 rather than only from where this run began.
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
                if not quiet and (written // (256 * 1024 * 1024)) != (
                    (written - len(chunk)) // (256 * 1024 * 1024)
                ):
                    elapsed = max(time.time() - started, 0.001)
                    rate = (written - start) / elapsed / 1e6
                    log(f"  {written:,} / {EXPECTED_BYTES:,} bytes ({rate:.1f} MB/s)")

    if written != EXPECTED_BYTES:
        raise SystemExit(
            f"incomplete download: {written:,} bytes, expected {EXPECTED_BYTES:,}; "
            "re-run this command to resume"
        )

    partial.replace(final)
    payload = _record(digest.hexdigest(), final)
    record.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    log(f"bytes           : {payload['bytes']:,}")
    log(f"sha256          : {payload['sha256']}")
    log(f"provenance      : {record}")
    return payload


def _record(sha256: str, final: Path) -> dict[str, object]:
    return {
        "dataset": DATASET_NAME,
        "source": DATASET_URL,
        "path": str(final.relative_to(REPO_ROOT)),
        "bytes": final.stat().st_size,
        "sha256": sha256,
        "retrieved_utc": datetime.now(timezone.utc).isoformat(),
        "expected_bytes": EXPECTED_BYTES,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dest", type=Path, default=DEFAULT_DEST)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)
    fetch(args.dest, quiet=args.quiet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
