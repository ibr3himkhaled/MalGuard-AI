"""Download selected WinGet MSI installers with integrity and size guards.

Every file is streamed to a temporary path, hashed while downloading, capped at
``--max-bytes`` before it can fill the disk, verified against the manifest
SHA-256, and only then renamed into the benign corpus.  Raw download attempts
are appended to a separate JSONL so failures stay auditable.  Structural
admission is a later, independent step (``validate_benign_msis.py``).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

socket.setdefaulttimeout(60)
USER_AGENT = "MalGuard-MSI-Research/1.0"
CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

OUT = Path(__file__).resolve().parent
DEFAULT_SELECTION = OUT / "winget_expansion_selection.json"
DEFAULT_CORPUS = Path("D:/MalGuard_Datasets/MSI_Research/benign")
DEFAULT_MANIFEST = OUT / "winget_benign_msi.jsonl"
DEFAULT_ATTEMPTS = OUT / "benign_expansion_attempts.jsonl"
MAX_BYTES_DEFAULT = 300 * 1024 * 1024


def safe_print(message: str) -> None:
    sys.stdout.buffer.write(
        str(message).encode("utf-8", errors="replace") + b"\n"
    )
    sys.stdout.buffer.flush()


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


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


def safe_file_name(url: str, digest: str) -> str:
    raw = urllib.parse.unquote(urllib.parse.urlparse(url).path.rsplit("/", 1)[-1])
    raw = raw.strip() or f"{digest[:16]}.msi"
    stem = re.sub(r"[^0-9A-Za-z._-]+", "_", raw)
    if not stem.lower().endswith(".msi"):
        stem += ".msi"
    return f"{digest[:16]}_{stem[:120]}"


def head_size(url: str) -> tuple[int | None, str | None]:
    request = urllib.request.Request(
        url, method="HEAD", headers={"User-Agent": USER_AGENT}
    )
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            length = response.headers.get("Content-Length")
            return (int(length) if length and length.isdigit() else None, None)
    except Exception as exc:  # noqa: BLE001
        return None, f"{type(exc).__name__}: {exc}"


def download(
    url: str, expected_sha256: str, corpus: Path, max_bytes: int
) -> dict:
    corpus.mkdir(parents=True, exist_ok=True)
    expected = expected_sha256.lower()
    final = corpus / safe_file_name(url, expected)
    if final.exists():
        try:
            if sha256_file(final) == expected:
                return {
                    "status": "exists_verified",
                    "path": final,
                    "size": final.stat().st_size,
                }
        except OSError:
            pass

    temp = corpus / f".{expected[:16]}.{os.getpid()}.part"
    digest = hashlib.sha256()
    total = 0
    try:
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(request, timeout=90) as response:
            declared = response.headers.get("Content-Length")
            if declared and declared.isdigit() and int(declared) > max_bytes:
                return {
                    "status": "skipped_too_large",
                    "http_status": getattr(response, "status", None),
                    "declared_bytes": int(declared),
                    "max_bytes": max_bytes,
                }
            with open(temp, "wb") as handle:
                while True:
                    chunk = response.read(1 << 20)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise ValueError(
                            f"download exceeded max_bytes {max_bytes}"
                        )
                    digest.update(chunk)
                    handle.write(chunk)
        actual = digest.hexdigest()
        if actual != expected:
            return {
                "status": "sha256_mismatch",
                "actual_sha256": actual,
                "expected_sha256": expected,
                "size": total,
            }
        with open(temp, "rb") as handle:
            magic = handle.read(8)
        if magic != CFB_MAGIC:
            return {
                "status": "rejected_non_cfb",
                "first_bytes": magic.hex(),
                "size": total,
            }
        temp.replace(final)
        return {
            "status": "downloaded_verified",
            "path": final,
            "size": total,
            "sha256": actual,
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "download_failed",
            "error": f"{type(exc).__name__}: {exc}",
            "size": total,
        }
    finally:
        if temp.exists():
            try:
                temp.unlink()
            except OSError:
                pass


def append_jsonl(path: Path, record: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--selection", type=Path, default=DEFAULT_SELECTION)
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--attempts", type=Path, default=DEFAULT_ATTEMPTS)
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--limit", type=int, default=0, help="0 means all remaining")
    parser.add_argument("--max-bytes", type=int, default=MAX_BYTES_DEFAULT)
    parser.add_argument("--dry-run", action="store_true", help="HEAD size check only")
    args = parser.parse_args()

    selected = json.loads(args.selection.read_text(encoding="utf-8"))
    existing = {
        str(row.get("sha256") or "").lower()
        for row in load_jsonl(args.manifest)
    }
    batch = selected[args.offset :]
    if args.limit:
        batch = batch[: args.limit]

    counts: dict[str, int] = {}
    for index, row in enumerate(batch, 1):
        digest = str(row.get("installer_sha256") or "").lower()
        label = f"[{args.offset + index}/{len(selected)}] {row.get('package_id')} v{row.get('package_version')}"
        if digest in existing:
            counts["skipped_existing"] = counts.get("skipped_existing", 0) + 1
            safe_print(f"{label}: already downloaded")
            continue

        size, head_error = head_size(row["installer_url"])
        if args.dry_run:
            safe_print(f"{label}: HEAD size={size} error={head_error}")
            counts["dry_run_checked"] = counts.get("dry_run_checked", 0) + 1
            continue
        if size is not None and size > args.max_bytes:
            record = {
                "collected_at": now(),
                "status": "skipped_too_large",
                "package_id": row.get("package_id"),
                "package_version": row.get("package_version"),
                "installer_url": row["installer_url"],
                "installer_sha256": digest,
                "declared_bytes": size,
                "max_bytes": args.max_bytes,
            }
            append_jsonl(args.attempts, record)
            counts["skipped_too_large"] = counts.get("skipped_too_large", 0) + 1
            safe_print(f"{label}: SKIP {size} bytes > cap")
            continue

        safe_print(f"{label}: downloading ({size if size is not None else 'size unknown'} bytes)")
        result = download(
            row["installer_url"], digest, args.corpus, args.max_bytes
        )
        record = {
            "collected_at": now(),
            "status": result["status"],
            "package_id": row.get("package_id"),
            "package_version": row.get("package_version"),
            "publisher": row.get("publisher"),
            "architecture": row.get("architecture"),
            "scope": row.get("scope"),
            "installer_url": row["installer_url"],
            "installer_sha256": digest,
            "selection_reason": row.get("selection_reason"),
            "manifest_path": row.get("manifest_path"),
            **{k: v for k, v in result.items() if k != "path"},
        }
        if "path" in result:
            path = result["path"]
            record["file_name"] = path.name
            record["file_size_bytes"] = path.stat().st_size
            record["local_path"] = str(path)
            record["sha256"] = digest
            record["verified_sha256"] = result.get("sha256") or sha256_file(path)
            record["source"] = "winget"
            record["label"] = "benign_candidate"
            record["confidence"] = "pending_structural_validation"
            record["note"] = (
                "Downloaded from WinGet upstream publisher URL; SHA-256 verified; "
                "CFB magic checked; structural admission pending"
            )
            existing.add(digest)
            append_jsonl(args.manifest, record)
        append_jsonl(args.attempts, record)
        counts[result["status"]] = counts.get(result["status"], 0) + 1
        safe_print(f"  -> {result['status']} {result.get('size', '')}")
        time.sleep(0.4)

    safe_print("")
    safe_print(f"Batch counts: {json.dumps(counts, sort_keys=True)}")
    safe_print(f"Attempts: {args.attempts}")
    safe_print(f"Raw manifest: {args.manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
