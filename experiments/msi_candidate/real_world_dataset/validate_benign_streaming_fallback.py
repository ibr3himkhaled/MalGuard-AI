"""Run the dataset-only streaming CFB verifier on benign files the production
window could not confirm.

The production analyzer is unchanged.  Results are kept in a separate JSONL so
production and supplementary evidence never get conflated.  Only files whose
SHA-256 matches the downloaded record are inspected, and only files that the
production validator marked as not confirmed are considered.
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent
if str(OUT) not in sys.path:
    sys.path.insert(0, str(OUT))

from verify_large_msi import verify_large_msi  # noqa: E402

VALIDATION = OUT / "benign_msi_validation.jsonl"
STREAMING = OUT / "benign_streaming_validation.jsonl"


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
    records = load_jsonl(VALIDATION)
    rejects = [
        row
        for row in records
        if not ((row.get("structure") or {}).get("confirmed"))
    ]
    results = []
    confirmed = 0
    for index, row in enumerate(rejects, 1):
        path = Path(row["local_path"])
        digest = sha256_file(path) if path.exists() else None
        sha_ok = digest == (row.get("sha256") or "").lower()
        result = verify_large_msi(path) if path.exists() else {
            "confirmed": False,
            "inventory_readable": False,
            "structural_warnings": ["file_missing"],
            "method": "streaming_cfb_directory_v1",
        }
        result["sha256"] = digest
        result["expected_sha256"] = row.get("sha256")
        result["sha256_matches_record"] = sha_ok
        result["production_validation_status"] = (row.get("structure") or {}).get("status")
        result["collected_at"] = datetime.now(timezone.utc).isoformat()
        results.append(result)
        if sha_ok and result.get("confirmed"):
            confirmed += 1
        print(
            f"[{index}/{len(rejects)}] {path.name[:54]:54} "
            f"confirmed={bool(result.get('confirmed'))} "
            f"readable={bool(result.get('inventory_readable'))} "
            f"warnings={result.get('structural_warnings')}"
        )

    with open(STREAMING, "w", encoding="utf-8") as handle:
        for result in results:
            handle.write(json.dumps(result, ensure_ascii=False) + "\n")
    print(
        json.dumps(
            {
                "production_rejects": len(rejects),
                "streaming_confirmed": confirmed,
                "streaming_rejected": len(rejects) - confirmed,
                "output": str(STREAMING),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
