"""Combine the MalwareBazaar and external-public malicious manifests.

The two source manifests are treated as immutable evidence.  This script only
builds a deduplicated view used for readiness counting and reporting.  A hash
that appears in both manifests is a hard error unless the labels agree, because
silently merging conflicting labels would corrupt the dataset.
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent
SOURCES = [
    ("malwarebazaar", OUT / "malicious_manifest.jsonl"),
    ("external_public", OUT / "external_malicious_manifest.jsonl"),
]
COMBINED = OUT / "combined_malicious_manifest.jsonl"


def load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def main() -> int:
    by_hash: dict[str, dict] = {}
    source_rows: Counter[str] = Counter()
    origin_counts: Counter[str] = Counter()
    duplicates_removed = 0
    for origin, path in SOURCES:
        for row in load_jsonl(path):
            sha = (row.get("sha256") or "").lower()
            if not sha:
                raise SystemExit(f"{path.name}: record without sha256")
            if row.get("label") != "malicious":
                raise SystemExit(f"{path.name}: {sha} is not labeled malicious")
            source_rows[origin] += 1
            existing = by_hash.get(sha)
            if existing:
                if existing.get("label") != row.get("label"):
                    raise SystemExit(f"conflicting labels for {sha}")
                duplicates_removed += 1
                continue
            enriched = dict(row)
            enriched["sha256"] = sha
            enriched["manifest_origin"] = origin
            by_hash[sha] = enriched
            origin_counts[origin] += 1

    rows = sorted(by_hash.values(), key=lambda r: r["sha256"])
    with open(COMBINED, "w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    families = Counter(r.get("family") or "unattributed" for r in rows)
    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sources": {origin: str(path.name) for origin, path in SOURCES},
        "source_records": dict(source_rows),
        "source_unique_contributions": dict(origin_counts),
        "unique_confirmed": len(rows),
        "duplicates_removed": duplicates_removed,
        "families": dict(families),
        "family_count": len(families),
        "bytes": sum(r.get("file_size_bytes") or 0 for r in rows),
        "validation_methods": dict(
            Counter(
                (r.get("format") or {}).get("validation_method") or "inspect_msi_file"
                for r in rows
            )
        ),
        "output": COMBINED.name,
    }
    (OUT / "combined_malicious_summary.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
