"""Append newly admitted benign records without rewriting existing ones.

`build_benign_manifest.py` regenerates the full admitted set from raw evidence.
This script snapshots the pre-expansion manifest and produces the canonical
manifest as: every original record unchanged, followed by new records.  It also
verifies that no original hash disappeared and that no hash changed label.
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent
MANIFEST = OUT / "benign_manifest.jsonl"
BASELINE = OUT / "benign_manifest_baseline_2026-11-19.jsonl"
EXPANDED = OUT / "benign_manifest_expanded.jsonl"


def load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def main() -> int:
    if not BASELINE.exists():
        raise SystemExit(
            f"Missing baseline snapshot {BASELINE.name}; refusing to rewrite the manifest"
        )
    baseline = load_jsonl(BASELINE)
    expanded = load_jsonl(EXPANDED)
    baseline_by_hash = {r["sha256"].lower(): r for r in baseline if r.get("sha256")}
    expanded_by_hash = {r["sha256"].lower(): r for r in expanded if r.get("sha256")}

    missing = sorted(set(baseline_by_hash) - set(expanded_by_hash))
    if missing:
        raise SystemExit(f"Baseline records missing from expanded manifest: {missing}")
    for sha, old in baseline_by_hash.items():
        new = expanded_by_hash[sha]
        if old.get("label") != new.get("label") or old.get("confidence") != new.get("confidence"):
            raise SystemExit(f"Baseline label/confidence changed for {sha}")

    merged = [baseline_by_hash[sha] for sha in sorted(baseline_by_hash)]
    new_records = [
        expanded_by_hash[sha]
        for sha in sorted(set(expanded_by_hash) - set(baseline_by_hash))
    ]
    merged.extend(new_records)
    with open(MANIFEST, "w", encoding="utf-8") as handle:
        for row in merged:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")

    packages = {r.get("package_id") for r in merged if r.get("package_id")}
    new_packages = {r.get("package_id") for r in new_records if r.get("package_id")}
    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "baseline_records": len(baseline),
        "expanded_records": len(expanded),
        "new_records": len(new_records),
        "merged_records": len(merged),
        "baseline_preserved_unchanged": True,
        "unique_packages": len(packages),
        "new_packages": len(new_packages - {r.get("package_id") for r in baseline if r.get("package_id")}),
        "confidence_counts": dict(Counter(r.get("confidence") for r in merged)),
        "bytes": sum(r.get("file_size_bytes") or 0 for r in merged),
        "baseline_file": BASELINE.name,
    }
    (OUT / "benign_manifest_merge_summary.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
