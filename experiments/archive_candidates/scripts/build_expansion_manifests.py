"""Build read-only, per-format baseline malicious manifests for the 2026-11-20 expansion mission.

Reads the preserved E: manifests, backfills malware_family from the MalwareBazaar
signature embedded in the existing evidence string, and writes per-format JSONL
snapshots under experiments/archive_candidates/malicious_dataset_expansion/manifests/.

No source manifest is modified, no sample binary is opened, and no row is counted
as newly acquired. The mission acquired zero new malicious samples because every
primary source was blocked by credentials or an unpublished password.
"""

from __future__ import annotations

import json
import re
import time
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SRC = Path(r"E:\MalGuard_Datasets\Archive_Research")
OUT = REPO / "experiments" / "archive_candidates" / "malicious_dataset_expansion" / "manifests"
FORMATS = ("zip", "rar", "7z", "tar", "gzip")
EXPECTED_MALICIOUS = {"zip": 100, "rar": 163, "7z": 43, "tar": 56, "gzip": 78}


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def family_from_evidence(evidence: str) -> str | None:
    match = re.search(r"signature=([^;]+)", evidence or "")
    if not match:
        return None
    value = match.group(1).strip()
    return None if not value or value.lower() == "none" else value


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    summary: dict = {
        "generated_at": now(),
        "mission": "2026-11-20_malicious_archive_expansion",
        "new_malicious_acquired": 0,
        "duplicates_skipped": 0,
        "invalid_samples": 0,
        "formats": {},
        "totals": {},
    }
    seen_hashes: dict[str, str] = {}

    for fmt in FORMATS:
        source = SRC / fmt / f"{fmt}_manifest.jsonl"
        rows = [
            json.loads(line)
            for line in source.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        malicious = [row for row in rows if row.get("label") == "malicious"]
        if len(malicious) != EXPECTED_MALICIOUS[fmt]:
            raise SystemExit(
                f"{fmt}: expected {EXPECTED_MALICIOUS[fmt]} malicious rows, found {len(malicious)}"
            )

        output_rows = []
        for row in malicious:
            sha = str(row.get("sha256") or "")
            if not sha:
                raise SystemExit(f"{fmt}: malicious row without sha256")
            if sha in seen_hashes:
                raise SystemExit(f"cross-format SHA-256 duplicate: {sha} in {fmt} and {seen_hashes[sha]}")
            seen_hashes[sha] = fmt

            family = family_from_evidence(str(row.get("evidence") or ""))
            enriched = dict(row)
            enriched.update(
                {
                    "malware_family": family,
                    "family_source": "malwarebazaar_signature" if family else "unavailable",
                    "repository_identifier": f"malwarebazaar:{sha}",
                    "publisher_or_reporter": None,
                    "original_sample_identifier": sha,
                    "acquisition_mission": "2026-11-20_malicious_archive_expansion",
                    "new_in_this_mission": False,
                    "baseline_manifest": str(source),
                    "notes": "Baseline sample preserved; not newly acquired in this mission.",
                }
            )
            output_rows.append(enriched)

        destination = OUT / f"{fmt}_malicious_baseline.jsonl"
        destination.write_text(
            "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in output_rows),
            encoding="utf-8",
        )

        families = Counter(row["malware_family"] or "UNKNOWN" for row in output_rows)
        known = sum(count for name, count in families.items() if name != "UNKNOWN")
        summary["formats"][fmt] = {
            "baseline_malicious": len(output_rows),
            "new_malicious": 0,
            "high_confidence": sum(1 for row in output_rows if row.get("label_confidence") == "high"),
            "medium_confidence": sum(1 for row in output_rows if row.get("label_confidence") == "medium"),
            "low_confidence": sum(1 for row in output_rows if row.get("label_confidence") == "low"),
            "known_family": known,
            "unknown_family": len(output_rows) - known,
            "unique_known_families": len([name for name in families if name != "UNKNOWN"]),
            "top_families": families.most_common(10),
            "source_counts": dict(Counter(str(row.get("source_name")) for row in output_rows)),
            "sha256_unique": len({row["sha256"] for row in output_rows}) == len(output_rows),
            "output": str(destination),
        }

    totals = summary["formats"]
    summary["totals"] = {
        "baseline_malicious": sum(item["baseline_malicious"] for item in totals.values()),
        "new_malicious": 0,
        "high_confidence": sum(item["high_confidence"] for item in totals.values()),
        "medium_confidence": sum(item["medium_confidence"] for item in totals.values()),
        "low_confidence": sum(item["low_confidence"] for item in totals.values()),
        "known_family": sum(item["known_family"] for item in totals.values()),
        "unknown_family": sum(item["unknown_family"] for item in totals.values()),
        "unique_sha256": len(seen_hashes),
    }
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary["totals"], indent=2))
    print(f"wrote {len(FORMATS)} per-format manifests to {OUT}")


if __name__ == "__main__":
    main()
