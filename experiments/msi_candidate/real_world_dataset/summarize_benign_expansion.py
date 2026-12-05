"""Summarize the WinGet benign expansion selection and download outcomes.

The output is derived only from the selection file, the attempt log, and the raw
verified-download manifest.  It never re-downloads or re-labels anything.
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent
SELECTION = OUT / "winget_expansion_selection.json"
ATTEMPTS = OUT / "benign_expansion_attempts.jsonl"
VERIFIED = OUT / "winget_benign_msi.jsonl"
SUMMARY = OUT / "benign_expansion_summary.json"
FAILURES = OUT / "benign_expansion_failures.jsonl"


def load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def classify_failure(row: dict) -> str:
    status = row.get("status") or "unknown"
    if status == "skipped_too_large":
        return "size_cap"
    if status == "sha256_mismatch":
        return "sha256_mismatch"
    error = (row.get("error") or "").lower()
    if "404" in error:
        return "http_404"
    if "certificate_verify_failed" in error:
        return "tls_certificate"
    if "timed out" in error or "10060" in error:
        return "timeout_or_unreachable"
    if "connection" in error:
        return "connection_error"
    return status


def main() -> int:
    selection = json.loads(SELECTION.read_text(encoding="utf-8"))
    attempts = load_jsonl(ATTEMPTS)
    verified_rows = load_jsonl(VERIFIED)

    by_url: dict[str, dict] = {}
    for row in attempts:
        url = row.get("installer_url")
        if url:
            by_url[url] = row
    verified_by_url = {
        row.get("installer_url"): row for row in verified_rows if row.get("installer_url")
    }

    records = []
    status_counts: Counter[str] = Counter()
    failure_classes: Counter[str] = Counter()
    verified_selected = []
    architecture_counts: Counter[str] = Counter()
    package_verified: set[str] = set()
    package_selected: set[str] = set()
    selection_reasons: Counter[str] = Counter()
    for row in selection:
        package_selected.add(row.get("package_id"))
        selection_reasons[row.get("selection_reason") or "unknown"] += 1
        attempt = by_url.get(row.get("installer_url"))
        if attempt is None:
            status = "not_attempted"
        else:
            status = attempt.get("status") or "unknown"
        status_counts[status] += 1
        if status == "downloaded_verified":
            record = verified_by_url.get(row.get("installer_url"))
            sha = (record or {}).get("sha256") or (attempt or {}).get("sha256")
            verified_selected.append(
                {
                    "package_id": row.get("package_id"),
                    "package_version": row.get("package_version"),
                    "architecture": row.get("architecture"),
                    "sha256": sha,
                    "file_size_bytes": (record or attempt or {}).get("file_size_bytes"),
                    "installer_url": row.get("installer_url"),
                }
            )
            architecture_counts[row.get("architecture") or "unknown"] += 1
            package_verified.add(row.get("package_id"))
        elif attempt is not None:
            failure_classes[classify_failure(attempt)] += 1

        records.append(
            {
                "package_id": row.get("package_id"),
                "package_version": row.get("package_version"),
                "architecture": row.get("architecture"),
                "status": status,
                "failure_class": classify_failure(attempt) if attempt and status != "downloaded_verified" else None,
                "error": (attempt or {}).get("error"),
                "installer_url": row.get("installer_url"),
                "installer_sha256": row.get("installer_sha256"),
            }
        )

    with open(FAILURES, "w", encoding="utf-8") as handle:
        for record in records:
            if record["status"] != "downloaded_verified":
                handle.write(json.dumps(record, ensure_ascii=False) + "\n")

    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "selected_candidates": len(selection),
        "selected_unique_urls": len({r.get("installer_url") for r in selection}),
        "selected_unique_packages": len(package_selected),
        "selected_new_package_candidates": selection_reasons.get("new_package", 0),
        "attempted_unique_urls": len(by_url),
        "status_counts": dict(status_counts),
        "failure_classes": dict(failure_classes),
        "verified_unique_hashes": len({r["sha256"] for r in verified_selected if r.get("sha256")}),
        "verified_files": len(verified_selected),
        "verified_bytes": sum(r.get("file_size_bytes") or 0 for r in verified_selected),
        "verified_packages": len(package_verified),
        "verified_architectures": dict(architecture_counts),
        "verified": verified_selected,
        "failures_file": FAILURES.name,
    }
    SUMMARY.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(
        json.dumps(
            {k: result[k] for k in result if k not in ("verified",)},
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
