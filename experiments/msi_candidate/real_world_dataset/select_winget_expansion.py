"""Select new WinGet MSI candidates for benign dataset expansion.

Selection policy:
1. every package with no admitted benign sample gets its newest remaining
   version first;
2. additional versions are added round-robin across packages, never more than
   ``--max-per-package`` in total, so one product cannot dominate the set;
3. hashes already downloaded or admitted are never selected again;
4. only WinGet entries declared ``InstallerType: msi`` are considered.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

OUT = Path(__file__).resolve().parent
DEFAULT_MANIFESTS = OUT / "winget_msi_manifests.json"
DEFAULT_DOWNLOADED = OUT / "winget_benign_msi.jsonl"
DEFAULT_ADMITTED = OUT / "benign_manifest.jsonl"
DEFAULT_SELECTION = OUT / "winget_expansion_selection.json"
DEFAULT_SUMMARY = OUT / "winget_expansion_selection_summary.json"

SKIP_HOSTS = {"app.actifile.com"}


def load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def version_key(version: str) -> tuple:
    parts = re.split(r"[^0-9A-Za-z]+", str(version or ""))
    key = []
    for part in parts:
        if part.isdigit():
            key.append((0, int(part)))
        elif part:
            key.append((1, part.lower()))
    return tuple(key)


def host_of(url: str) -> str:
    match = re.match(r"https?://([^/]+)", url or "")
    return (match.group(1).lower() if match else "")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifests", type=Path, default=DEFAULT_MANIFESTS)
    parser.add_argument("--downloaded", type=Path, default=DEFAULT_DOWNLOADED)
    parser.add_argument("--admitted", type=Path, default=DEFAULT_ADMITTED)
    parser.add_argument("--out", type=Path, default=DEFAULT_SELECTION)
    parser.add_argument("--summary", type=Path, default=DEFAULT_SUMMARY)
    parser.add_argument("--target", type=int, default=140)
    parser.add_argument("--max-per-package", type=int, default=3)
    args = parser.parse_args()

    manifests = json.loads(args.manifests.read_text(encoding="utf-8"))
    downloaded = {
        str(row.get("sha256") or "").lower()
        for row in load_jsonl(args.downloaded)
        if row.get("sha256")
    }
    admitted_rows = load_jsonl(args.admitted)
    admitted = {str(row.get("sha256") or "").lower() for row in admitted_rows}
    admitted_packages = {
        row.get("package_id") for row in admitted_rows if row.get("package_id")
    }

    by_package: dict[str, list[dict]] = defaultdict(list)
    for row in manifests:
        if str(row.get("installer_type") or "").lower() != "msi":
            continue
        if host_of(row.get("installer_url") or "") in SKIP_HOSTS:
            continue
        by_package[row.get("package_id") or ""].append(row)

    known = downloaded | admitted
    available: dict[str, list[dict]] = {}
    for package_id, rows in by_package.items():
        unique = {}
        for row in rows:
            digest = str(row.get("installer_sha256") or "").lower()
            if not digest or digest in known or digest in unique:
                continue
            unique[digest] = row
        if unique:
            available[package_id] = sorted(
                unique.values(),
                key=lambda row: (version_key(row.get("package_version", "")), row.get("architecture") or ""),
                reverse=True,
            )

    selected: list[dict] = []
    selected_hashes: set[str] = set()
    per_package: Counter = Counter()

    def take(row: dict, reason: str) -> bool:
        digest = str(row.get("installer_sha256") or "").lower()
        package_id = row.get("package_id") or ""
        if not digest or digest in selected_hashes:
            return False
        if per_package[package_id] >= args.max_per_package:
            return False
        selected_hashes.add(digest)
        per_package[package_id] += 1
        selected.append(
            {
                "package_id": package_id,
                "package_version": row.get("package_version"),
                "publisher": row.get("publisher"),
                "architecture": row.get("architecture"),
                "scope": row.get("scope"),
                "installer_url": row.get("installer_url"),
                "installer_sha256": digest,
                "manifest_path": row.get("manifest_path"),
                "selection_reason": reason,
            }
        )
        return True

    # First pass: newest remaining version for packages with no admitted sample.
    unrepresented = sorted(
        (package for package in available if package not in admitted_packages),
        key=lambda package: (available[package][0].get("publisher") or "", package),
    )
    for package_id in unrepresented:
        if len(selected) >= args.target:
            break
        take(available[package_id][0], "new_package")

    # Additional passes: round-robin so breadth wins over repeated versions.
    for pass_index in range(1, args.max_per_package):
        if len(selected) >= args.target:
            break
        for package_id in sorted(available):
            if len(selected) >= args.target:
                break
            rows = available[package_id]
            if pass_index >= len(rows):
                continue
            take(rows[pass_index], "additional_version")

    # Fill any remaining slots from packages still under their cap.
    if len(selected) < args.target:
        for package_id in sorted(available):
            if len(selected) >= args.target:
                break
            for row in available[package_id]:
                if len(selected) >= args.target:
                    break
                take(row, "fill_version")

    args.out.write_text(
        json.dumps(selected, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    summary = {
        "manifests_scanned": len(manifests),
        "unique_manifest_hashes": len(
            {str(row.get("installer_sha256") or "").lower() for row in manifests}
        ),
        "packages_in_manifest": len(by_package),
        "already_downloaded_unique": len(downloaded),
        "already_admitted_unique": len(admitted),
        "admitted_packages": len(admitted_packages),
        "packages_with_remaining_hashes": len(available),
        "selected_total": len(selected),
        "selected_unique": len(selected_hashes),
        "selected_packages": len(per_package),
        "selection_reason_counts": dict(Counter(r["selection_reason"] for r in selected)),
        "architecture_counts": dict(Counter(r.get("architecture") or "unknown" for r in selected)),
        "top_packages": per_package.most_common(15),
        "new_package_candidates": len(unrepresented),
        "target": args.target,
        "max_per_package": args.max_per_package,
    }
    args.summary.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    print(f"\nSelection: {args.out}")
    print(f"Summary: {args.summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
