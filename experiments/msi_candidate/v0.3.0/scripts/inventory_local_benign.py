"""Inventory locally installed MSI packages as a cross-source benign candidate set.

This is a read-only inventory.  It enumerates MSI files that already exist on
the analysis host (Windows Installer cache, Package Cache, Program Files),
filters to the production <=50 MiB envelope, computes SHA-256, performs the
bounded structural inspection and 97-feature extraction, and records only
inert metadata (ProductName, Manufacturer, ProductVersion, ProductCode,
UpgradeCode) plus structure/feature summaries.

Nothing is installed, executed, unpacked, uploaded, or launched.  No file is
copied or modified.  The output is a candidate inventory, not a training set:
label acceptance is a separate, explicit decision.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[4]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

import numpy as np  # noqa: E402

from malguard.analyzers.msi.package import inspect_msi_file  # noqa: E402
from malguard.ml.msi_document_features import extract_msi_ml_features  # noqa: E402
from malguard.ml.msi_document_schema import MSI_FEATURE_NAMES  # noqa: E402

OUT = REPO / "experiments" / "msi_candidate" / "v0.3.0" / "datasets"
OUT.mkdir(parents=True, exist_ok=True)

WINDOW_BYTES = 50 * 1024 * 1024
ROOTS = [
    Path(r"C:\Windows\Installer"),
    Path(r"C:\ProgramData\Package Cache"),
    Path(r"C:\Program Files"),
    Path(r"C:\Program Files (x86)"),
]
DATASET_ROOTS = [
    Path(r"D:\MalGuard_Datasets\MSI_Research"),
    REPO / "experiments" / "msi_candidate",
]
PROPERTY_KEYS = (
    "ProductName",
    "Manufacturer",
    "ProductVersion",
    "ProductCode",
    "UpgradeCode",
    "ProductLanguage",
    "ALLUSERS",
    "MSIINSTALLPERUSER",
    "Privileged",
    "AdminUser",
    "RebootPrompt",
)


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_under(path: Path, roots: list[Path]) -> bool:
    resolved = path.resolve()
    for root in roots:
        try:
            resolved.relative_to(root.resolve())
            return True
        except ValueError:
            continue
    return False


def load_dataset_hashes() -> tuple[set[str], set[str]]:
    canonical = (
        REPO
        / "experiments/msi_candidate/v0.2.0/datasets/dataset_manifest_canonical.jsonl"
    )
    all_hashes: set[str] = set()
    for line in canonical.read_text(encoding="utf-8").splitlines():
        if line.strip():
            all_hashes.add(json.loads(line)["sha256"].lower())
    # Restored exact-byte replacements are not new samples.
    restored = REPO / "experiments/msi_candidate/v0.3.0/datasets/restored"
    restored_hashes = {
        sha256_file(path) for path in restored.glob("*.msi") if path.is_file()
    }
    return all_hashes, restored_hashes


def main() -> int:
    started = now()
    dataset_hashes, restored_hashes = load_dataset_hashes()

    candidates: list[Path] = []
    seen_paths: set[str] = set()
    for root in ROOTS:
        if not root.exists():
            continue
        for path in root.rglob("*.msi"):
            try:
                if not path.is_file():
                    continue
                if is_under(path, DATASET_ROOTS):
                    continue
                key = str(path.resolve()).lower()
                if key in seen_paths:
                    continue
                seen_paths.add(key)
                candidates.append(path)
            except OSError:
                continue
    candidates.sort(key=lambda item: str(item).lower())
    print(f"Found {len(candidates)} candidate MSI files under local install roots")

    rows: list[dict[str, Any]] = []
    skipped_large = 0
    errors = 0
    for index, path in enumerate(candidates, start=1):
        try:
            size = path.stat().st_size
        except OSError as exc:
            errors += 1
            rows.append({"path": str(path), "error": f"stat: {exc}"})
            continue
        if size > WINDOW_BYTES:
            skipped_large += 1
            continue
        try:
            digest = sha256_file(path)
        except OSError as exc:
            errors += 1
            rows.append({"path": str(path), "error": f"hash: {exc}"})
            continue
        summary = inspect_msi_file(path)
        features = extract_msi_ml_features(path)
        vector = np.asarray(
            [float(features.get(name, 0.0)) for name in MSI_FEATURE_NAMES],
            dtype=np.float64,
        )
        finite = bool(np.isfinite(vector).all())
        nonzero = int(np.count_nonzero(vector))
        vector_digest = hashlib.sha256(vector.astype("<f8").tobytes()).hexdigest()
        properties = {
            key: (summary.package_properties or {}).get(key)
            for key in PROPERTY_KEYS
        }
        row = {
            "path": str(path),
            "root": next(
                (str(root) for root in ROOTS if is_under(path, [root])),
                None,
            ),
            "file_name": path.name,
            "file_size_bytes": int(size),
            "sha256": digest,
            "in_dataset_266": digest in dataset_hashes,
            "in_restored_exact_bytes": digest in restored_hashes,
            "structure": {
                "inventory_readable": bool(summary.inventory_readable),
                "confirmed": bool(summary.confirmed),
                "window_truncated": bool(summary.window_truncated),
                "stream_count": int(summary.stream_count),
                "storage_count": int(summary.storage_count),
                "recognized_table_count": len(summary.recognized_tables),
                "recognized_tables": list(summary.recognized_tables),
                "table_contents_decoded": bool(summary.table_contents_decoded),
                "properties_status": summary.package_properties_status,
                "file_table_status": summary.file_table_status,
                "custom_action_status": summary.custom_action_status,
                "consistency_status": summary.consistency_status,
            },
            "properties": properties,
            "features": {
                "finite": finite,
                "nonzero_count": nonzero,
                "vector_sha256": vector_digest,
                "vector": [float(value) for value in vector],
            },
            "collected_at": now(),
        }
        rows.append(row)
        if index % 25 == 0 or index == len(candidates):
            print(
                f"  [{index:3d}/{len(candidates)}] {path.name[:48]:48} "
                f"size={size:>10} confirmed={row['structure']['confirmed']} "
                f"tables={row['structure']['recognized_table_count']:>2} "
                f"nonzero={nonzero:>2} in_dataset={row['in_dataset_266']}"
            )

    write = OUT / "local_benign_inventory.jsonl"
    with open(write, "w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")

    valid = [
        row
        for row in rows
        if row.get("structure", {}).get("confirmed")
        and row.get("structure", {}).get("inventory_readable")
        and not row.get("structure", {}).get("window_truncated")
        and row.get("features", {}).get("finite")
    ]
    unique_hashes = {row["sha256"] for row in valid}
    new_hashes = {
        row["sha256"]
        for row in valid
        if not row["in_dataset_266"] and not row["in_restored_exact_bytes"]
    }
    publishers = Counter(
        (row.get("properties", {}).get("Manufacturer") or "").strip()
        for row in valid
    )
    roots = Counter(row.get("root") for row in rows if row.get("structure"))
    summary = {
        "generated_at": started,
        "candidate_files": len(candidates),
        "skipped_large": skipped_large,
        "errors": errors,
        "inspected": len([row for row in rows if row.get("structure")]),
        "structurally_confirmed": len(valid),
        "unique_sha256_confirmed": len(unique_hashes),
        "already_in_dataset_266": len(
            [row for row in valid if row["in_dataset_266"]]
        ),
        "already_restored_exact_bytes": len(
            [row for row in valid if row["in_restored_exact_bytes"]]
        ),
        "new_unique_sha256": len(new_hashes),
        "roots": dict(sorted(roots.items(), key=lambda item: str(item[0]))),
        "manufacturers": dict(
            sorted(
                ((key, count) for key, count in publishers.items() if key),
                key=lambda item: (-item[1], item[0]),
            )
        ),
        "manufacturers_missing": publishers.get("", 0),
        "note": (
            "Candidate inventory only.  A record becomes a usable benign sample "
            "only after Authenticode/signer verification, publisher grouping, "
            "SHA-256 dedup against the 266 corpus, and an explicit label "
            "acceptance decision.  No file was copied, modified, installed, "
            "executed, unpacked, or uploaded."
        ),
    }
    (OUT / "local_benign_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(summary, indent=2)[:6000])
    print(f"Wrote {write}")
    print(f"Wrote {OUT / 'local_benign_summary.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
