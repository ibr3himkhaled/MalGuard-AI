"""Build the source-diversity analysis manifest and feature cache.

Reads the preserved E: manifests, the NapierOne tiny manifests, and the
baseline MalwareBazaar family metadata. It never modifies those files. It
backfills family/publisher metadata where the baseline recorded it, assigns
family-aware groups for malicious rows and publisher/sequence-aware groups for
benign rows, extracts the existing per-format static features, and writes a
cache under experiments/archive_candidates/source_diversity_validation/.

Usage: python build_source_diversity_analysis.py [zip rar 7z tar gzip]
"""

from __future__ import annotations

import hashlib
import json
import math
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

REPO = Path("D:/MalGuard").resolve()
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from malguard.ml.archive_7z_features import extract_sevenzip_features
from malguard.ml.archive_gzip_features import extract_gzip_features
from malguard.ml.archive_rar_features import extract_rar_features
from malguard.ml.archive_tar_features import extract_tar_features
from malguard.ml.archive_zip_features import extract_zip_features
from malguard.ml.archive_schemas import (
    GZIP_FEATURE_NAMES,
    RAR_FEATURE_NAMES,
    SEVENZIP_FEATURE_NAMES,
    TAR_FEATURE_NAMES,
    ZIP_FEATURE_NAMES,
)

E_ROOT = Path("E:/MalGuard_Datasets/Archive_Research")
D_ROOT = Path("D:/MalGuard_Datasets/Archive_Research")
NAPIERONE = Path("D:/MalGuard_Datasets/Archive_Research/napierone")
BENIGN_PUBLISHERS = D_ROOT / "benign_publishers"
BASELINE = REPO / "experiments/archive_candidates/malicious_dataset_expansion/manifests"
METADATA = REPO / "experiments/archive_candidates/malicious_dataset_expansion/metadata"
OUT = REPO / "experiments/archive_candidates/source_diversity_validation"
FEATURES = OUT / "features"
MAX_FILE_BYTES = 1_500_000_000
UNKNOWN = {"", "none", "null", "unknown", "n/a", "na"}

FORMATS: dict[str, dict[str, Any]] = {
    "zip": {
        "extractor": extract_zip_features,
        "features": ZIP_FEATURE_NAMES,
        "readable": "zip_archive_readable",
    },
    "rar": {
        "extractor": extract_rar_features,
        "features": RAR_FEATURE_NAMES,
        "readable": "rar_archive_readable",
    },
    "7z": {
        "extractor": extract_sevenzip_features,
        "features": SEVENZIP_FEATURE_NAMES,
        "readable": "sevenzip_archive_readable",
    },
    "tar": {
        "extractor": extract_tar_features,
        "features": TAR_FEATURE_NAMES,
        "readable": "tar_archive_readable",
    },
    "gzip": {
        "extractor": extract_gzip_features,
        "features": GZIP_FEATURE_NAMES,
        "readable": "gzip_archive_readable",
    },
}


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def clean(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return None if text.lower() in UNKNOWN else text


def normalize_family(value: Any) -> str | None:
    text = clean(value)
    if not text:
        return None
    # MalwareBazaar sometimes prefixes a generic family with a platform tag.
    return text


def metadata_index() -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    for path in sorted(METADATA.glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        data = payload.get("data")
        if not isinstance(data, list):
            continue
        for row in data:
            if not isinstance(row, dict):
                continue
            sha = row.get("sha256_hash")
            if not sha:
                continue
            index[str(sha).lower()] = {
                "reporter": clean(row.get("reporter")),
                "signature": clean(row.get("signature")),
                "tags": row.get("tags") if isinstance(row.get("tags"), list) else [],
                "file_type": clean(row.get("file_type")),
                "first_seen": row.get("first_seen"),
                "last_seen": row.get("last_seen"),
            }
    return index


def napierone_index(fmt: str) -> dict[str, Path]:
    index: dict[str, Path] = {}
    samples = NAPIERONE / fmt / "samples"
    if not samples.exists():
        return index
    for path in sorted(samples.glob("*")):
        if path.is_file():
            index[sha256_file(path)] = path
    return index


def resolve_path(fmt: str, sha: str, name: str | None) -> Path | None:
    name = name or ""
    candidates = [
        E_ROOT / fmt / "malicious_high_confidence" / f"{sha}_{name}",
        E_ROOT / fmt / "benign" / f"{sha}_{name}",
        E_ROOT / fmt / "benign" / name,
        E_ROOT / fmt / "malicious" / f"{sha}_{name}",
        E_ROOT / fmt / "samples" / f"{sha}_{name}",
        D_ROOT / "benign_publishers" / "samples" / fmt / f"{sha[:16]}_{name}",
        Path(name),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    for sub in ("malicious_high_confidence", "benign", "malicious", "samples"):
        directory = E_ROOT / fmt / sub
        if directory.exists():
            for pattern in (f"{sha}*", f"{sha[:16]}*"):
                matches = sorted(directory.glob(pattern))
                if matches:
                    return matches[0]
    publisher_dir = D_ROOT / "benign_publishers" / "samples" / fmt
    if publisher_dir.exists():
        matches = sorted(publisher_dir.glob(f"{sha[:16]}*"))
        if matches:
            return matches[0]
    return None


def build_row(
    fmt: str,
    row: dict[str, Any],
    *,
    path: Path | None,
    baseline: dict[str, dict[str, Any]],
    metadata: dict[str, dict[str, Any]],
    provenance: str,
) -> dict[str, Any] | None:
    sha = str(row.get("sha256") or "").lower()
    if not sha:
        return None
    if path is None:
        return None
    base = baseline.get(sha, {})
    meta = metadata.get(sha, {})
    label = "benign" if row.get("label") == "benign" else "malicious"
    family = normalize_family(row.get("malware_family")) or normalize_family(base.get("malware_family"))
    family_source = clean(row.get("family_source")) or clean(base.get("family_source"))
    if not family and meta.get("signature"):
        family = normalize_family(meta["signature"])
        family_source = "malwarebazaar_metadata_signature"
    publisher = (
        clean(row.get("publisher_or_reporter"))
        or clean(base.get("publisher_or_reporter"))
        or clean(meta.get("reporter"))
    )
    source_name = clean(row.get("source_name")) or provenance
    package_identity = clean(row.get("package_identity"))
    sequence = clean(row.get("sequence_id"))
    source_folder_group = clean(row.get("source_folder_group"))

    if label == "malicious":
        if family:
            group = f"mal:family:{family.lower()}"
            group_kind = "malware_family"
        elif source_folder_group and source_folder_group.lower().startswith("mb_family:"):
            group = f"mal:family:{source_folder_group.split(':', 1)[1].lower()}"
            group_kind = "malware_family"
        else:
            group = f"mal:sha:{sha}"
            group_kind = "sha_fallback"
    else:
        if source_name == "NapierOne" and (source_folder_group or sequence):
            key = source_folder_group or f"napierone:{sequence}"
            group = f"ben:napierone:{key.lower()}"
            group_kind = "napierone_sequence"
        elif package_identity:
            group = f"ben:{source_name.lower()}:{package_identity.lower()}"
            group_kind = "publisher_package"
        else:
            group = f"ben:{source_name.lower()}:sha:{sha}"
            group_kind = "source_sha"

    return {
        "format": fmt,
        "sha256": sha,
        "original_filename": row.get("original_filename"),
        "file_size": int(row.get("file_size") or path.stat().st_size),
        "label": label,
        "y": 0 if label == "benign" else 1,
        "label_confidence": row.get("label_confidence"),
        "source_name": source_name,
        "source_url": row.get("source_url"),
        "collection_timestamp": row.get("collection_timestamp"),
        "malware_family": family,
        "family_source": family_source,
        "publisher_or_reporter": publisher,
        "package_identity": package_identity,
        "sequence_id": sequence,
        "subset": clean(row.get("subset")),
        "source_folder_group": source_folder_group,
        "parent_container_relationship": row.get("parent_container_relationship"),
        "group": group,
        "group_kind": group_kind,
        "provenance_sources": [provenance],
        "path": str(path),
        "readable": None,
        "features": None,
        "feature_error": None,
    }


def extract_features(fmt: str, row: dict[str, Any]) -> dict[str, Any]:
    cfg = FORMATS[fmt]
    path = Path(row["path"])
    if row["file_size"] > MAX_FILE_BYTES:
        row["feature_error"] = "skipped_large_file"
        return row
    try:
        features = cfg["extractor"](path)
    except Exception as exc:  # static extraction only; record and continue
        row["feature_error"] = f"{type(exc).__name__}: {exc}"
        return row
    cleaned: dict[str, float] = {}
    for name in cfg["features"]:
        value = features.get(name, 0.0)
        try:
            number = float(value)
        except (TypeError, ValueError):
            number = 0.0
        cleaned[name] = number if math.isfinite(number) else 0.0
    row["features"] = cleaned
    row["readable"] = cleaned.get(cfg["readable"], 0.0) == 1.0
    return row


def summarize(fmt: str, rows: list[dict[str, Any]]) -> dict[str, Any]:
    by_source_label = Counter((r["source_name"], r["label"]) for r in rows)
    by_group_kind = Counter(r["group_kind"] for r in rows)
    families = Counter(r["malware_family"] for r in rows if r["label"] == "malicious" and r["malware_family"])
    publishers = Counter(r["publisher_or_reporter"] for r in rows if r["publisher_or_reporter"])
    packages = Counter(r["package_identity"] for r in rows if r["package_identity"])
    return {
        "format": fmt,
        "rows": len(rows),
        "malicious": sum(1 for r in rows if r["label"] == "malicious"),
        "benign": sum(1 for r in rows if r["label"] == "benign"),
        "readable": sum(1 for r in rows if r["readable"] is True),
        "feature_errors": sum(1 for r in rows if r["feature_error"]),
        "by_source_label": {f"{source}|{label}": count for (source, label), count in sorted(by_source_label.items())},
        "by_group_kind": dict(sorted(by_group_kind.items())),
        "groups": len({r["group"] for r in rows}),
        "malicious_groups": len({r["group"] for r in rows if r["label"] == "malicious"}),
        "benign_groups": len({r["group"] for r in rows if r["label"] == "benign"}),
        "malware_families": dict(families.most_common()),
        "publishers": dict(publishers.most_common()),
        "packages": dict(packages.most_common()),
        "family_coverage_malicious": sum(1 for r in rows if r["label"] == "malicious" and r["malware_family"]),
    }


def main() -> int:
    formats = sys.argv[1:] or list(FORMATS)
    unknown = [fmt for fmt in formats if fmt not in FORMATS]
    if unknown:
        print(f"unknown formats: {unknown}")
        return 2
    FEATURES.mkdir(parents=True, exist_ok=True)
    metadata = metadata_index()
    print(f"metadata records indexed: {len(metadata)}")
    combined: dict[str, Any] = {"generated_at": now(), "formats": {}}
    for fmt in formats:
        started = time.time()
        baseline = {str(r["sha256"]).lower(): r for r in load_jsonl(BASELINE / f"{fmt}_malicious_baseline.jsonl")}
        napier_index = napierone_index(fmt)
        rows: list[dict[str, Any]] = []
        seen: dict[str, int] = {}
        skipped = Counter()

        def add(row: dict[str, Any] | None, provenance: str) -> None:
            if row is None:
                skipped["unresolved_path"] += 1
                return
            if row["sha256"] in seen:
                existing = rows[seen[row["sha256"]]]
                existing["provenance_sources"] = sorted(set(existing["provenance_sources"]) | {provenance})
                skipped["duplicate_sha256"] += 1
                return
            seen[row["sha256"]] = len(rows)
            rows.append(row)

        for raw in load_jsonl(E_ROOT / fmt / f"{fmt}_manifest.jsonl"):
            sha = str(raw.get("sha256") or "").lower()
            add(
                build_row(
                    fmt,
                    raw,
                    path=resolve_path(fmt, sha, raw.get("original_filename")),
                    baseline=baseline,
                    metadata=metadata,
                    provenance=clean(raw.get("source_name")) or "existing",
                ),
                clean(raw.get("source_name")) or "existing",
            )

        for raw in load_jsonl(NAPIERONE / fmt / f"{fmt}_napierone_manifest.jsonl"):
            sha = str(raw.get("sha256") or "").lower()
            add(
                build_row(
                    fmt,
                    raw,
                    path=napier_index.get(sha),
                    baseline=baseline,
                    metadata=metadata,
                    provenance="NapierOne",
                ),
                "NapierOne",
            )

        benign_pub_manifest = BENIGN_PUBLISHERS / f"{fmt}_benign_publishers_manifest.jsonl"
        for raw in load_jsonl(benign_pub_manifest):
            sha = str(raw.get("sha256") or "").lower()
            add(
                build_row(
                    fmt,
                    raw,
                    path=resolve_path(fmt, sha, raw.get("original_filename")),
                    baseline=baseline,
                    metadata=metadata,
                    provenance=clean(raw.get("source_name")) or "benign_publishers",
                ),
                clean(raw.get("source_name")) or "benign_publishers",
            )

        print(f"=== {fmt}: {len(rows)} rows; extracting features ===")
        for index, row in enumerate(rows, 1):
            extract_features(fmt, row)
            if index % 50 == 0 or index == len(rows):
                print(f"  {index}/{len(rows)}", flush=True)

        output = FEATURES / f"{fmt}_features.jsonl"
        with open(output, "w", encoding="utf-8", newline="\n") as handle:
            for row in rows:
                handle.write(json.dumps(row, sort_keys=True) + "\n")
        summary = summarize(fmt, rows)
        summary.update(
            {
                "generated_at": now(),
                "elapsed_seconds": round(time.time() - started, 2),
                "skipped": dict(skipped),
                "feature_file": str(output),
            }
        )
        (FEATURES / f"{fmt}_summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        combined["formats"][fmt] = summary
        print(
            f"  wrote {output.name}: readable={summary['readable']} "
            f"errors={summary['feature_errors']} groups={summary['groups']}"
        )
    (OUT / "feature_build_summary.json").write_text(
        json.dumps(combined, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"wrote {OUT / 'feature_build_summary.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
