"""Build per-format, leak-safe training matrices for the four OOXML candidates.

Reads the completed structural audit rows (read-only), deduplicates by SHA-256,
applies the label-confidence policy, extracts the production feature vector for
each surviving file, groups near-identical packages, and writes family-aware
70/15/15 splits. Source files are only opened read-only; nothing is executed.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from experiments.office_dedicated_candidates.common import (  # noqa: E402
    EXPERIMENT,
    FORMATS,
    Sample,
    assign_group,
    dedupe_rows,
    label_class,
    load_scan_rows,
    split_samples,
)
from malguard.ml.ooxml_document_features import extract_with_summary  # noqa: E402
from malguard.ml.ooxml_document_schema import SCHEMA_BY_SUBTYPE  # noqa: E402

CACHE = EXPERIMENT / "cache"
DATASETS = EXPERIMENT / "datasets"
MANIFESTS = EXPERIMENT / "manifests"
SPLITS = EXPERIMENT / "split_manifests"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_digest(payload: object) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _member_path(row: dict) -> tuple[Path, Path | None]:
    """Return a readable path for a scan row, materialising ZIP members.

    NapierOne is stored as large ZIP archives; the audit read members in memory.
    Training needs the same bytes on a path, so one member is written to a
    private cache file, inspected, and removed immediately. The source archive
    is opened read-only and never modified.
    """
    if row.get("source_kind") != "zip_member":
        return Path(row["source_path"]), None
    archive_path = Path(row["source_path"])
    member = str(row["member"])
    member_dir = CACHE / "members"
    member_dir.mkdir(parents=True, exist_ok=True)
    temp_path = member_dir / f"{row['sha256']}.bin"
    with zipfile.ZipFile(archive_path) as archive:
        info = archive.getinfo(member)
        if info.file_size > 512 * 1024 * 1024:
            raise ValueError(f"member too large to materialise: {info.file_size} bytes")
        temp_path.write_bytes(archive.read(info))
    return temp_path, temp_path


def _extract_all(rows: list[dict], force: bool) -> dict[str, dict]:
    """Extract every format once, caching the result keyed by SHA-256.

    The cache is advisory: it is keyed by the source hash and the extractor
    version, and a stale cache is rebuilt rather than trusted.
    """
    CACHE.mkdir(parents=True, exist_ok=True)
    cache_path = CACHE / "features_v2.jsonl"
    cached: dict[str, dict] = {}
    if cache_path.exists() and not force:
        with cache_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    item = json.loads(line)
                    cached[item["sha256"]] = item
    pending = [row for row in rows if str(row["sha256"]).lower() not in cached]
    print(f"feature extraction: {len(rows) - len(pending)} cached, {len(pending)} pending")
    with cache_path.open("a", encoding="utf-8") as handle:
        for index, row in enumerate(pending, 1):
            sha = str(row["sha256"]).lower()
            fmt = str(row["structural_class"])
            temp_path: Path | None = None
            try:
                path, temp_path = _member_path(row)
                features, summary = extract_with_summary(path, fmt)
                record = {
                    "sha256": sha,
                    "format": fmt,
                    "features": features,
                    "raw_size": summary.raw_size,
                    "entry_count": summary.entry_count,
                    "structure_digest": summary.structure_digest,
                    "runtime_family": summary.family or "",
                    "runtime_subtype": summary.subtype or "undetermined",
                    "package_readable": summary.package_readable,
                    "macro_part_count": summary.macro_part_count,
                    "macrosheet_part_count": summary.macrosheet_part_count,
                    "has_vba_project": summary.has_vba_project,
                }
            except Exception as exc:  # noqa: BLE001 - recorded, never hidden
                record = {
                    "sha256": sha,
                    "format": fmt,
                    "error": f"{type(exc).__name__}: {exc}",
                    "runtime_family": "",
                    "runtime_subtype": "undetermined",
                    "package_readable": False,
                }
            finally:
                if temp_path is not None:
                    temp_path.unlink(missing_ok=True)
            cached[sha] = record
            handle.write(json.dumps(record, separators=(",", ":")) + "\n")
            if index % 500 == 0:
                handle.flush()
                print(f"  {index}/{len(pending)} extracted")
    return cached


def build_format(fmt: str, rows: list[dict], extracted: dict[str, dict]) -> dict:
    schema = SCHEMA_BY_SUBTYPE[fmt]
    names = list(schema.feature_names)
    samples: list[Sample] = []
    auxiliary: list[dict] = []
    runtime_mismatch: list[dict] = []
    errors: list[dict] = []
    for row in rows:
        sha = str(row["sha256"]).lower()
        record = extracted.get(sha, {})
        cls = label_class(row)
        if record.get("error"):
            errors.append({"sha256": sha, "error": record["error"]})
            continue
        # A structural subtype can differ from the audit's bucket (for example
        # macro-enabled parts in a `.xlsx`-named archive). The runtime subtype is
        # the routing key, so re-extract that row with the contract it will
        # actually be served by, rather than dropping a genuine sample.
        if record.get("runtime_subtype") in FORMATS and record.get("format") != fmt:
            temp_path: Path | None = None
            try:
                path, temp_path = _member_path(row)
                features, summary = extract_with_summary(path, fmt)
                record = {
                    "sha256": sha,
                    "format": fmt,
                    "features": features,
                    "raw_size": summary.raw_size,
                    "entry_count": summary.entry_count,
                    "structure_digest": summary.structure_digest,
                    "runtime_family": summary.family or "",
                    "runtime_subtype": summary.subtype or "undetermined",
                    "package_readable": summary.package_readable,
                    "macro_part_count": summary.macro_part_count,
                    "macrosheet_part_count": summary.macrosheet_part_count,
                    "has_vba_project": summary.has_vba_project,
                }
                extracted[sha] = record
            except Exception as exc:  # noqa: BLE001 - recorded
                errors.append(
                    {"sha256": sha, "error": f"re-extract: {type(exc).__name__}: {exc}"}
                )
                continue
            finally:
                if temp_path is not None:
                    temp_path.unlink(missing_ok=True)
        if record.get("runtime_subtype") != fmt:
            runtime_mismatch.append(
                {
                    "sha256": sha,
                    "audit_format": fmt,
                    "runtime_family": record.get("runtime_family"),
                    "runtime_subtype": record.get("runtime_subtype"),
                    "dataset": row.get("dataset"),
                }
            )
            continue
        features = record["features"]
        missing = [name for name in names if name not in features]
        if missing:
            errors.append({"sha256": sha, "error": f"missing feature keys: {missing[:5]}"})
            continue
        summary = type(
            "Summary",
            (),
            {"structure_digest": record.get("structure_digest", "")},
        )()
        sample = Sample(
            sha256=sha,
            fmt=fmt,
            source_path=str(row["source_path"]),
            dataset=str(row.get("dataset") or ""),
            label=str(row.get("label") or ""),
            label_class=cls,
            label_confidence=str(row.get("label_confidence") or ""),
            extension=str(row.get("extension") or ""),
            main_content_type=str(row.get("main_content_type") or ""),
            macro_payload=bool(row.get("macro_payload")),
            group_key=assign_group(row, summary),
            raw_size=int(record.get("raw_size") or 0),
            entry_count=int(record.get("entry_count") or 0),
            structure_digest=str(record.get("structure_digest") or ""),
            features=features,
        )
        if cls in ("benign", "high_malicious"):
            samples.append(sample)
        else:
            auxiliary.append(
                {
                    "sha256": sha,
                    "dataset": sample.dataset,
                    "label": sample.label,
                    "label_class": cls,
                    "label_confidence": sample.label_confidence,
                    "source_path": sample.source_path,
                    "features": {name: features[name] for name in names},
                    "raw_size": sample.raw_size,
                }
            )

    split_report = split_samples(samples)
    by_class = collections.Counter(sample.label_class for sample in samples)
    by_split_class = collections.Counter(
        (sample.split, sample.label_class) for sample in samples
    )
    by_source = collections.Counter(
        (sample.dataset, sample.label_class) for sample in samples
    )
    by_group = collections.Counter(sample.group_key for sample in samples)

    datasets = np.asarray(
        [[sample.features[name] for name in names] for sample in samples],
        dtype=np.float64,
    )
    labels = np.asarray(
        [1 if sample.label_class == "high_malicious" else 0 for sample in samples],
        dtype=np.int8,
    )
    splits = np.asarray([sample.split for sample in samples], dtype="<U5")
    hashes = np.asarray([sample.sha256 for sample in samples], dtype="<U64")

    DATASETS.mkdir(parents=True, exist_ok=True)
    MANIFESTS.mkdir(parents=True, exist_ok=True)
    SPLITS.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(
        DATASETS / f"{fmt}_features.npz",
        X=datasets,
        y=labels,
        split=splits,
        sha256=hashes,
        feature_names=np.asarray(names),
    )
    auxiliary_matrix = np.asarray(
        [[item["features"][name] for name in names] for item in auxiliary],
        dtype=np.float64,
    )
    np.savez_compressed(
        DATASETS / f"{fmt}_auxiliary.npz",
        X=auxiliary_matrix,
        sha256=np.asarray([item["sha256"] for item in auxiliary], dtype="<U64"),
        label_class=np.asarray(
            [item["label_class"] for item in auxiliary], dtype="<U32"
        ),
        feature_names=np.asarray(names),
    )

    sample_payload = [
        {
            "sha256": sample.sha256,
            "dataset": sample.dataset,
            "source_path": sample.source_path,
            "label": sample.label,
            "label_class": sample.label_class,
            "label_confidence": sample.label_confidence,
            "extension": sample.extension,
            "main_content_type": sample.main_content_type,
            "macro_payload": sample.macro_payload,
            "group_key": sample.group_key,
            "split": sample.split,
            "runtime_subtype": fmt,
            "raw_size": sample.raw_size,
            "entry_count": sample.entry_count,
            "structure_digest": sample.structure_digest,
        }
        for sample in samples
    ]
    payload = {
        "schema": "malguard.office_dedicated_candidates.dataset/1.0",
        "format": fmt,
        "generated_utc": _now(),
        "extractor": schema.extractor,
        "feature_names": names,
        "feature_count": len(names),
        "schema_id": schema.schema_id,
        "contract_schema_id": schema.schema_id,
        "label_policy": {
            "trainable": ["benign", "high_malicious"],
            "excluded_from_training": [
                "medium_malicious",
                "provisional_benign",
                "suspicious",
            ],
        },
        "counts": {
            "rows_selected": len(rows),
            "trainable": len(samples),
            "benign": by_class["benign"],
            "high_malicious": by_class["high_malicious"],
            "auxiliary": len(auxiliary),
            "auxiliary_by_class": dict(
                collections.Counter(item["label_class"] for item in auxiliary)
            ),
            "runtime_subtype_mismatch": len(runtime_mismatch),
            "extraction_errors": len(errors),
            "groups": len(by_group),
        },
        "by_split_class": {
            f"{split}:{cls}": count
            for (split, cls), count in sorted(by_split_class.items())
        },
        "by_source_class": {
            f"{source}:{cls}": count
            for (source, cls), count in sorted(by_source.items())
        },
        "largest_groups": [
            {"group": key, "size": size}
            for key, size in by_group.most_common(15)
        ],
        "split_report": split_report,
        "samples": sample_payload,
        "auxiliary_samples": [
            {k: v for k, v in item.items() if k != "features"} for item in auxiliary
        ],
        "runtime_mismatches": runtime_mismatch,
        "extraction_errors_detail": errors,
    }
    payload["dataset_manifest_digest"] = _canonical_digest(sample_payload)
    (MANIFESTS / f"{fmt}_manifest.json").write_text(
        json.dumps(payload, indent=1), encoding="utf-8"
    )
    (SPLITS / f"{fmt}_split.json").write_text(
        json.dumps(
            {
                "format": fmt,
                "seed": split_report["seed"],
                "digest": payload["dataset_manifest_digest"],
                "train": sorted(
                    sample.sha256 for sample in samples if sample.split == "train"
                ),
                "val": sorted(
                    sample.sha256 for sample in samples if sample.split == "val"
                ),
                "test": sorted(
                    sample.sha256 for sample in samples if sample.split == "test"
                ),
            },
            indent=1,
        ),
        encoding="utf-8",
    )
    return payload


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    rows, scan_counts = load_scan_rows()
    unique_rows, dedupe_report = dedupe_rows(rows)
    print(json.dumps({"scan": scan_counts, "dedupe": {
        k: v for k, v in dedupe_report.items()
        if k not in ("conflicts", "duplicate_examples")
    }}, indent=1))
    extracted = _extract_all(unique_rows, force=args.force)
    summary = {"scan": scan_counts, "dedupe": dedupe_report, "formats": {}}
    by_runtime: dict[str, list[dict]] = {fmt: [] for fmt in FORMATS}
    unrouted: dict[str, int] = collections.Counter()
    for row in unique_rows:
        record = extracted.get(str(row["sha256"]).lower(), {})
        runtime = str(record.get("runtime_subtype") or "undetermined")
        if runtime in by_runtime:
            by_runtime[runtime].append(row)
        else:
            unrouted[runtime] += 1
    summary["runtime_reconciliation"] = {
        "routed": {fmt: len(items) for fmt, items in by_runtime.items()},
        "unrouted": dict(unrouted),
    }
    print("runtime reconciliation:", json.dumps(summary["runtime_reconciliation"]))
    for fmt in FORMATS:
        result = build_format(fmt, by_runtime[fmt], extracted)
        summary["formats"][fmt] = result["counts"]
        print(f"{fmt}: {json.dumps(result['counts'])}")
    (MANIFESTS / "dataset_build_summary.json").write_text(
        json.dumps(summary, indent=1), encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
