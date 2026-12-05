"""Shared data-accounting helpers for the four dedicated OOXML candidates.

This module is deliberately training-side only. It reads the audit scan rows,
deduplicates by SHA-256, applies the label-confidence policy, derives leakage
groups and assigns family-aware splits. Production code imports only the
feature extractors, never this module.
"""

from __future__ import annotations

import hashlib
import json
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[2]
EXPERIMENT = Path(__file__).resolve().parent
AUDIT = Path(r"C:\Users\Ibrahim\AppData\Local\Temp\opencode\ooxml_audit")
SCAN_ROWS = AUDIT / "scan_rows.jsonl"
DIKE_ROWS = AUDIT / "dike_scan_rows.jsonl"

FORMATS = ("docx", "docm", "xlsx", "xlsm")

#: Source priority for exact SHA-256 collisions. Higher-confidence malicious
#: provenance wins, then the large source-labelled corpora, then derived
#: datasets. The retained row keeps its own labels; the duplicate is recorded.
SOURCE_PRIORITY = {
    "MalwareBazaar OOXML (D:)": 0,
    "CIC-Trap4Phish 2025": 1,
    "Govdocs1_MacroBenign_Followup": 2,
    "NapierOne DOCX/XLSX (D:)": 3,
    "Govdocs1_Pilot_10GiB": 4,
    "DikeDataset OLE subset (D:)": 5,
}

#: Labels that may enter supervised training. Everything else is an auxiliary
#: probe population and is reported separately, never folded into a class.
TRAINABLE = ("benign", "high_malicious")


@dataclass
class Sample:
    sha256: str
    fmt: str
    source_path: str
    dataset: str
    label: str
    label_class: str
    label_confidence: str
    extension: str
    main_content_type: str
    macro_payload: bool
    group_key: str = ""
    split: str = ""
    raw_size: int = 0
    entry_count: int = 0
    structure_digest: str = ""
    features: dict[str, float] = field(default_factory=dict)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def load_scan_rows() -> tuple[list[dict[str, Any]], dict[str, int]]:
    rows = _read_jsonl(SCAN_ROWS) + _read_jsonl(DIKE_ROWS)
    selected = [
        row
        for row in rows
        if row.get("bucket") == "genuine_ooxml"
        and row.get("structural_class") in FORMATS
        and row.get("label") != "fixture"
    ]
    return selected, {
        "scan_rows": len(_read_jsonl(SCAN_ROWS)),
        "dike_rows": len(_read_jsonl(DIKE_ROWS)),
        "selected_rows": len(selected),
    }


def label_class(row: dict[str, Any]) -> str:
    """Map source labels onto the mission's confidence vocabulary.

    ``high_malicious`` is CIC and MalwareBazaar (source-labelled malicious).
    Dike's malicious labels are ``medium_malicious`` by the readiness audit and
    never enter training. Provisional and suspicious Govdocs pilot files stay
    their own probe populations.
    """
    label = row.get("label")
    confidence = str(row.get("label_confidence") or "").lower()
    if label == "benign":
        return "benign"
    if label == "malicious":
        if "medium" in confidence or "dike" in str(row.get("dataset", "")).lower():
            return "medium_malicious"
        return "high_malicious"
    if label == "provisional_benign_candidate":
        return "provisional_benign"
    if label == "suspicious":
        return "suspicious"
    return "unknown"


def dedupe_rows(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """One row per SHA-256, with conflicting labels excluded and counted.

    The retained row is the highest-priority source. If the same bytes carry a
    benign and a malicious label from different sources, neither label is
    trusted: the hash is excluded from all training and probe sets.
    """
    chosen: dict[str, dict[str, Any]] = {}
    conflicts: dict[str, set[str]] = {}
    duplicate_extras: list[dict[str, str]] = []
    for row in rows:
        sha = str(row.get("sha256") or "").lower()
        if not sha:
            continue
        if sha in chosen:
            previous = chosen[sha]
            duplicate_extras.append(
                {
                    "sha256": sha,
                    "kept": str(previous.get("dataset")),
                    "dropped": str(row.get("dataset")),
                }
            )
            classes = conflicts.setdefault(
                sha, {label_class(previous), label_class(row)}
            )
            classes.add(label_class(previous))
            classes.add(label_class(row))
            current_rank = SOURCE_PRIORITY.get(str(row.get("dataset")), 99)
            kept_rank = SOURCE_PRIORITY.get(str(previous.get("dataset")), 99)
            if current_rank < kept_rank:
                chosen[sha] = row
            continue
        chosen[sha] = row

    conflicting = {
        sha: sorted(classes)
        for sha, classes in conflicts.items()
        if "benign" in classes and "high_malicious" in classes
    }
    surviving = [
        row for sha, row in chosen.items() if sha not in conflicting
    ]
    surviving.sort(key=lambda r: (str(r.get("structural_class")), r["sha256"]))
    report = {
        "input_rows": len(rows),
        "unique_hashes": len(chosen),
        "duplicate_extras": len(duplicate_extras),
        "conflicting_label_hashes_excluded": len(conflicting),
        "conflicts": conflicting,
        "duplicate_examples": duplicate_extras[:20],
    }
    return surviving, report


def assign_group(row: dict[str, Any], summary: Any) -> str:
    """Leakage group for one sample.

    Policy, in order:

    * CIC benign Word/Excel is one synthetic/template cluster. Treating its
      individual files as independent would leak the generator across splits.
    * MalwareBazaar samples carry a family signature; use it so two samples of
      the same family never straddle the train/test boundary.
    * CIC malicious samples have no family metadata, so the package layout
      digest (member names plus 4 KiB size buckets) is the strongest available
      family proxy.
    * Every other source is treated as independent per file. Govdocs/NapierOne
      documents are distinct published documents, and Dike's hashed `.ole`
      files have no family metadata.
    """
    dataset = str(row.get("dataset") or "")
    fmt = str(row.get("structural_class"))
    cls = label_class(row)
    digest = getattr(summary, "structure_digest", "") or "unknown"
    if dataset == "CIC-Trap4Phish 2025":
        # CIC benign files are generated from a small number of templates, and
        # CIC malicious files share family tooling. Grouping by layout digest
        # keeps every template/tooling family inside one split while letting
        # different families land in different splits -- unlike collapsing all
        # 10k CIC benign files into one group, which would force the entire
        # generator into whichever split held that group.
        return f"cic-{'benign' if cls == 'benign' else 'mal'}-{fmt}-{digest[:16]}"
    if dataset == "MalwareBazaar OOXML (D:)":
        signature = "unknown"
        sha = str(row.get("sha256") or "").lower()
        meta_path = REPO / "datasets" / "malwarebazaar_ooxml" / "metadata" / f"{sha}.json"
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8-sig"))
            signature = str(meta.get("signature") or "unknown").strip().lower()
        except (OSError, json.JSONDecodeError):
            signature = "unknown"
        return f"mb-{signature.replace(' ', '-')}"
    if dataset == "CIC-Trap4Phish 2025" and cls == "high_malicious":
        return f"cic-mal-{fmt}-{digest[:16]}"
    return f"file-{row['sha256']}"


def _allocate(
    groups: list[tuple[str, int]],
    ratios: dict[str, float],
    rng: random.Random,
) -> dict[str, str]:
    """Greedy group allocation with a dominant-family guardrail.

    A group larger than half its class is assigned to train before the rest is
    distributed. Without that guardrail a single 10k-file template cluster can
    land in test and turn a "held-out" measurement into one generator cluster.
    """
    total = sum(size for _, size in groups)
    assignment: dict[str, str] = {}
    counts = {"train": 0, "val": 0, "test": 0}
    remaining = list(groups)
    rng.shuffle(remaining)
    guardrail = ""
    if total and remaining:
        largest_key, largest_size = max(remaining, key=lambda item: item[1])
        if largest_size > total * 0.5:
            assignment[largest_key] = "train"
            # Seed the train count with the guardrailed group. Leaving it at
            # zero makes every remaining group look like it belongs in train
            # and starves validation/test completely.
            counts["train"] = largest_size
            guardrail = largest_key
            remaining = [item for item in remaining if item[0] != largest_key]

    for key, size in remaining:
        deficits = {
            split: ratios[split] * total - counts[split] for split in counts
        }
        split = max(deficits, key=lambda name: (deficits[name], name != "train"))
        assignment[key] = split
        counts[split] += size
    return assignment, guardrail


def split_samples(samples: list[Sample], seed: int = 20261118) -> dict[str, Any]:
    """Family-aware, class-stratified 70/15/15 split with tiny-class repair."""
    by_class: dict[str, dict[str, list[Sample]]] = {}
    for sample in samples:
        by_class.setdefault(sample.label_class, {}).setdefault(
            sample.group_key, []
        ).append(sample)

    manifest: dict[str, Any] = {"seed": seed, "formats": {}}
    for cls, groups in sorted(by_class.items()):
        entries = sorted(
            (
                (key, len(items))
                for key, items in groups.items()
            ),
            key=lambda item: (-item[1], item[0]),
        )
        assignment, guardrail = _allocate(
            entries,
            {"train": 0.70, "val": 0.15, "test": 0.15},
            random.Random(f"{seed}:{cls}"),
        )
        # Tiny-class repair: if a class has at least three groups and either
        # validation or test got none, move the *smallest* train group there.
        # The guardrailed dominant group is never movable -- moving it would
        # put an entire template generator in a held-out split and undo the
        # leakage protection that put it in train.
        present = {assignment[key] for key, _ in entries}
        if len(entries) >= 3:
            for target in ("val", "test"):
                if target not in present:
                    movable = sorted(
                        (size, key)
                        for key, size in entries
                        if assignment.get(key) == "train" and key != guardrail
                    )
                    if movable:
                        assignment[movable[0][1]] = target
                        present.add(target)
        for key, items in groups.items():
            split = assignment.get(key, "train")
            for sample in items:
                sample.split = split
        manifest["formats"][cls] = {
            "groups": len(entries),
            "sizes": {
                split: sum(
                    size for key, size in entries if assignment.get(key) == split
                )
                for split in ("train", "val", "test")
            },
            "group_assignment": {
                key: assignment.get(key, "train") for key, _ in entries
            },
        }
    return manifest


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
