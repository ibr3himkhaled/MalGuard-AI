"""Create a deterministic, group-aware 70/15/15 split for msi_candidate v0.2.0.

Benign groups are publisher entities (CN), with package identity as the
fallback when no publisher is recorded.  Malicious groups are families.
A group is never divided across train/validation/test.

The split is selected by a deterministic objective that targets the requested
sample proportions while requiring several independent groups in validation
and test.  It never looks at model predictions or test performance.
"""

from __future__ import annotations

import hashlib
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import numpy as np

REPO = Path(__file__).resolve().parents[4]
OUT = REPO / "experiments" / "msi_candidate" / "v0.2.0"
DATASETS = OUT / "datasets"
SPLITS = OUT / "splits"
SPLITS.mkdir(parents=True, exist_ok=True)

SEED = 20261119
SPLIT_NAMES = ("train", "validation", "test")
TARGET_FRACTIONS = {"train": 0.70, "validation": 0.15, "test": 0.15}
MIN_GROUPS = {"train": 4, "validation": 3, "test": 3}


def write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")


def write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def load_groups() -> list[dict[str, Any]]:
    data = np.load(DATASETS / "features_primary.npz", allow_pickle=True)
    groups: dict[str, dict[str, Any]] = {}
    for index, digest in enumerate(data["sha256"]):
        label = str(data["label"][index])
        key = str(data["group"][index])
        entry = groups.setdefault(
            key,
            {
                "group": key,
                "label": label,
                "indices": [],
                "sha256": [],
                "family": str(data["family"][index]),
                "package_id": str(data["package_id"][index]),
                "publisher_cn": str(data["publisher_cn"][index]),
                "sizes": [],
            },
        )
        entry["indices"].append(index)
        entry["sha256"].append(str(digest))
        entry["sizes"].append(int(data["file_size_bytes"][index]))
    for entry in groups.values():
        entry["n"] = len(entry["indices"])
    return sorted(groups.values(), key=lambda item: (item["label"], -item["n"], item["group"]))


def score(assignment: dict[str, str], groups: list[dict[str, Any]], targets: dict[str, dict[str, int]]) -> float:
    counts = {label: {split: 0 for split in SPLIT_NAMES} for label in ("benign", "malicious")}
    group_counts = {label: {split: 0 for split in SPLIT_NAMES} for label in ("benign", "malicious")}
    largest = {label: {split: 0 for split in SPLIT_NAMES} for label in ("benign", "malicious")}
    for group in groups:
        split = assignment[group["group"]]
        counts[group["label"]][split] += group["n"]
        group_counts[group["label"]][split] += 1
        largest[group["label"]][split] = max(largest[group["label"]][split], group["n"])

    total = 0.0
    for label in ("benign", "malicious"):
        for split in SPLIT_NAMES:
            target = max(targets[label][split], 1)
            total += ((counts[label][split] - target) / target) ** 2
            deficit = max(0, MIN_GROUPS[split] - group_counts[label][split])
            total += 10.0 * deficit**2
            if split in ("validation", "test"):
                total += 0.5 * max(0, largest[label][split] - 7) ** 2

    # Hard-ish constraints: every split must contain both classes and at least
    # three independent groups per class.
    for split in SPLIT_NAMES:
        if counts["benign"][split] == 0 or counts["malicious"][split] == 0:
            return float("inf")
        if group_counts["benign"][split] < 3 or group_counts["malicious"][split] < 3:
            return float("inf")
    return total


def greedy_assign(
    groups: list[dict[str, Any]],
    targets: dict[str, dict[str, int]],
    rng: random.Random,
) -> dict[str, str]:
    assignment: dict[str, str] = {}
    counts = {label: {split: 0 for split in SPLIT_NAMES} for label in ("benign", "malicious")}
    for label in ("benign", "malicious"):
        label_groups = [group for group in groups if group["label"] == label]
        # Large groups go to train first: a single family/package with many
        # samples must not dominate a small validation or test partition.
        ordered = sorted(
            label_groups,
            key=lambda item: (item["n"] < 8, -item["n"], hashlib.sha256(
                (str(SEED) + item["group"]).encode()
            ).hexdigest()),
        )
        # A little randomness in the small-group order produces different
        # restarts without changing the deterministic seed.
        small = [group for group in ordered if group["n"] < 8]
        rng.shuffle(small)
        ordered = [group for group in ordered if group["n"] >= 8] + small
        for group in ordered:
            best_split = None
            best_delta = None
            for split in SPLIT_NAMES:
                before = counts[label][split]
                after = before + group["n"]
                delta = (after - targets[label][split]) ** 2 - (
                    before - targets[label][split]
                ) ** 2
                if best_delta is None or delta < best_delta:
                    best_delta = delta
                    best_split = split
            assert best_split is not None
            assignment[group["group"]] = best_split
            counts[label][best_split] += group["n"]
    return assignment


def improve(
    assignment: dict[str, str],
    groups: list[dict[str, Any]],
    targets: dict[str, dict[str, int]],
) -> dict[str, str]:
    """Single-group moves while they strictly improve the objective."""
    best = dict(assignment)
    best_score = score(best, groups, targets)
    improved = True
    while improved:
        improved = False
        for group in groups:
            current = best[group["group"]]
            for split in SPLIT_NAMES:
                if split == current:
                    continue
                candidate = dict(best)
                candidate[group["group"]] = split
                candidate_score = score(candidate, groups, targets)
                if candidate_score + 1e-12 < best_score:
                    best = candidate
                    best_score = candidate_score
                    improved = True
                    break
            if improved:
                break
    return best


def main() -> None:
    groups = load_groups()
    totals = Counter()
    for group in groups:
        totals[group["label"]] += group["n"]
    targets = {
        label: {
            split: int(round(totals[label] * TARGET_FRACTIONS[split]))
            for split in SPLIT_NAMES
        }
        for label in ("benign", "malicious")
    }
    # Correct rounding drift on train so the targets sum to the class total.
    for label in ("benign", "malicious"):
        targets[label]["train"] = totals[label] - targets[label]["validation"] - targets[label]["test"]

    rng = random.Random(SEED)
    best_assignment = None
    best_score = float("inf")
    for _ in range(2000):
        assignment = greedy_assign(groups, targets, rng)
        assignment = improve(assignment, groups, targets)
        candidate_score = score(assignment, groups, targets)
        if candidate_score < best_score:
            best_score = candidate_score
            best_assignment = dict(assignment)
    if best_assignment is None:
        raise SystemExit("no feasible group split found")

    # Deterministic final membership, ordered by SHA-256.
    data = np.load(DATASETS / "features_primary.npz", allow_pickle=True)
    split_by_sha = {}
    for group in groups:
        split = best_assignment[group["group"]]
        for digest in group["sha256"]:
            split_by_sha[digest] = split

    rows = []
    for index, digest in enumerate(data["sha256"]):
        digest = str(digest)
        rows.append(
            {
                "sha256": digest,
                "split": split_by_sha[digest],
                "group": str(data["group"][index]),
                "label": str(data["label"][index]),
                "family": str(data["family"][index]),
                "package_id": str(data["package_id"][index]),
                "publisher_cn": str(data["publisher_cn"][index]),
                "confidence": str(data["confidence"][index]),
                "file_size_bytes": int(data["file_size_bytes"][index]),
            }
        )
    rows.sort(key=lambda item: item["sha256"])
    write_jsonl(SPLITS / "split_manifest.jsonl", rows)

    summary: dict[str, Any] = {
        "seed": SEED,
        "method": (
            "deterministic randomized greedy group assignment with local "
            "improvement; benign groups are publisher entities (CN) with "
            "package fallback, malicious groups are families; no group crosses "
            "a partition"
        ),
        "target_fractions": TARGET_FRACTIONS,
        "targets": targets,
        "objective": best_score,
        "splits": {},
        "group_overlap": {},
        "sha256_overlap": {},
        "vector_duplicate_audit": {},
    }

    for split in SPLIT_NAMES:
        subset = [row for row in rows if row["split"] == split]
        benign = [row for row in subset if row["label"] == "benign"]
        malicious = [row for row in subset if row["label"] == "malicious"]
        summary["splits"][split] = {
            "total": len(subset),
            "benign": len(benign),
            "malicious": len(malicious),
            "bytes": sum(row["file_size_bytes"] for row in subset),
            "benign_groups": len({row["group"] for row in benign}),
            "malicious_families": len({row["family"] for row in malicious}),
            "benign_group_membership": dict(Counter(row["group"] for row in benign)),
            "malicious_family_membership": dict(Counter(row["family"] for row in malicious)),
            "confidence": dict(Counter(row["confidence"] for row in subset)),
        }

    group_sets = {
        split: {row["group"] for row in rows if row["split"] == split}
        for split in SPLIT_NAMES
    }
    sha_sets = {
        split: {row["sha256"] for row in rows if row["split"] == split}
        for split in SPLIT_NAMES
    }
    for left in SPLIT_NAMES:
        for right in SPLIT_NAMES:
            if left >= right:
                continue
            summary["group_overlap"][f"{left}_vs_{right}"] = sorted(
                group_sets[left] & group_sets[right]
            )
            summary["sha256_overlap"][f"{left}_vs_{right}"] = sorted(
                sha_sets[left] & sha_sets[right]
            )

    # Exact feature-vector overlap between train and the held-out partitions.
    # This is not SHA-256 leakage; it measures the low cardinality of the
    # 97-feature contract and is reported as a limitation.
    vectors = {}
    for index, digest in enumerate(data["sha256"]):
        digest = str(digest)
        vectors[digest] = np.asarray(data["X"][index], dtype=np.float64).tobytes()
    train_vectors = {vectors[row["sha256"]] for row in rows if row["split"] == "train"}
    for split in ("validation", "test"):
        split_rows = [row for row in rows if row["split"] == split]
        duplicates = [row["sha256"] for row in split_rows if vectors[row["sha256"]] in train_vectors]
        summary["vector_duplicate_audit"][split] = {
            "samples": len(split_rows),
            "samples_with_vector_seen_in_train": len(duplicates),
            "sha256": sorted(duplicates),
        }

    write_json(SPLITS / "split_summary.json", summary)

    print("Targets:", targets)
    for split in SPLIT_NAMES:
        info = summary["splits"][split]
        print(
            f"{split:<10} total={info['total']:3d} "
            f"benign={info['benign']:2d} malicious={info['malicious']:3d} "
            f"benign_groups={info['benign_groups']:2d} "
            f"families={info['malicious_families']:2d}"
        )
    print("Group overlap:", summary["group_overlap"])
    print("SHA-256 overlap:", summary["sha256_overlap"])
    print("Vector overlap:", summary["vector_duplicate_audit"])
    print("Wrote:", SPLITS)


if __name__ == "__main__":
    main()
