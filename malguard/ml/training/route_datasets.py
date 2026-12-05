"""Discover and load the route-specific feature datasets already in the repository.

Only datasets with extracted features are listed. Raw malware corpora are never
read here: no sample is executed, and originals stay read-only. A route with no
entry is not silently dropped — the train-all workflow records it as
``INSUFFICIENT_DATA`` with the reason.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.model_selection import GroupShuffleSplit

from malguard.ml.training.unified_route_trainer import (
    RouteDataset,
    load_route_dataset,
)

__all__ = [
    "DATASET_REGISTRY",
    "discover_trainable_routes",
    "load_dataset_for_route",
    "dataset_readiness",
]

#: Real, read-only feature datasets discovered in the repository. Paths are
#: relative to the project root so a checkout can move.
DATASET_REGISTRY: dict[str, str] = {
    "pdf": "experiments/pdf_pipeline_2026-11-13/dataset/pdf_integrated_dataset.npz",
    "docx_ooxml": "experiments/office_dedicated_candidates/datasets/docx_features.npz",
    "docm_ooxml": "experiments/office_dedicated_candidates/datasets/docm_features.npz",
    "xlsx_ooxml": "experiments/office_dedicated_candidates/datasets/xlsx_features.npz",
    "xlsm_ooxml": "experiments/office_dedicated_candidates/datasets/xlsm_features.npz",
    "msi": "experiments/msi_candidate/v0.2.0/datasets/features_primary.npz",
}

#: Feature matrices built from the repository's own read-only corpora by
#: ``scripts/build_blocked_route_datasets.py``. They close the seven coverage
#: gaps without inventing samples: every row comes from an existing labelled
#: file, and the deterministic caps/splits are part of the dataset fingerprint.
_LOCAL_FEATURE_DIR = "experiments/three_algorithm_coverage/datasets"
for _route in (
    "legacy_office",
    "legacy_word",
    "legacy_powerpoint",
    "powerpoint_ooxml",
    "elf",
    "pe",
    "win64",
):
    DATASET_REGISTRY[_route] = f"{_LOCAL_FEATURE_DIR}/{_route}_features.npz"

_ARCHIVE_DIR = "experiments/archive_candidates/source_diversity_validation/features"
for _fmt in ("zip", "rar", "7z", "tar", "gzip"):
    _route = "sevenzip" if _fmt == "7z" else _fmt
    DATASET_REGISTRY[_route] = f"{_ARCHIVE_DIR}/{_fmt}_features.jsonl"


#: Routes whose feature data is not available in a reusable, extracted form.
#: The limitation is recorded rather than hidden.
DATA_BLOCKERS: dict[str, str] = {
    "pe": "Raw EMBER PE corpus only; feature extraction from hundreds of GB is outside this run and would duplicate the existing win32/win64 candidates.",
    "win64": "Raw EMBER Win64 rows only; dedicated validated candidate already registered.",
    "elf": "Raw EMBER ELF rows only; no small extracted feature matrix dataset is available.",
    "legacy_office": "Govdocs1 OLE features are not stored in a reusable per-sample npz.",
    "legacy_word": "Legacy Word features are not stored in a reusable per-sample npz.",
    "legacy_powerpoint": "Legacy PowerPoint features are not stored in a reusable per-sample npz.",
    "powerpoint_ooxml": "No feature-ready pptx matrix; existing pptx candidates cover this route.",
}


def discover_trainable_routes(root: Path | str) -> dict[str, Path]:
    """Return routes whose registered feature dataset actually exists on disk."""
    base = Path(root)
    found: dict[str, Path] = {}
    for route, relative in DATASET_REGISTRY.items():
        path = base / relative
        if path.exists():
            found[route] = path
    return found


def _grouped_split(dataset: RouteDataset, groups: tuple[str, ...], seed: int) -> RouteDataset:
    """Deterministic grouped split for datasets that ship no split column."""
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.4, random_state=seed)
    X = np.vstack([dataset.X_train, dataset.X_val, dataset.X_test])
    y = np.concatenate([dataset.y_train, dataset.y_val, dataset.y_test])
    groups_array = np.asarray(groups)
    train_idx, hold_idx = next(splitter.split(X, y, groups_array))
    val_idx, test_idx = next(
        GroupShuffleSplit(n_splits=1, test_size=0.5, random_state=seed + 1).split(
            X[hold_idx], y[hold_idx], groups_array[hold_idx]
        )
    )
    identity = "\n".join(sorted(str(g) for g in groups_array))
    split_fp = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    return RouteDataset(
        X_train=X[train_idx],
        y_train=y[train_idx],
        X_val=X[hold_idx][val_idx],
        y_val=y[hold_idx][val_idx],
        X_test=X[hold_idx][test_idx],
        y_test=y[hold_idx][test_idx],
        feature_names=dataset.feature_names,
        dataset_fingerprint=dataset.dataset_fingerprint,
        split_fingerprint=split_fp,
        groups=groups,
    )


def _archive_order(source: Path) -> tuple[str, ...] | None:
    """Registered contract order for an archive JSONL source, when one exists.

    The JSONL stores features as a mapping, which has no meaningful order. The
    registered archive schema is the authority for column meaning; a model must
    be trained in that exact order or the engine will correctly refuse to score
    it (names in the wrong order silently permute every feature).
    """
    try:
        from malguard.ml.archive_schemas import ARCHIVE_SCHEMAS
    except Exception:  # pragma: no cover - only on a broken install
        return None
    label = "sevenzip" if source.stem == "7z_features" else source.stem.removesuffix("_features")
    schema = next((s for s in ARCHIVE_SCHEMAS if s.label == label), None)
    return tuple(schema.feature_names) if schema else None


def _load_jsonl(source: Path) -> RouteDataset:
    records: list[dict[str, Any]] = []
    with source.open(encoding="utf-8") as handle:
        for line in handle:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not record.get("features") or record.get("y") is None:
                continue
            if record.get("feature_error"):
                continue
            records.append(record)
    if not records:
        raise ValueError(f"no usable feature rows in {source}")
    observed = {name for record in records for name in record["features"]}
    order = _archive_order(source)
    if order is not None and set(order) == observed:
        names = order
    else:
        names = tuple(sorted(observed))
    X = np.asarray(
        [[float(record["features"].get(name, 0.0)) for name in names] for record in records],
        dtype=np.float64,
    )
    y = np.asarray([int(record["y"]) for record in records], dtype=np.int64)
    groups = tuple(str(record.get("group") or record.get("sha256") or index) for index, record in enumerate(records))
    identity = "\n".join(
        [
            str(record.get("sha256") or index)
            for index, record in enumerate(records)
        ]
    )
    split_fp = hashlib.sha256(identity.encode("utf-8")).hexdigest()
    # JSONL archives ship an explicit source-diversity split label where present.
    subsets = {str(record.get("subset") or "") for record in records}
    if {"train", "validation", "test"}.issubset(subsets):
        masks = {
            "train": np.asarray([r.get("subset") == "train" for r in records]),
            "val": np.asarray([r.get("subset") == "validation" for r in records]),
            "test": np.asarray([r.get("subset") == "test" for r in records]),
        }
        return RouteDataset(
            X_train=X[masks["train"]],
            y_train=y[masks["train"]],
            X_val=X[masks["val"]],
            y_val=y[masks["val"]],
            X_test=X[masks["test"]],
            y_test=y[masks["test"]],
            feature_names=tuple(names),
            dataset_fingerprint=hashlib.sha256(source.read_bytes()).hexdigest(),
            split_fingerprint=split_fp,
            groups=groups,
        )
    base = RouteDataset(
        X_train=X,
        y_train=y,
        X_val=X[:0],
        y_val=y[:0],
        X_test=X[:0],
        y_test=y[:0],
        feature_names=tuple(names),
        dataset_fingerprint=hashlib.sha256(source.read_bytes()).hexdigest(),
        split_fingerprint=split_fp,
        groups=groups,
    )
    return _grouped_split(base, groups, seed=20261121)


def load_dataset_for_route(route: str, source: Path | str) -> RouteDataset:
    path = Path(source)
    dataset = _load_jsonl(path) if path.suffix == ".jsonl" else load_route_dataset(path)
    # npz datasets without an explicit split get the same grouped split policy.
    if not len(dataset.y_val) or not len(dataset.y_test):
        dataset = _grouped_split(dataset, dataset.groups or tuple(f"row{i}" for i in range(len(dataset.y_train))), seed=20261121)
    return dataset


def dataset_readiness(route: str, root: Path | str) -> dict[str, Any]:
    """Honest readiness report for one route, including blockers."""
    source = discover_trainable_routes(root).get(route)
    if source is None:
        return {
            "route": route,
            "ready": False,
            "source": "",
            "reason": DATA_BLOCKERS.get(route, "No reusable feature dataset is registered for this route."),
        }
    return {"route": route, "ready": True, "source": str(source), "reason": ""}
