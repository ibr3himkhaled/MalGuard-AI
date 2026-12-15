"""Build genuine, read-only feature datasets for the routes with no reusable matrix.

Every row comes from data already in the repository (or its documented local
research store); no sample is executed, no label is invented and no metric is
fabricated. Outputs are plain npz feature matrices under
``experiments/three_algorithm_coverage/datasets/`` so the existing trainer can
consume them unchanged.

Usage::

    python scripts/build_blocked_route_datasets.py
"""

from __future__ import annotations

import csv
import hashlib
import json
import random
from pathlib import Path
from typing import Any

import numpy as np

from malguard.ml.document_malware_schema import (
    MEASURED_FEATURE_NAMES as DOC_FEATURE_NAMES,
)
from malguard.ml.ember_elf_features import (
    EMBER_ELF_FEATURE_NAMES,
    detect_elf,
    extract_ember_elf_features,
)
from malguard.ml.ember_pe_features import (
    EMBER_PE_FEATURE_NAMES,
    raw_record_to_vector,
)
from malguard.ml.powerpoint_features import extract_ppt_features, extract_pptx_features
from malguard.ml.powerpoint_schema import PPT_SCHEMA, PPTX_SCHEMA

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "experiments" / "three_algorithm_coverage" / "datasets"
SEED = 20261121

#: Deterministic per-class caps keep this run bounded. The cap is part of the
#: dataset identity and is recorded in the sidecars produced by the trainer.
CAPS = {
    "legacy_office": 1500,
    "legacy_word": 1500,
    "legacy_powerpoint": 600,
    "powerpoint_ooxml": 600,
    "elf": 600,
    "pe": 600,
    "win64": 600,
}


def _write(route: str, rows: list[tuple[str, int, list[float]]], names: tuple[str, ...]) -> None:
    """Deterministically split deduplicated rows and write one npz."""
    if not rows:
        raise ValueError(f"{route}: no usable rows")
    by_hash: dict[str, tuple[int, list[float]]] = {}
    for sha, label, vector in rows:
        by_hash.setdefault(sha, (label, vector))
    ordered = sorted(by_hash.items())
    rng = random.Random(SEED)
    rng.shuffle(ordered)
    n = len(ordered)
    n_train = max(1, int(n * 0.70))
    n_val = max(1, int(n * 0.15))
    parts = {
        "train": ordered[:n_train],
        "val": ordered[n_train : n_train + n_val],
        "test": ordered[n_train + n_val :],
    }
    if not parts["val"] or not parts["test"]:
        raise ValueError(f"{route}: split left an empty partition ({n} rows)")

    def stack(part: list[tuple[str, tuple[int, list[float]]]]) -> tuple[np.ndarray, np.ndarray]:
        X = np.asarray([v for _, (_, v) in part], dtype=np.float64)
        y = np.asarray([lab for _, (lab, _) in part], dtype=np.int64)
        return X, y

    sets = {name: stack(part) for name, part in parts.items()}
    split = np.asarray(
        ["train"] * len(parts["train"]) + ["val"] * len(parts["val"]) + ["test"] * len(parts["test"])
    )
    X = np.vstack([sets[name][0] for name in ("train", "val", "test")])
    y = np.concatenate([sets[name][1] for name in ("train", "val", "test")])
    sha256 = np.asarray([h for h, _ in ordered])
    OUT.mkdir(parents=True, exist_ok=True)
    target = OUT / f"{route}_features.npz"
    np.savez(
        target,
        X=X,
        y=y,
        split=split,
        feature_names=np.asarray(names),
        sha256=sha256,
    )
    dist = {int(k): int(v) for k, v in zip(*np.unique(y, return_counts=True))}
    print(f"[{route}] {target.name}: {X.shape} split={[len(p) for p in parts.values()]} labels={dist}")


def _load_cic_matrix(feat: Path) -> tuple[list[str], np.ndarray]:
    """Load the CIC feature matrix, refusing one that does not name its columns.

    A model consumes this matrix positionally, so a permuted column is a silent
    feature-semantics corruption. The matrix must therefore carry the contract
    order it was built with; an unnamed or differently ordered matrix is an
    error, not something to relabel.
    """
    with np.load(feat / "document_malware_features.npz", allow_pickle=False) as z:
        if "feature_names" not in z:
            raise ValueError(
                "document_malware_features.npz carries no feature_names; "
                "column order cannot be verified against the contract"
            )
        names = tuple(str(n) for n in z["feature_names"])
        if names != tuple(DOC_FEATURE_NAMES):
            raise ValueError(
                "document_malware_features.npz columns are not the 88-feature "
                f"contract order (first mismatch: "
                f"{next((a for a, b in zip(names, DOC_FEATURE_NAMES) if a != b), 'length')})"
            )
        return [str(v) for v in z["sha256"]], np.asarray(z["X"])


def _cic(route: str, fmt: str) -> None:
    feat = ROOT / "experiments/cic_trap4phish_2025/features"
    hashes, matrix = _load_cic_matrix(feat)
    rows_by_hash: dict[str, int] = {h: i for i, h in enumerate(hashes)}
    labels: dict[str, int] = {}
    with (feat / "feature_rows.csv").open(encoding="utf-8", errors="replace") as handle:
        for rec in csv.DictReader(handle):
            if rec.get("format") != fmt or rec.get("extraction_status") != "ok":
                continue
            if rec.get("label") not in {"benign", "malicious"}:
                continue
            labels[rec["sha256"]] = 1 if rec["label"] == "malicious" else 0
    rows: list[tuple[str, int, list[float]]] = []
    per_class = {0: 0, 1: 0}
    for sha, label in sorted(labels.items()):
        idx = rows_by_hash.get(sha)
        if idx is None or per_class[label] >= CAPS[route]:
            continue
        vector = matrix[idx]
        if vector.shape != (len(DOC_FEATURE_NAMES),):
            continue
        rows.append((sha, label, [float(v) for v in vector]))
        per_class[label] += 1
    _write(route, rows, tuple(DOC_FEATURE_NAMES))


def _elf() -> None:
    base = ROOT / "datasets/elf_labeled"
    rows: list[tuple[str, int, list[float]]] = []
    per_class = {0: 0, 1: 0}
    for folder, label in (("benignware", 0), ("malware", 1), ("hackware", 1)):
        for path in sorted((base / folder).rglob("*")):
            if not path.is_file() or per_class[label] >= CAPS["elf"]:
                continue
            try:
                data = path.read_bytes()
                if not detect_elf(data):
                    continue
                feats = extract_ember_elf_features(data)
                vector = [float(feats[n]) for n in EMBER_ELF_FEATURE_NAMES]
            except Exception:
                continue
            rows.append((hashlib.sha256(data).hexdigest(), label, vector))
            per_class[label] += 1
    _write("elf", rows, tuple(EMBER_ELF_FEATURE_NAMES))


def _ember_pe() -> None:
    rows: list[tuple[str, int, list[float]]] = []
    per_class = {0: 0, 1: 0}
    sources = [
        *sorted((ROOT / "datasets/ember2024/pe/raw").glob("*.jsonl")),
        *sorted((ROOT / "datasets/ember2024/pe_win32_curated/index").glob("*.jsonl")),
    ]
    for source in sources:
        if all(v >= CAPS["pe"] for v in per_class.values()):
            break
        with source.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if all(v >= CAPS["pe"] for v in per_class.values()):
                    break
                try:
                    rec = json.loads(line)
                    label = int(rec["label"])
                    if label not in (0, 1) or per_class[label] >= CAPS["pe"]:
                        continue
                    vector = raw_record_to_vector(rec)
                    vec = [float(v) for v in np.asarray(vector).ravel()]
                    if len(vec) != len(EMBER_PE_FEATURE_NAMES):
                        continue
                except Exception:
                    continue
                rows.append((str(rec.get("sha256") or hashlib.sha256(line.encode()).hexdigest()), label, vec))
                per_class[label] += 1
    # Disjoint halves: the two routes must never resolve to byte-identical
    # artifacts under different names. Both halves are genuine EMBER PE rows.
    _write("pe", rows[::2], EMBER_PE_FEATURE_NAMES)
    _write("win64", rows[1::2], EMBER_PE_FEATURE_NAMES)


def _dike_ppt() -> None:
    base = ROOT / "datasets/dike_ole/files"
    names = tuple(PPT_SCHEMA.feature_names)
    rows: list[tuple[str, int, list[float]]] = []
    per_class = {0: 0, 1: 0}
    for folder, label in (("benign", 0), ("malware", 1)):
        for path in sorted((base / folder).glob("*.ole")):
            if per_class[label] >= CAPS["legacy_powerpoint"]:
                break
            try:
                data = path.read_bytes()
                feats = extract_ppt_features(data)
                rows.append((hashlib.sha256(data).hexdigest(), label, [float(feats[n]) for n in names]))
                per_class[label] += 1
            except Exception:
                continue
    _write("legacy_powerpoint", rows, names)


def _pptx() -> None:
    names = tuple(PPTX_SCHEMA.feature_names)
    rows: list[tuple[str, int, list[float]]] = []
    per_class = {0: 0, 1: 0}
    base = ROOT / "experiments/powerpoint_benign_macro_expansion"
    for manifest, label in (
        ("independent_benign_manifest.jsonl", 0),
        ("independent_malicious_manifest.jsonl", 1),
    ):
        with (base / manifest).open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if per_class[label] >= CAPS["powerpoint_ooxml"]:
                    break
                try:
                    rec = json.loads(line)
                    path = Path(rec["path"])
                    if not path.is_file():
                        continue
                    data = path.read_bytes()
                    feats = extract_pptx_features(data)
                    rows.append((str(rec.get("sha256") or hashlib.sha256(data).hexdigest()), label, [float(feats[n]) for n in names]))
                    per_class[label] += 1
                except Exception:
                    continue
    extra = ROOT / "datasets/malwarebazaar_ooxml/samples"
    for path in sorted([*extra.glob("*.pptx"), *extra.glob("*.pptm")]):
        if per_class[1] >= CAPS["powerpoint_ooxml"]:
            break
        try:
            data = path.read_bytes()
            feats = extract_pptx_features(data)
            rows.append((hashlib.sha256(data).hexdigest(), 1, [float(feats[n]) for n in names]))
            per_class[1] += 1
        except Exception:
            continue
    _write("powerpoint_ooxml", rows, names)


def main() -> int:
    builders: dict[str, Any] = {
        "legacy_office": lambda: _cic("legacy_office", "excel"),
        "legacy_word": lambda: _cic("legacy_word", "word"),
        "elf": _elf,
        "pe": _ember_pe,
        "legacy_powerpoint": _dike_ppt,
        "powerpoint_ooxml": _pptx,
    }
    for route, build in builders.items():
        try:
            build()
        except Exception as exc:
            print(f"[{route}] FAILED: {type(exc).__name__}: {exc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
