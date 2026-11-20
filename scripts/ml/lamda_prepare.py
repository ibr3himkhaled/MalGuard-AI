"""Prepare the acquired LAMDA Baseline BoW matrix into a training-ready sparse corpus.

Reads the parquet files downloaded by ``scripts/ml/lamda_acquire_baseline.py`` from
``E:/Malguard_External/android/lamda_baseline/Baseline`` and emits a scipy sparse CSR
matrix plus aligned label / metadata arrays plus an audit ledger.

This script is part of the dataset phase only. It does not touch production models,
schemas, thresholds or serving code.

Run:
    python -m scripts.ml.lamda_prepare
"""

from __future__ import annotations

import os
from typing import Any

import numpy as np
import polars as pl
import scipy.sparse as sp

BASE = os.environ.get("LAMDA_BASE", "E:/Malguard_External/android/lamda_baseline")
OUT = os.environ.get(
    "LAMDA_PREPARED",
    "E:/MalGuard_External/android/lamda_baseline/processed/lamda_baseline.npz",
)

EXPECTED_FEAT_COUNT = 4561
FEAT_COLUMNS = [f"feat_{i}" for i in range(EXPECTED_FEAT_COUNT)]
YEARS = [2013, 2014, 2016, 2017, 2018, 2019, 2020, 2021, 2022, 2023, 2024, 2025]
SPLITS = ["train", "test"]


def _check(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _build_split_matrix(path: str) -> tuple[sp.csr_matrix, np.ndarray, dict[str, Any]]:
    df = pl.read_parquet(path)
    _check(
        set(df.columns)
        == set(FEAT_COLUMNS) | {"hash", "label", "family", "vt_count", "year_month"},
        f"{path}: unexpected columns: {sorted(df.columns)}",
    )
    X = sp.csr_matrix(np.asarray(df.select(FEAT_COLUMNS).to_numpy(), dtype=np.float32))
    y = df["label"].to_numpy().astype(np.int64)
    hashes = df["hash"].to_numpy().astype(str)
    families = df["family"].to_numpy().astype(str)
    vt_counts = df["vt_count"].to_numpy().astype(np.float64)
    year_months = df["year_month"].to_numpy().astype(str)
    _check(
        not bool(np.isnan(df.select(FEAT_COLUMNS).to_numpy().astype(np.float64)).any()),
        f"{path}: nulls",
    )
    _check(
        bool(((df.select(FEAT_COLUMNS).to_numpy().astype(np.float64) >= 0)).all()),
        f"{path}: negative feature values",
    )
    _check(
        bool(((df.select(FEAT_COLUMNS).to_numpy().astype(np.float64) <= 256)).all()),
        f"{path}: implausible feature magnitude",
    )
    _check(bool(set(y.tolist()) <= {0, 1}), f"{path}: labels outside {{0,1}}")
    _check(not bool(np.isnan(vt_counts).any()), f"{path}: null vt_count")
    _check(
        not bool((np.asarray(year_months, dtype=object) == "").any()),
        f"{path}: null year_month",
    )
    audit = {
        "path": path,
        "rows": int(df.height),
        "malicious": int(y.sum()),
        "benign": int((y == 0).sum()),
    }
    return X, y, {
        "X": X,
        "y": y,
        "hashes": hashes,
        "families": families,
        "vt_counts": vt_counts,
        "year_months": year_months,
        "split": np.asarray(
            [str(p).rsplit("_", 1)[1] for p in [path]],
            dtype=object,
        ),
        "audit": audit,
    }


def main() -> None:
    blocks: list[sp.csr_matrix] = []
    ys: list[np.ndarray] = []
    hashes: list[np.ndarray] = []
    families: list[np.ndarray] = []
    vts: list[np.ndarray] = []
    yms: list[np.ndarray] = []
    splits: list[np.ndarray] = []
    audits: list[dict[str, Any]] = []
    excluded: list[dict[str, Any]] = []

    for year in YEARS:
        for split in SPLITS:
            path = os.path.join(BASE, "Baseline", str(year), f"{year}_{split}.parquet")
            _check(os.path.exists(path), f"missing parquet: {path}")
            X, y, meta = _build_split_matrix(path)
            blocks.append(X)
            ys.append(y)
            hashes.append(meta["hashes"])
            families.append(meta["families"])
            vts.append(meta["vt_counts"])
            yms.append(meta["year_months"])
            splits.append(np.asarray([split] * int(y.shape[0]), dtype=object))
            audits.append(meta["audit"])

            # label/hash consistency and binary sanity already enforced inside _build_split_matrix
            for i in range(int(y.shape[0])):
                if int(y[i]) not in (0, 1) or str(hashes[-1][i]) == "":
                    excluded.append({"path": path, "row": i, "reason": "invalid label/hash"})

    X = sp.vstack(blocks).tocsr()
    y = np.concatenate(ys)
    hashes = np.concatenate(hashes)
    families = np.concatenate(families)
    vts = np.concatenate(vts)
    yms = np.concatenate(yms)
    splits = np.concatenate(splits)

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    sp.save_npz(OUT, X)
    np.savez(
        OUT.replace(".npz", "_meta.npz"),
        y=y,
        hashes=hashes.astype(object),
        families=families.astype(object),
        vt_counts=vts.astype(np.float64),
        year_months=yms.astype(object),
        splits=splits.astype(object),
        audits=np.asarray(audits, dtype=object),
    )
    print(f"WROTE {OUT}")
    print(f"ROWS={X.shape[0]} EXCLUDED={len(excluded)} FEAT_DIMS={X.shape[1]}")


if __name__ == "__main__":
    main()
