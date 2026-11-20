"""LAMDA feature null/value diagnostics for a single file."""

from __future__ import annotations

import os

import polars as pl

BASE = os.environ.get("LAMDA_BASE", "E:/Malguard_External/android/lamda_baseline")


def main() -> None:
    p = os.path.join(BASE, "Baseline", "2013", "2013_train.parquet")
    df = pl.read_parquet(p)
    meta = [c for c in df.columns if not c.startswith("feat_")]
    feats = [c for c in df.columns if c.startswith("feat_")]
    print("META:", meta)
    print("N_FEAT:", len(feats))
    total_nulls = 0
    max_val = 0
    for c in feats:
        s = df[c]
        nulls = int(s.null_count())
        total_nulls += nulls
        if nulls:
            print("NULL COL", c, nulls)
        mx = int(s.max()) if len(s) and s.drop_nulls().len() > 0 else 0
        max_val = max(max_val, mx)
    print("TOTAL_FEAT_NULLS:", total_nulls)
    print("MAX_FEAT_VALUE:", max_val)
    print("LABELS:", df["label"].value_counts().sort("label").to_dict(as_series=False))
    print("FAMILIES_SAMPLE:", sorted(df["family"].unique().to_list())[:20])
    print("YEAR_MONTHS:", df["year_month"].unique().sort().to_list())


if __name__ == "__main__":
    main()
