"""Concise inspection of acquired LAMDA Baseline parquet files."""

from __future__ import annotations

import os

import polars as pl

BASE = os.environ.get("LAMDA_BASE", "E:/Malguard_External/android/lamda_baseline")
YEARS = [2013, 2014, 2016, 2017, 2018, 2019, 2020, 2021, 2022, 2023, 2024, 2025]


def summarize(p: str) -> None:
    if not os.path.exists(p):
        print(f"MISSING {p}")
        return
    df = pl.read_parquet(p)
    cols = df.columns
    label = "label" if "label" in cols else None
    vt = "vt_count" if "vt_count" in cols else None
    ym = "year_month" if "year_month" in cols else None
    hashc = "sha256" if "sha256" in cols else None
    fam = "family" if "family" in cols else None
    feat_cols = [c for c in cols if c.startswith("feat_")]
    n = df.height
    line = f"{os.path.basename(p)}: rows={n}"
    if label:
        dist = dict(df.group_by("label").len().sort("label").iter_rows())
        line += f" | label_dist={dist}"
    if vt:
        dist = dict(df.group_by("vt_count").len().sort("vt_count").iter_rows())
        line += f" | vt_dist={dist}"
    if ym:
        uniq = df["year_month"].drop_nulls().unique().sort().to_list()
        line += f" | year_month_range={uniq[0] if uniq else None}..{uniq[-1] if uniq else None} (n={len(uniq)})"
    if hashc:
        line += f" | sha256_null={df['sha256'].is_null().sum()}"
    if fam:
        line += f" | n_families={len(df['family'].drop_nulls().unique().to_list())}"
    line += f" | n_feat_cols={len(feat_cols)} feat_dtype={df[feat_cols[0]].dtype if feat_cols else None}"
    print(line, flush=True)


def main() -> None:
    for year in YEARS:
        for split in ["train", "test"]:
            summarize(os.path.join(BASE, "Baseline", str(year), f"{year}_{split}.parquet"))
    # totals
    total_rows = 0
    total_pos = 0
    for year in YEARS:
        for split in ["train", "test"]:
            p = os.path.join(BASE, "Baseline", str(year), f"{year}_{split}.parquet")
            if not os.path.exists(p):
                continue
            df = pl.read_parquet(p)
            total_rows += df.height
            if "label" in df.columns and split == "test":
                total_pos += df.filter(pl.col("label") == 1).height
    print(f"\nTOTAL_ROWS_ALL_SPLIT={total_rows} TOTAL_TEST_POS={total_pos}")


if __name__ == "__main__":
    main()
