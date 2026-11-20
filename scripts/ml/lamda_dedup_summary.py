"""LAMDA dedup / uniqueness / coverage summary."""

from __future__ import annotations

import os

import polars as pl

BASE = os.environ.get("LAMDA_BASE", "E:/Malguard_External/android/lamda_baseline")
YEARS = [2013, 2014, 2016, 2017, 2018, 2019, 2020, 2021, 2022, 2023, 2024, 2025]


def main() -> None:
    all_hashes: list[str] = []
    per_file: list[dict] = []
    for year in YEARS:
        for split in ["train", "test"]:
            p = os.path.join(BASE, "Baseline", str(year), f"{year}_{split}.parquet")
            if not os.path.exists(p):
                continue
            df = pl.read_parquet(p)
            cols = df.columns
            h = "hash" if "hash" in cols else None
            l = "label" if "label" in cols else None
            n = df.height
            n_hash = df[h].drop_nulls().n_unique() if h else None
            n_sha_null = df[h].is_null().sum() if h else 0
            n_lab = df[l].value_counts().sort("label").to_dicts() if l else None
            pos = df.filter(pl.col(l) == 1).height if l else 0
            ratio = round(pos / n, 4) if n else None
            per_file.append(
                {
                    "file": f"{year}_{split}",
                    "rows": n,
                    "sha256_unique": n_hash,
                    "sha256_null": n_sha_null,
                    "n_mal": pos,
                    "mal_ratio": ratio,
                    "cols": len(cols),
                }
            )
            if h:
                all_hashes.extend(df[h].drop_nulls().to_list())
    total = sum(x["rows"] for x in per_file)
    uniq = len(set(all_hashes))
    dupes = len(all_hashes) - uniq
    print(f"TOTAL_ROWS={total}")
    print(f"UNIQUE_SHA256={uniq}")
    print(f"ROWS_DUPLICATED={dupes}")
    print(f"REPEATED_HASH_INSTANCES={dupes}")
    for x in per_file:
        print(
            f"{x['file']}: rows={x['rows']} sha_unique={x['sha256_unique']} sha_null={x['sha256_null']} "
            f"n_mal={x['n_mal']} mal_ratio={x['mal_ratio']} cols={x['cols']}"
        )


if __name__ == "__main__":
    main()
