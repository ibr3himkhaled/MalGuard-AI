"""Acquire LAMDA Baseline parquet files from the official Hugging Face repository."""

from __future__ import annotations

import os

from huggingface_hub import hf_hub_download

REPO_ID = "IQSeC-Lab/LAMDA"
DEST = os.environ.get("LAMDA_DOWNLOAD_DIR", "E:/MalGuard_External/android/lamda_baseline")

FILES = ["Baseline/feature_mapping.csv"]
YEARS = [2013, 2014, 2016, 2017, 2018, 2019, 2020, 2021, 2022, 2023, 2024, 2025]
for year in YEARS:
    FILES.append(f"Baseline/{year}/{year}_train.parquet")
    FILES.append(f"Baseline/{year}/{year}_test.parquet")


if __name__ == "__main__":
    os.makedirs(DEST, exist_ok=True)
    for f in FILES:
        p = hf_hub_download(
            repo_id=REPO_ID,
            filename=f,
            repo_type="dataset",
            local_dir=DEST,
            local_dir_use_symlinks=False,
        )
        print("DOWNLOADED", f, "->", p, flush=True)
