from __future__ import annotations

from pathlib import Path

import pandas as pd

from config.settings import settings
from malguard.common.utils.file_utils import safe_ensure_dir
from malguard.common.utils.logger import get_logger
from malguard.datasets.base import BaseDatasetAdapter, DatasetContract

logger = get_logger("bodmas_adapter")

BODMAS_URL = "https://github.com/whyisyoung/BODMAS"


class BODMASAdapter(BaseDatasetAdapter):
    name = "bodmas"
    version = "1.0"
    target_analyzer = "pe"
    description = "BODMAS: Blue Hexagon Open Dataset for Malware Analysis (PE samples)."

    contract = DatasetContract(
        expected_features=None,
        required_features=None,
        label_column="label",
        format="BODMAS (parquet or CSV, one row per sample)",
        source=BODMAS_URL,
        notes=[
            "no declared feature contract: BODMAS ships its own 213-column layout "
            "and is not mapped onto the 231-key universal schema",
            "not usable for universal-model training without a mapping layer",
        ],
    )

    def __init__(self, data_dir: Path | None = None) -> None:
        self._data_dir = data_dir or settings.dataset_path / "bodmas"
        safe_ensure_dir(self._data_dir)

    @property
    def data_dir(self) -> Path:
        return self._data_dir

    def download(self, dest: Path) -> Path:
        logger.info(
            f"BODMAS dataset must be downloaded manually from {BODMAS_URL}. "
            f"Place the extracted data in: {self.data_dir}"
        )
        return self.data_dir

    def load(self) -> tuple[pd.DataFrame, pd.Series]:
        parquet_path = self.data_dir / "bodmas.parquet"
        csv_path = self.data_dir / "bodmas.csv"

        if parquet_path.exists():
            df = pd.read_parquet(parquet_path)
        elif csv_path.exists():
            df = pd.read_csv(csv_path)
        else:
            logger.warning(f"No BODMAS data found in {self.data_dir}")
            return pd.DataFrame(), pd.Series(dtype=int)

        if "label" not in df.columns and "malicious" in df.columns:
            df = df.rename(columns={"malicious": "label"})

        if "label" not in df.columns:
            logger.warning("BODMAS data missing label column")
            return pd.DataFrame(), pd.Series(dtype=int)

        y = df["label"].astype(int)
        X = df.drop(columns=["label", "sha256", "md5"], errors="ignore")

        logger.info(
            f"Loaded {len(X)} BODMAS samples "
            f"({y.sum()} malware, {len(y) - y.sum()} benign)"
        )
        return X, y
