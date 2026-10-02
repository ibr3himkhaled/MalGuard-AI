from __future__ import annotations

from pathlib import Path

import pandas as pd

from config.settings import settings
from malguard.common.utils.file_utils import safe_ensure_dir
from malguard.common.utils.logger import get_logger
from malguard.datasets.base import BaseDatasetAdapter, DatasetContract

logger = get_logger("drebin_adapter")

DREBIN_URL = "https://www.sec.cs.tu-bs.de/~danarp/drebin/"


class DrebinAdapter(BaseDatasetAdapter):
    name = "drebin"
    version = "1.0"
    target_analyzer = "apk"
    description = (
        "Drebin: Android malware dataset with 215 features from permissions, "
        "API calls, intents."
    )

    contract = DatasetContract(
        expected_features=None,
        required_features=None,
        label_column="label",
        format="Drebin (parquet / feather / CSV, one row per APK)",
        source=DREBIN_URL,
        notes=[
            "no declared feature contract: Drebin's 215 columns are APK-specific "
            "and are not mapped onto the 231-key universal schema",
            "not usable for universal-model training without a mapping layer",
        ],
    )

    def __init__(self, data_dir: Path | None = None) -> None:
        self._data_dir = data_dir or settings.dataset_path / "drebin"
        safe_ensure_dir(self._data_dir)

    @property
    def data_dir(self) -> Path:
        return self._data_dir

    def download(self, dest: Path) -> Path:
        logger.info(
            f"Drebin dataset must be downloaded manually from {DREBIN_URL}. "
            f"Place the extracted data in: {self.data_dir}"
        )
        return self.data_dir

    def load(self) -> tuple[pd.DataFrame, pd.Series]:
        parquet_path = self.data_dir / "drebin.parquet"
        csv_path = self.data_dir / "drebin.csv"
        feather_path = self.data_dir / "drebin.feather"

        if parquet_path.exists():
            df = pd.read_parquet(parquet_path)
        elif feather_path.exists():
            df = pd.read_feather(feather_path)
        elif csv_path.exists():
            df = pd.read_csv(csv_path)
        else:
            logger.warning(f"No Drebin data found in {self.data_dir}")
            return pd.DataFrame(), pd.Series(dtype=int)

        if "label" not in df.columns and "class" in df.columns:
            df = df.rename(columns={"class": "label"})
        if "label" not in df.columns:
            logger.warning("Drebin data missing label column")
            return pd.DataFrame(), pd.Series(dtype=int)

        y = df["label"].astype(int)
        X = df.drop(columns=["label", "sha256", "md5"], errors="ignore")

        logger.info(
            f"Loaded {len(X)} Drebin samples "
            f"({y.sum()} malware, {len(y) - y.sum()} benign)"
        )
        return X, y
