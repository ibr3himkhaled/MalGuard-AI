from __future__ import annotations

from pathlib import Path

import pandas as pd

from config.settings import settings
from malguard.common.utils.file_utils import safe_ensure_dir
from malguard.common.utils.logger import get_logger
from malguard.datasets.base import BaseDatasetAdapter, DatasetContract

logger = get_logger("cic_maldroid_adapter")

CIC_MALDROID_URL = "https://www.unb.ca/cic/datasets/maldroid.html"


class CICMalDroidAdapter(BaseDatasetAdapter):
    name = "cic_maldroid"
    version = "2020"
    target_analyzer = "apk"
    description = (
        "CICMalDroid 2020: Android malware dataset with static and dynamic "
        "features across 5 categories."
    )

    contract = DatasetContract(
        expected_features=None,
        required_features=None,
        label_column="label",
        format="CICMalDroid2020 (CSV or parquet, one row per APK)",
        source=CIC_MALDROID_URL,
        notes=[
            "no declared feature contract: CICMalDroid features are APK-specific "
            "and are not mapped onto the 231-key universal schema",
            "not usable for universal-model training without a mapping layer",
        ],
    )

    def __init__(self, data_dir: Path | None = None) -> None:
        self._data_dir = data_dir or settings.dataset_path / "cic_maldroid"
        safe_ensure_dir(self._data_dir)

    @property
    def data_dir(self) -> Path:
        return self._data_dir

    def download(self, dest: Path) -> Path:
        logger.info(
            f"CICMalDroid dataset must be downloaded from {CIC_MALDROID_URL}. "
            f"Place data in: {self.data_dir}"
        )
        return self.data_dir

    def load(self) -> tuple[pd.DataFrame, pd.Series]:
        csv_path = self.data_dir / "CICMalDroid2020.csv"
        parquet_path = self.data_dir / "cic_maldroid.parquet"

        if parquet_path.exists():
            df = pd.read_parquet(parquet_path)
        elif csv_path.exists():
            df = pd.read_csv(csv_path, low_memory=False)
        else:
            logger.warning(f"No CICMalDroid data found in {self.data_dir}")
            return pd.DataFrame(), pd.Series(dtype=int)

        if "label" not in df.columns and "class" in df.columns:
            df = df.rename(columns={"class": "label"})
        if "label" not in df.columns:
            logger.warning("CICMalDroid data missing label column")
            return pd.DataFrame(), pd.Series(dtype=int)

        y = df["label"].astype(int)
        type_cols = ["sha256", "md5", "sha1", "package", "app_name"]
        X = df.drop(
            columns=[c for c in type_cols if c in df.columns] + ["label"],
            errors="ignore",
        )
        X = X.select_dtypes(include=["number"]).fillna(0)

        logger.info(
            f"Loaded {len(X)} CICMalDroid samples "
            f"({y.sum()} malware, {len(y) - y.sum()} benign)"
        )
        return X, y
