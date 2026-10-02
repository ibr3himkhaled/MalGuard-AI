from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from config.settings import settings
from malguard.common.utils.file_utils import safe_ensure_dir
from malguard.common.utils.logger import get_logger
from malguard.datasets.base import BaseDatasetAdapter, DatasetContract

logger = get_logger("sorel_adapter")

SOREL_URL = "https://github.com/sophos-ai/SOREL-20M"


class SORELAdapter(BaseDatasetAdapter):
    name = "sorel"
    version = "20m"
    target_analyzer = "pe"
    description = "SOREL-20M: Sophos-ReversingLabs 20 million PE sample dataset."

    contract = DatasetContract(
        expected_features=None,
        required_features=None,
        label_column="label",
        format="SOREL-20M (parquet or .npz with `features`/`labels` arrays)",
        source=SOREL_URL,
        notes=[
            "no declared feature contract: the .npz path stores a positional "
            "matrix with no column names, so feature identity is unverifiable",
            "not usable for universal-model training without a mapping layer",
        ],
    )

    def __init__(self, data_dir: Path | None = None) -> None:
        self._data_dir = data_dir or settings.dataset_path / "sorel"
        safe_ensure_dir(self._data_dir)

    @property
    def data_dir(self) -> Path:
        return self._data_dir

    def download(self, dest: Path) -> Path:
        logger.info(
            f"SOREL-20M dataset must be downloaded manually from {SOREL_URL}. "
            f"Place the extracted data in: {self.data_dir}"
        )
        return self.data_dir

    def load(self) -> tuple[pd.DataFrame, pd.Series]:
        parquet_path = self.data_dir / "sorel.parquet"
        npz_path = self.data_dir / "sorel_features.npz"

        if parquet_path.exists():
            df = pd.read_parquet(parquet_path)
        elif npz_path.exists():
            data = np.load(npz_path)
            X = pd.DataFrame(data["features"])
            y = pd.Series(data["labels"], dtype=int)
            logger.info(f"Loaded {len(X)} SOREL samples")
            return X, y
        else:
            logger.warning(f"No SOREL data found in {self.data_dir}")
            return pd.DataFrame(), pd.Series(dtype=int)

        if "label" not in df.columns:
            logger.warning("SOREL data missing label column")
            return pd.DataFrame(), pd.Series(dtype=int)

        y = df["label"].astype(int)
        X = df.drop(columns=["label"], errors="ignore")

        logger.info(
            f"Loaded {len(X)} SOREL samples "
            f"({y.sum()} malware, {len(y) - y.sum()} benign)"
        )
        return X, y
