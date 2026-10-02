from __future__ import annotations

from pathlib import Path

import pandas as pd

from config.settings import settings
from malguard.common.utils.file_utils import safe_ensure_dir
from malguard.common.utils.logger import get_logger
from malguard.datasets.base import BaseDatasetAdapter, DatasetContract

logger = get_logger("powershell_adapter")

PS_URL = "https://github.com/das-lab/malicious-powershell-detection"


class PowerShellAdapter(BaseDatasetAdapter):
    name = "powershell_malware"
    version = "1.0"
    target_analyzer = "script"
    description = (
        "PowerShell Malware Dataset: collection of malicious and benign "
        "PowerShell scripts with extracted features."
    )

    contract = DatasetContract(
        expected_features=None,
        required_features=None,
        label_column="label",
        format="PowerShell (CSV or parquet, one row per script)",
        source=PS_URL,
        notes=[
            "target analyzer is 'script'; no PowerShell analyzer ships in this "
            "build, so this dataset has no consumer",
            "no declared feature contract",
        ],
    )

    def __init__(self, data_dir: Path | None = None) -> None:
        self._data_dir = data_dir or settings.dataset_path / "powershell"
        safe_ensure_dir(self._data_dir)

    @property
    def data_dir(self) -> Path:
        return self._data_dir

    def download(self, dest: Path) -> Path:
        logger.info(
            f"PowerShell dataset must be downloaded from {PS_URL}. "
            f"Place data in: {self.data_dir}"
        )
        return self.data_dir

    def load(self) -> tuple[pd.DataFrame, pd.Series]:
        csv_path = self.data_dir / "powershell.csv"
        parquet_path = self.data_dir / "powershell.parquet"

        df = (
            pd.read_parquet(parquet_path)
            if parquet_path.exists()
            else pd.read_csv(csv_path)
            if csv_path.exists()
            else pd.DataFrame()
        )

        if df.empty:
            logger.warning(f"No PowerShell data found in {self.data_dir}")
            return pd.DataFrame(), pd.Series(dtype=int)

        if "label" not in df.columns:
            logger.warning("PowerShell data missing label column")
            return pd.DataFrame(), pd.Series(dtype=int)

        y = df["label"].astype(int)
        X = df.drop(columns=["label", "script", "text", "content"], errors="ignore")

        logger.info(
            f"Loaded {len(X)} PowerShell samples "
            f"({y.sum()} malware, {len(y) - y.sum()} benign)"
        )
        return X, y
