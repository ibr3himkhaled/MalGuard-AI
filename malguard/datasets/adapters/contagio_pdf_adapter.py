from __future__ import annotations

from pathlib import Path

import pandas as pd

from config.settings import settings
from malguard.common.utils.file_utils import safe_ensure_dir
from malguard.common.utils.logger import get_logger
from malguard.datasets.base import BaseDatasetAdapter, DatasetContract

logger = get_logger("contagio_pdf_adapter")

CONTAGIO_PDF_URL = "https://contagiodump.blogspot.com/"


class ContagioPDFAdapter(BaseDatasetAdapter):
    name = "contagio_pdf"
    version = "1.0"
    target_analyzer = "pdf"
    description = (
        "Contagio PDF Malware Dataset: collection of malicious and benign PDF files."
    )

    contract = DatasetContract(
        expected_features=None,
        required_features=None,
        label_column="label",
        format="Contagio PDF (CSV or parquet, one row per document)",
        source=CONTAGIO_PDF_URL,
        notes=[
            "no declared feature contract: Contagio features are PDF-specific and "
            "are not mapped onto the 231-key universal schema",
            "not usable for universal-model training without a mapping layer",
        ],
    )

    def __init__(self, data_dir: Path | None = None) -> None:
        self._data_dir = data_dir or settings.dataset_path / "contagio_pdf"
        safe_ensure_dir(self._data_dir)

    @property
    def data_dir(self) -> Path:
        return self._data_dir

    def download(self, dest: Path) -> Path:
        logger.info(
            f"Contagio PDF dataset must be downloaded from {CONTAGIO_PDF_URL}. "
            f"Place data in: {self.data_dir}"
        )
        return self.data_dir

    def load(self) -> tuple[pd.DataFrame, pd.Series]:
        csv_path = self.data_dir / "contagio_pdf.csv"
        parquet_path = self.data_dir / "contagio_pdf.parquet"

        df = (
            pd.read_parquet(parquet_path)
            if parquet_path.exists()
            else pd.read_csv(csv_path)
            if csv_path.exists()
            else pd.DataFrame()
        )

        if df.empty:
            logger.warning(f"No Contagio PDF data found in {self.data_dir}")
            return pd.DataFrame(), pd.Series(dtype=int)

        if "label" not in df.columns:
            logger.warning("Contagio PDF data missing label column")
            return pd.DataFrame(), pd.Series(dtype=int)

        y = df["label"].astype(int)
        X = df.drop(columns=["label", "sha256", "filename"], errors="ignore")

        logger.info(
            f"Loaded {len(X)} Contagio PDF samples "
            f"({y.sum()} malware, {len(y) - y.sum()} benign)"
        )
        return X, y
