from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Any

import pandas as pd

from config.settings import settings
from malguard.common.utils.file_utils import safe_ensure_dir
from malguard.common.utils.logger import get_logger
from malguard.datasets.base import BaseDatasetAdapter, DatasetContract

logger = get_logger("ember_adapter")

#: ``test_features`` is deliberately ``None``: EMBER v2 ships no public test
#: archive. The annotation keeps the optional field honest instead of letting a
#: ``str`` annotation hide a ``None`` that would crash at download time.
EMBER_URLS: dict[str, dict[str, str | None]] = {

    "v2": {
        "train_features": "https://ember.elastic.co/ember_features.tar.gz",
        "test_features": None,
    },
}

EMBER_FEATURE_COUNT = 2381

#: EMBER v2 nests its feature vector under a single ``features`` key rather than
#: using flat named columns, so the generic schema tier needs this to see the
#: real 2381 names.
EMBER_ROW_FEATURES = [f"f{i}" for i in range(EMBER_FEATURE_COUNT)]


def _ember_row_features(row: dict[str, Any]) -> dict[str, float]:
    vec = row.get("features") or []
    return {name: float(v) for name, v in zip(EMBER_ROW_FEATURES, vec, strict=False)}


class EmberAdapter(BaseDatasetAdapter):
    name = "ember"
    version = "2.0"
    target_analyzer = "pe"
    description = (
        "EMBER PE Malware Dataset v2. Elastic Malware Benchmark for Empowering "
        "Researchers."
    )

    contract = DatasetContract(
        expected_features=EMBER_ROW_FEATURES,
        required_features=EMBER_ROW_FEATURES,
        label_column="label",
        row_features=_ember_row_features,
        format="EMBER v2 (JSONL, one object per PE with a nested 2381-float vector)",
        source="https://ember.elastic.co",
        notes=[
            "features are positional, not named: the contract is f0..f2380 in the "
            "upstream order, so it does NOT satisfy the 231-key universal schema",
            "not usable for universal-model training without a mapping layer",
            "load() silently drops rows whose vector length is not exactly 2381",
        ],
    )

    def __init__(self, data_dir: Path | None = None) -> None:
        self._data_dir = data_dir or settings.dataset_path / "ember"
        safe_ensure_dir(self._data_dir)

    @property
    def data_dir(self) -> Path:
        return self._data_dir

    def download(self, dest: Path) -> Path:
        dest_path = dest or self.data_dir
        safe_ensure_dir(dest_path)

        import urllib.request

        url = EMBER_URLS["v2"]["train_features"]
        if not url:
            raise ValueError(
                f"no EMBER v2 train_features URL configured; refusing to download "
                f"from {url!r}"
            )
        archive_path = dest_path / "ember_features.tar.gz"


        if not archive_path.exists():
            logger.info(f"Downloading EMBER from {url}...")
            urllib.request.urlretrieve(url, archive_path)
            logger.info("Download complete")

        import tarfile
        with tarfile.open(archive_path, "r:gz") as tar:
            tar.extractall(path=dest_path)

        return dest_path

    def load(self) -> tuple[pd.DataFrame, pd.Series]:
        features_path = self.data_dir / "test_features.jsonl"
        if not features_path.exists():
            features_path = self.data_dir / "train_features.jsonl"
        if not features_path.exists():
            gz_path = self.data_dir / "test_features.jsonl.gz"
            if gz_path.exists():
                features_path = gz_path
            else:
                gz_path = self.data_dir / "train_features.jsonl.gz"
                if gz_path.exists():
                    features_path = gz_path

        feature_rows: list[list[float]] = []
        labels: list[int] = []
        feature_names = [f"f{i}" for i in range(EMBER_FEATURE_COUNT)]

        open_func = gzip.open if str(features_path).endswith(".gz") else open
        open_mode = "rt" if str(features_path).endswith(".gz") else "r"

        with open_func(features_path, open_mode) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    record: dict[str, Any] = json.loads(line)
                except json.JSONDecodeError:
                    continue

                label_val = record.get("label", -1)
                if label_val not in (0, 1):
                    continue

                raw_features = record.get("features", [])
                if not raw_features or len(raw_features) != EMBER_FEATURE_COUNT:
                    continue

                feature_rows.append([float(v) for v in raw_features])
                labels.append(int(label_val))

        if not feature_rows:
            logger.warning(f"No valid samples found in {features_path}")
            return pd.DataFrame(), pd.Series(dtype=int)

        X = pd.DataFrame(feature_rows, columns=feature_names)
        y = pd.Series(labels, dtype=int)

        logger.info(f"Loaded {len(X)} EMBER samples ({y.sum()} malware, {len(y) - y.sum()} benign)")
        return X, y
