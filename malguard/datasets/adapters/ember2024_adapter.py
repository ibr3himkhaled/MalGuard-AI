from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import pandas as pd

from config.settings import settings
from malguard.common.utils.file_utils import safe_ensure_dir
from malguard.common.utils.logger import get_logger
from malguard.datasets.base import BaseDatasetAdapter, DatasetContract
from malguard.ml.universal_features import flatten_features
from malguard.ml.universal_schema import FEATURE_NAMES, REQUIRED_KEYS

logger = get_logger("ember2024_adapter")

VALID_FILE_TYPES = ("pe", "apk", "pdf")
EMBER2024_REPO = "joyce8/EMBER2024"
PE_SUBTYPES = ("Win32", "Win64", "Dot_Net")

#: The 231-key universal contract, in model-input order. Declared here so the
#: schema tier can genuinely check conformance instead of guessing a width.
UNIVERSAL_FEATURES = list(FEATURE_NAMES)
UNIVERSAL_REQUIRED = sorted(REQUIRED_KEYS)


def _ember2024_contract(file_type: str) -> DatasetContract:
    populated = {"apk": True, "pdf": True, "pe": False}[file_type]
    return DatasetContract(
        expected_features=UNIVERSAL_FEATURES,
        required_features=UNIVERSAL_REQUIRED,
        label_column="label",
        flatten=flatten_features,
        format=(
            f"EMBER2024 {file_type.upper()} (thrember raw-feature JSONL, "
            "one object per sample)"
        ),
        source=f"https://huggingface.co/datasets/{EMBER2024_REPO}",
        notes=[
            "raw rows are thrember feature dicts; the 231-key model input is "
            "produced by flatten_features() plus zero-fill, so absent optional "
            "keys are expected, not violations",
            "schema_id of the contract is the universal schema digest",
        ]
        + (
            []
            if populated
            else [
                "NOT POPULATED: this directory exists but holds no data, so every "
                "state is 'missing' and no metric may be attributed to it"
            ]
        ),
    )


class Ember2024Adapter(BaseDatasetAdapter):
    name = "ember2024"
    version = "3.0"
    target_analyzer = "pe"

    def __init__(
        self,
        file_type: str = "pe",
        data_dir: Path | None = None,
        pe_subtypes: Sequence[str] | None = None,
    ) -> None:
        if file_type not in VALID_FILE_TYPES:
            raise ValueError(
                f"file_type must be one of {VALID_FILE_TYPES}, got {file_type!r}"
            )
        if pe_subtypes is not None:
            unknown = [s for s in pe_subtypes if s not in PE_SUBTYPES]
            if unknown:
                raise ValueError(
                    f"pe_subtypes must be a subset of {PE_SUBTYPES}, got {unknown!r}"
                )
            if not pe_subtypes:
                raise ValueError("pe_subtypes must not be empty")
        self.pe_subtypes: tuple[str, ...] = (
            tuple(pe_subtypes) if pe_subtypes is not None else PE_SUBTYPES
        )
        self.file_type = file_type
        self.target_analyzer = file_type
        self.name = f"ember2024_{file_type}"
        self.description = (
            f"EMBER2024 {file_type.upper()} samples from EMBER feature v3 (thrember). "
            f"{len(UNIVERSAL_FEATURES)} universal features."
        )
        self.contract = _ember2024_contract(file_type)
        self._data_dir = (data_dir or settings.dataset_path) / f"ember2024/{file_type}"
        self._raw_dir = self._data_dir / "raw"
        self._flat_dir = self._data_dir / "flat"
        self._feature_count: int | None = None
        # M8: probing must not fabricate the path layout. A probe of a missing
        # dataset has to be able to say "missing", and it used to be impossible
        # because __init__ created the directories it was then asked to check.
        if self._data_dir.exists():
            safe_ensure_dir(self._raw_dir)

    @property
    def data_dir(self) -> Path:
        return self._data_dir

    @property
    def _HF_file_type(self) -> str:
        if self.file_type == "pe":
            return "PE"
        return self.file_type.upper()

    def _hf_subtypes(self) -> list[str]:
        """Which EMBER2024 sub-corpora this instance is allowed to touch.

        The PE release is published as three separate archives whose combined
        size is ~23 GB (Win32 alone is 12.3 GB). Honouring every subtype by
        default was fine while PE was never populated, but it turns a call to
        ``download()`` into a multi-hour multi-gigabyte fetch that the caller
        almost certainly did not intend. Subtypes are therefore selectable, and
        the default remains the full PE release so existing callers behave
        exactly as before.
        """
        if self.file_type != "pe":
            return [self._HF_file_type]
        return list(self.pe_subtypes)

    def download(
        self,
        dest: Path | None = None,
        include_challenge: bool = False,
    ) -> Path:

        dest_path = Path(dest) if dest else self._raw_dir
        safe_ensure_dir(dest_path)

        subtypes = self._hf_subtypes()
        archives = [f"{s}_{split}.zip" for s in subtypes for split in ("train", "test")]
        if include_challenge:
            archives.append("challenge.zip")

        for zip_name in archives:
            zip_path = dest_path / zip_name
            if zip_path.exists():
                logger.info(f"  already cached: {zip_name}")
            else:
                logger.info(f"Downloading {zip_name} from HuggingFace...")
                try:
                    from huggingface_hub import hf_hub_download
                    cached = hf_hub_download(
                        repo_id=EMBER2024_REPO,
                        filename=zip_name,
                        repo_type="dataset",
                    )
                    shutil.copy2(cached, zip_path)
                except Exception as e:
                    logger.warning(f"Failed to download {zip_name}: {e}")
                    continue

            import zipfile
            with zipfile.ZipFile(zip_path, "r") as zf:
                zf.extractall(dest_path)
            logger.info(f"  extracted {zip_name}")

        return dest_path

    def _jsonl_sources(self) -> list[Path]:
        """Canonical ``raw/`` JSONL splits, which are the only source of truth.

        G8 removed the byte-identical ``flat/`` JSONL copies. Nothing may
        reintroduce them, so this returns the canonical paths and callers
        decide where (if anywhere) to materialise a working copy.
        """
        jsonl_sources: list[Path] = []
        subtypes = self._hf_subtypes()

        for subtype in subtypes:
            subtype_dir = self._raw_dir / subtype
            if subtype_dir.exists() and subtype_dir.is_dir():
                for split_dir in subtype_dir.iterdir():
                    if split_dir.is_dir():
                        jsonl_sources.extend(split_dir.glob("*.jsonl"))
            else:
                jsonl_sources.extend(self._raw_dir.glob(f"*{subtype}*.jsonl"))

        if not jsonl_sources:
            jsonl_sources.extend(self._raw_dir.glob("*.jsonl"))
        return jsonl_sources

    def _vectorize_into_workspace(self, workspace: Path) -> None:
        """Copy canonical JSONL into ``workspace`` and vectorize there.

        ``thrember.create_vectorized_features`` takes a single directory and
        writes the ``.dat`` files back into it, so vectorizing from ``raw/``
        directly would pollute the canonical tree. The copy is therefore made
        into a disposable directory that is thrown away afterwards, leaving
        only the ``.dat`` output in ``flat/``.
        """
        safe_ensure_dir(workspace)
        count = 0
        for f in self._jsonl_sources():
            shutil.copy2(f, workspace / f.name)
            count += 1
        logger.info(f"  staged {count} canonical JSONL files in {workspace}")

    def _ensure_vectorized(self) -> int:
        import thrember

        safe_ensure_dir(self._flat_dir)

        # Fast path: the vectorised features already exist, so there is nothing
        # to build and, critically, no reason to stage any JSONL. This check
        # must come before any staging; the pre-G8 code copied every raw split
        # into flat/ first and only then noticed the .dat files were present,
        # which silently undid the deduplication on each call.
        train_dat = self._flat_dir / "X_train.dat"
        if train_dat.exists():
            ext = thrember.PEFeatureExtractor()
            self._feature_count = ext.dim
            return ext.dim

        logger.info("Vectorizing raw features...")
        import tempfile

        with tempfile.TemporaryDirectory(prefix="ember2024-vectorize-") as tmp:
            workspace = Path(tmp)
            self._vectorize_into_workspace(workspace)
            try:
                thrember.create_vectorized_features(str(workspace), label_type="label")
            except ValueError as e:
                if "challenge" in str(e):
                    logger.info("No challenge set found (only train/test vectorized)")
                else:
                    raise
            # Keep only the derived .dat output; the staged JSONL is disposable.
            for dat in workspace.glob("*.dat"):
                shutil.move(str(dat), self._flat_dir / dat.name)

        ext = thrember.PEFeatureExtractor()
        self._feature_count = ext.dim
        return ext.dim

    def load(self) -> tuple[pd.DataFrame, pd.Series]:
        import thrember

        self._ensure_vectorized()
        flat_dir = self._flat_dir

        train_dat = flat_dir / "X_train.dat"
        test_dat = flat_dir / "X_test.dat"

        X_list: list[np.ndarray] = []
        y_list: list[np.ndarray] = []

        for subset_name, dat_path in [("train", train_dat), ("test", test_dat)]:
            if not dat_path.exists():
                continue
            X_sub, y_sub = thrember.read_vectorized_features(str(flat_dir), subset=subset_name)
            X_list.append(X_sub)
            y_list.append(y_sub)

        if not X_list:
            logger.warning("No vectorized data found. Run download() first, or no data available.")
            return pd.DataFrame(), pd.Series(dtype=int)

        X = np.concatenate(X_list, axis=0)
        y = np.concatenate(y_list, axis=0)

        feat_count = X.shape[1]
        feature_names = [f"f{i}" for i in range(feat_count)]
        df = pd.DataFrame(X, columns=feature_names)

        y_series = pd.Series(y.flatten() if y.ndim > 1 else y, dtype=int)

        mal = int(y_series.sum())
        ben = len(y_series) - mal
        logger.info(
            f"Loaded {len(df)} EMBER2024 {self.file_type.upper()} samples "
            f"({mal} malware, {ben} benign, {feat_count} features)"
        )
        return df, y_series

    def _flatten_jsonl_files_report(self) -> dict[str, Any]:
        """Report the ``flat/`` copy, which used to duplicate the raw JSONL.

        Historically ``_flatten_jsonl_files`` used ``shutil.copy2`` to place
        every raw split into ``flat/`` before vectorizing, a byte-identical
        copy that made the collection carry roughly twice the data it needed.
        G8 deleted those copies and vectorization now stages JSONL in a
        disposable directory, so ``flat_jsonl_files`` is expected to be 0 and
        stays 0. This is retained as a regression tripwire: if it ever becomes
        non-zero, something reintroduced the persistent copies.
        """
        raw = (
            {p.name: p.stat().st_size for p in self._raw_dir.glob("*.jsonl")}
            if self._raw_dir.exists()
            else {}
        )
        flat = {
            p.name: p.stat().st_size
            for p in self._flat_dir.glob("*.jsonl")
        } if self._flat_dir.exists() else {}
        dup_names = sorted(set(raw) & set(flat))
        dup_bytes = sum(raw[n] for n in dup_names)
        return {
            "raw_jsonl_files": len(raw),
            "flat_jsonl_files": len(flat),
            "duplicated_files": len(dup_names),
            "duplicated_bytes": dup_bytes,
            "raw_bytes": sum(raw.values()),
        }

