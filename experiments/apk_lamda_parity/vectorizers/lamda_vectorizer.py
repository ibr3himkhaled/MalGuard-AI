"""LAMDA feature vectorizer.

Maps extracted LAMDA-style tokens to the official 4,561-dimensional binary
feature vector using the released ``feature_mapping.csv`` and
``vocabulary_selected.txt`` artifacts from Hugging Face
``IQSeC-Lab/LAMDA`` (NPZ_Version/npz_Baseline/).

The mapping is exact: each token in ``vocabulary_selected.txt`` corresponds to
exactly one ``feat_<i>`` index (0..4560). Tokens not in the vocabulary are
ignored (they were filtered out by VarianceThreshold during official dataset
creation).

Output is a binary vector: 1.0 if the token is present in the sample, 0.0
otherwise. Feature ordering follows the official ``feat_0..feat_4560`` order.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Sequence

import numpy as np


class LamdaVectorizer:
    """Vectorizes LAMDA token lists into the official 4,561-dim feature vector."""

    EXPECTED_FEATURE_COUNT = 4561

    def __init__(
        self,
        mapping_path: Path,
        vocabulary_path: Path | None = None,
    ):
        self.mapping_path = mapping_path
        self.vocabulary_path = vocabulary_path

        # token -> feat_i mapping (from feature_mapping.csv)
        self.token_to_index: dict[str, int] = {}
        self.index_to_token: dict[int, str] = {}
        self.feature_names: list[str] = []

        self._load_mapping()

        # Optional: verify against vocabulary_selected.txt
        if vocabulary_path is not None:
            self._verify_vocabulary(vocabulary_path)

    def _load_mapping(self) -> None:
        """Load feature_mapping.csv and build token <-> index maps."""
        with open(self.mapping_path, "r", encoding="utf-8", newline="") as fh:
            reader = csv.DictReader(fh)
            if reader.fieldnames != ["feature_name", "mapped_name"]:
                raise ValueError(
                    f"Unexpected feature_mapping.csv columns: {reader.fieldnames}"
                )

            for row in reader:
                token = row["feature_name"]
                mapped = row["mapped_name"]
                if not mapped.startswith("feat_"):
                    raise ValueError(f"Unexpected mapped_name format: {mapped}")
                idx = int(mapped[len("feat_"):])
                self.token_to_index[token] = idx
                self.index_to_token[idx] = token

        # Build ordered feature names: feat_0, feat_1, ..., feat_4560
        self.feature_names = [f"feat_{i}" for i in range(self.EXPECTED_FEATURE_COUNT)]

        # Validate completeness
        missing_indices = set(range(self.EXPECTED_FEATURE_COUNT)) - set(
            self.index_to_token.keys()
        )
        if missing_indices:
            raise ValueError(
                f"Feature mapping is incomplete: missing indices {sorted(missing_indices)[:10]}..."
            )

        extra_indices = set(self.index_to_token.keys()) - set(
            range(self.EXPECTED_FEATURE_COUNT)
        )
        if extra_indices:
            raise ValueError(
                f"Feature mapping has unexpected indices: {sorted(extra_indices)[:10]}..."
            )

    def _verify_vocabulary(self, vocabulary_path: Path) -> None:
        """Cross-check that all vocabulary_selected.txt tokens are in mapping."""
        with open(vocabulary_path, "r", encoding="utf-8") as fh:
            vocab_tokens = {line.rstrip("\n") for line in fh if line.strip()}

        mapping_tokens = set(self.token_to_index.keys())
        missing = vocab_tokens - mapping_tokens
        if missing:
            raise ValueError(
                f"vocabulary_selected.txt has {len(missing)} tokens not in "
                f"feature_mapping.csv (e.g. {sorted(missing)[:5]})"
            )
        extra = mapping_tokens - vocab_tokens
        if extra:
            raise ValueError(
                f"feature_mapping.csv has {len(extra)} tokens not in "
                f"vocabulary_selected.txt (e.g. {sorted(extra)[:5]})"
            )

    def tokens_to_vector(self, tokens: Sequence[str]) -> np.ndarray:
        """Convert a list of LAMDA tokens to a binary 4,561-dim vector.

        Parameters
        ----------
        tokens : sequence of str
            Token strings (e.g. ``RequestedPermissionList_android.permission.INTERNET``).

        Returns
        -------
        np.ndarray
            Float32 array of shape (4561,) with 1.0 for present tokens, 0.0
            otherwise. Tokens not in the vocabulary are ignored.
        """
        vector = np.zeros(self.EXPECTED_FEATURE_COUNT, dtype=np.float32)
        for token in tokens:
            idx = self.token_to_index.get(token)
            if idx is not None:
                vector[idx] = 1.0
        return vector

    def tokens_to_indices(self, tokens: Sequence[str]) -> list[int]:
        """Return the sorted list of selected feature indices for the tokens."""
        indices = []
        for token in tokens:
            idx = self.token_to_index.get(token)
            if idx is not None:
                indices.append(idx)
        return sorted(set(indices))
