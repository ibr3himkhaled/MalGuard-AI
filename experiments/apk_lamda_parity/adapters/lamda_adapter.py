"""LAMDA APK feature parity adapter.

Combines the LAMDA token extractor and vectorizer into a single experimental
adapter that produces the official 4,561-dimensional static Bag-of-Tokens
feature vector from an APK file.

This adapter is ISOLATED from production code. It does not modify any existing
analyzer, routing, model, or serving path. It is intended for parity
verification only.

Security: all APKs are treated as untrusted input. File size, ZIP entry count,
decompressed size, instruction count, and parser time are bounded. Extracted
files are cleaned up after processing. No APK code is executed.
"""

from __future__ import annotations

import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

import numpy as np

from experiments.apk_lamda_parity.extractors.apk_token_extractor import (
    LamdaTokenExtractor,
    PScoutMapping,
)
from experiments.apk_lamda_parity.security.limits import DEFAULT_LIMITS, ApkSecurityLimits
from experiments.apk_lamda_parity.vectorizers.lamda_vectorizer import LamdaVectorizer


@dataclass(frozen=True)
class LamdaFeatureResult:
    """Result of LAMDA feature extraction."""

    vector: np.ndarray  # shape (4561,), float32, binary
    tokens: list[str]  # extracted LAMDA tokens (unique)
    feature_indices: list[int]  # sorted selected feature indices
    feature_names: list[str]  # feat_0..feat_4560
    n_tokens: int
    n_features: int  # always 4561
    apk_sha256: str
    extraction_ok: bool
    error_message: str | None = None


class LamdaApkAdapter:
    """Experimental LAMDA feature parity adapter."""

    def __init__(
        self,
        mapping_path: Path,
        pscout_mapping_path: Path,
        vocabulary_path: Path | None = None,
        limits: ApkSecurityLimits | None = None,
    ):
        self.limits = limits or DEFAULT_LIMITS
        self.vectorizer = LamdaVectorizer(mapping_path, vocabulary_path)
        self.pscout_mapping = PScoutMapping(pscout_mapping_path)
        self.extractor = LamdaTokenExtractor(self.pscout_mapping)

    # -- Security validation ------------------------------------------------

    def _validate_apk_file(self, apk_path: Path) -> None:
        """Validate APK file before parsing. Raises ValueError on violation."""
        if not apk_path.is_file():
            raise ValueError(f"APK file not found: {apk_path}")

        if apk_path.suffix.lower() not in self.limits.allowed_extensions:
            raise ValueError(
                f"Invalid extension {apk_path.suffix}; expected .apk"
            )

        file_size = apk_path.stat().st_size
        if file_size == 0:
            raise ValueError("APK file is empty")
        if file_size > self.limits.max_file_size:
            raise ValueError(
                f"APK too large: {file_size} bytes > {self.limits.max_file_size}"
            )

        # ZIP structural checks
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                entries = zf.infolist()
                if len(entries) > self.limits.max_zip_entries:
                    raise ValueError(
                        f"Too many ZIP entries: {len(entries)} > {self.limits.max_zip_entries}"
                    )
                total_decompressed = 0
                for entry in entries:
                    # Path traversal check
                    name = entry.filename
                    for pattern in self.limits.blocked_path_patterns:
                        if pattern in name:
                            raise ValueError(
                                f"Blocked path pattern in ZIP entry: {name}"
                            )
                    # Nested archive restriction
                    if name.lower().endswith((".zip", ".apk", ".jar", ".dex")):
                        # Allow classes.dex and resources.arsc, block nested archives
                        if name.lower().endswith((".zip", ".apk", ".jar")):
                            raise ValueError(
                                f"Nested archive not allowed: {name}"
                            )
                    total_decompressed += entry.file_size
                    if entry.file_size > self.limits.max_single_entry_size:
                        raise ValueError(
                            "ZIP entry too large: "
                            + f"{entry.file_size} > {self.limits.max_single_entry_size}"
                        )
                if total_decompressed > self.limits.max_decompressed_size:
                    raise ValueError(
                        "Total decompressed size too large: "
                        + f"{total_decompressed} > {self.limits.max_decompressed_size}"
                    )
        except zipfile.BadZipFile as exc:
            raise ValueError(f"Malformed ZIP archive: {exc}") from exc

    def _compute_sha256(self, apk_path: Path) -> str:
        import hashlib

        h = hashlib.sha256()
        with open(apk_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()

    # -- Main entry point ---------------------------------------------------

    def extract(self, apk_path: Path) -> LamdaFeatureResult:
        """Extract LAMDA 4,561-dim feature vector from an APK.

        All steps are static. No APK code is executed. Temporary files are
        cleaned up.
        """
        apk_path = Path(apk_path)

        # Security validation
        try:
            self._validate_apk_file(apk_path)
        except ValueError as exc:
            return LamdaFeatureResult(
                vector=np.zeros(self.vectorizer.EXPECTED_FEATURE_COUNT, dtype=np.float32),
                tokens=[],
                feature_indices=[],
                feature_names=self.vectorizer.feature_names,
                n_tokens=0,
                n_features=self.vectorizer.EXPECTED_FEATURE_COUNT,
                apk_sha256="",
                extraction_ok=False,
                error_message=str(exc),
            )

        apk_sha256 = self._compute_sha256(apk_path)

        try:
            tokens = self.extractor.extract(apk_path)
        except Exception as exc:
            return LamdaFeatureResult(
                vector=np.zeros(self.vectorizer.EXPECTED_FEATURE_COUNT, dtype=np.float32),
                tokens=[],
                feature_indices=[],
                feature_names=self.vectorizer.feature_names,
                n_tokens=0,
                n_features=self.vectorizer.EXPECTED_FEATURE_COUNT,
                apk_sha256=apk_sha256,
                extraction_ok=False,
                error_message=f"Token extraction failed: {type(exc).__name__}: {exc}",
            )

        # Enforce token count limit
        if len(tokens) > self.limits.max_tokens_per_apk:
            tokens = tokens[: self.limits.max_tokens_per_apk]

        # Vectorize
        vector = self.vectorizer.tokens_to_vector(tokens)
        indices = self.vectorizer.tokens_to_indices(tokens)

        return LamdaFeatureResult(
            vector=vector,
            tokens=tokens,
            feature_indices=indices,
            feature_names=self.vectorizer.feature_names,
            n_tokens=len(tokens),
            n_features=self.vectorizer.EXPECTED_FEATURE_COUNT,
            apk_sha256=apk_sha256,
            extraction_ok=True,
            error_message=None,
        )

    def extract_batch(self, apk_paths: Sequence[Path]) -> list[LamdaFeatureResult]:
        """Extract features from multiple APKs."""
        return [self.extract(p) for p in apk_paths]
