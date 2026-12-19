"""APK feature adapter for v0.3.0 inference.

Extracts LAMDA 4,561 binary features from an APK via the verified
``ApktoolLamdaExtractor`` (apktool 2.9.3 backend), then projects to the
4,556 features v0.3.0 was trained on by removing the five documented
indices (3074, 3102, 3975, 4087, 4415).

The output is a ``scipy.sparse.csr_matrix`` of shape (1, 4556) where absent
features remain missing (zero in CSR storage), preserving XGBoost's sparse
missing-value semantics. The matrix is never converted to a dense NumPy array
before prediction.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import numpy as np
from scipy.sparse import csr_matrix

#: The five original feature indices removed for v0.3.0 (4,561 -> 4,556).
REMOVED_INDICES = [3074, 3102, 3975, 4087, 4415]
EXPECTED_ORIGINAL_FEATURES = 4561
EXPECTED_V030_FEATURES = 4556

#: Resolved package root for importing the experimental extractor.
if getattr(sys, "frozen", False):
    _PACKAGE_ROOT = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
else:
    _PACKAGE_ROOT = Path(__file__).resolve().parents[2]
if str(_PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(_PACKAGE_ROOT))

if TYPE_CHECKING:
    from experiments.apk_lamda_parity.extractors.apktool_lamda_extractor import (
        ApktoolFeatureResult,
        ApktoolLamdaExtractor,
    )

#: Stated when the experimental extractor is not installed in this build.
_UNAVAILABLE_PACKAGE = (
    "APK feature extraction is unavailable in this build: the LAMDA extractor "
    "(experiments.apk_lamda_parity) is not installed, so APK features cannot "
    "be extracted and no APK verdict can be produced"
)


class ApkFeatureAdapterError(RuntimeError):
    """Raised when APK feature extraction or projection fails."""


class ApkFeatureAdapter:
    """Extracts and projects LAMDA features for v0.3.0 inference."""

    def __init__(
        self,
        *,
        mapping_path: Path | None = None,
        pscout_mapping_path: Path | None = None,
        vocabulary_path: Path | None = None,
        apktool_jar: Path | None = None,
    ) -> None:
        _EXP = _PACKAGE_ROOT / "experiments" / "apk_lamda_parity" / "sources"
        self.mapping_path = mapping_path or _EXP / "feature_mapping.csv"
        self.pscout_mapping_path = pscout_mapping_path or _EXP / "SmallCasePScoutPermApiDict.json"
        self.vocabulary_path = vocabulary_path or _EXP / "vocabulary_selected.txt"
        self.apktool_jar = apktool_jar

        self._extractor: ApktoolLamdaExtractor | None = None
        self._keep_mask: np.ndarray | None = None

    @property
    def extractor(self) -> ApktoolLamdaExtractor:
        """Lazily construct the ApktoolLamdaExtractor."""
        if self._extractor is None:
            self._extractor = self._build_extractor()
        return self._extractor

    def _build_extractor(self) -> ApktoolLamdaExtractor:
        """Import and build the experimental extractor, or state why it cannot run.

        The LAMDA extractor lives in ``experiments/`` and is not part of the
        installed package, so the import happens here rather than at module
        import time: a build without it can still import the APK service and
        report a reason instead of failing to import at all.
        """
        try:
            from experiments.apk_lamda_parity.extractors.apktool_lamda_extractor import (
                ApktoolLamdaExtractor,
            )
        except ImportError as exc:
            raise ApkFeatureAdapterError(f"{_UNAVAILABLE_PACKAGE} ({exc})") from exc

        for label, asset in (
            ("feature mapping", self.mapping_path),
            ("PScout permission map", self.pscout_mapping_path),
            ("feature vocabulary", self.vocabulary_path),
        ):
            if not Path(asset).is_file():
                raise ApkFeatureAdapterError(
                    "APK feature extraction is unavailable in this build: the "
                    f"LAMDA {label} file is missing ({asset})"
                )

        try:
            return ApktoolLamdaExtractor(
                mapping_path=self.mapping_path,
                pscout_mapping_path=self.pscout_mapping_path,
                vocabulary_path=self.vocabulary_path,
                apktool_jar=self.apktool_jar,
            )
        except (OSError, ValueError) as exc:
            raise ApkFeatureAdapterError(
                "APK feature extraction is unavailable in this build: "
                f"{type(exc).__name__}: {exc}"
            ) from exc

    @property
    def keep_mask(self) -> np.ndarray:
        """Boolean mask of length 4561: True for features kept by v0.3.0."""
        if self._keep_mask is None:
            self._keep_mask = np.ones(EXPECTED_ORIGINAL_FEATURES, dtype=bool)
            self._keep_mask[REMOVED_INDICES] = False
        return self._keep_mask

    def extract(self, apk_path: Path) -> ApktoolFeatureResult:
        """Extract the full 4,561-dim LAMDA feature vector from an APK.

        Returns the raw :class:`ApktoolFeatureResult` from the extractor,
        including per-token metadata and extraction timing.
        """
        return self.extractor.extract(apk_path)

    def project_to_v030(self, result: ApktoolFeatureResult) -> np.ndarray:
        """Project a 4,561-dim feature result to 4,556 dims for v0.3.0.

        Removes exactly the five indices in :data:`REMOVED_INDICES` while
        preserving the order of the remaining 4,556 features.

        Parameters
        ----------
        result : ApktoolFeatureResult
            Result of :meth:`extract`, containing a 4,561-dim vector.

        Returns
        -------
        np.ndarray
            Float32 array of shape (4556,), binary (0/1).

        Raises
        ------
        ApkFeatureAdapterError
            If the input vector has the wrong dimension or extraction failed.
        """
        if not result.extraction_ok:
            raise ApkFeatureAdapterError(
                f"feature extraction failed: {result.error_message}"
            )
        vector = np.asarray(result.vector, dtype=np.float32).ravel()
        if vector.shape[0] != EXPECTED_ORIGINAL_FEATURES:
            raise ApkFeatureAdapterError(
                f"expected {EXPECTED_ORIGINAL_FEATURES} features, got {vector.shape[0]}"
            )
        projected = vector[self.keep_mask]
        if projected.shape[0] != EXPECTED_V030_FEATURES:
            raise ApkFeatureAdapterError(
                f"projected to {projected.shape[0]} features, expected {EXPECTED_V030_FEATURES}"
            )
        return projected

    def to_csr(self, projected: np.ndarray) -> csr_matrix:
        """Build a (1, 4556) CSR matrix from a projected feature vector.

        Absent features (value 0.0) are stored as missing in CSR format,
        preserving XGBoost's sparse missing-value semantics: a stored zero
        means "feature is present but has value 0", while an unstored entry
        means "feature is absent/missing". For binary features this is
        equivalent to treating unstored entries as missing.

        Parameters
        ----------
        projected : np.ndarray
            Float32 array of shape (4556,).

        Returns
        -------
        csr_matrix
            Sparse matrix of shape (1, 4556).
        """
        projected = np.asarray(projected, dtype=np.float32).ravel()
        if projected.shape[0] != EXPECTED_V030_FEATURES:
            raise ApkFeatureAdapterError(
                f"expected {EXPECTED_V030_FEATURES} features, got {projected.shape[0]}"
            )

        # Binary features: store only the indices where the value is 1.0.
        # Zeros are not stored, which for XGBoost means "missing" -- matching
        # the training contract where zeros=missing.
        active_indices = np.flatnonzero(projected).astype(np.int32)
        indptr = np.array([0, active_indices.size], dtype=np.int64)
        data = np.ones(active_indices.size, dtype=np.float32)
        return csr_matrix(
            (data, active_indices, indptr),
            shape=(1, EXPECTED_V030_FEATURES),
        )

    def extract_and_project(self, apk_path: Path) -> tuple[csr_matrix, ApktoolFeatureResult]:
        """Extract LAMDA features from an APK and project to v0.3.0 dimensions.

        Convenience method combining :meth:`extract` and :meth:`project_to_v030`.

        Returns
        -------
        (csr_matrix, ApktoolFeatureResult)
            The CSR matrix (1, 4556) and the raw extraction result.
        """
        result = self.extract(apk_path)
        projected = self.project_to_v030(result)
        csr = self.to_csr(projected)
        return csr, result

    def feature_metadata(self, result: ApktoolFeatureResult) -> dict[str, Any]:
        """Build a metadata dict from an extraction result."""
        active = int(result.n_active_features) if hasattr(
            result, "n_active_features"
        ) else int(np.flatnonzero(result.vector).size)
        return {
            "extraction_ok": result.extraction_ok,
            "error_message": result.error_message,
            "n_tokens": result.n_tokens,
            "n_active_features": active,
            "original_feature_count": EXPECTED_ORIGINAL_FEATURES,
            "projected_feature_count": EXPECTED_V030_FEATURES,
            "removed_indices": list(REMOVED_INDICES),
            "apk_sha256": result.apk_sha256,
            "apktool_version": result.apktool_version,
            "decode_seconds": result.decode_seconds,
            "extract_seconds": result.extract_seconds,
        }
