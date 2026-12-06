from __future__ import annotations

import functools
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path

from malguard.common.types import AnalysisResult, FeatureVector, ValidationResult
from malguard.common.utils.hash_utils import sha256_file
from malguard.risk.engine import risk_engine
from malguard.risk.explainer import risk_explainer
from malguard.security.limits import enforce_size_limit


class BaseAnalyzer(ABC):
    """Validate a file and extract features from it -- and nothing else.

    Machine-learning inference deliberately does not happen here. Prediction
    is the sole responsibility of
    :class:`malguard.ml.inference.InferenceService`, which additionally
    enforces the model-to-file-type compatibility matrix and the versioned
    feature-schema contract before any probability is produced. Keeping the
    two apart is what guarantees there is exactly one inference path.
    """

    file_type: str
    supported_extensions: set[str]
    max_file_size: int

    def __init_subclass__(cls, **kwargs):
        """Enforce the per-format ceiling on every concrete extractor.

        Wrapping here rather than in each parser means a direct
        ``Analyzer().extract_features(path)`` call is bounded exactly like the
        worker path. The declared analyzer type is the routed family, which is
        already decided from content by the file-type detector.
        """
        super().__init_subclass__(**kwargs)
        original = cls.__dict__.get("extract_features")
        if original is None or getattr(original, "_malguard_size_checked", False):
            return

        @functools.wraps(original)
        def checked(self, file_path, *args, **kwargs):
            # Preserve the analyzer's historical missing-input behaviour. Some
            # extractors intentionally return an honest partial vector for a path
            # that disappeared between dispatch and extraction; stat() must not
            # pre-empt that contract with an unrelated FileNotFoundError.
            try:
                size = Path(file_path).stat().st_size
            except OSError:
                return original(self, file_path, *args, **kwargs)
            enforce_size_limit(size, self.file_type)
            return original(self, file_path, *args, **kwargs)

        checked._malguard_size_checked = True
        cls.extract_features = checked

    @abstractmethod
    def validate(self, file_path: Path) -> ValidationResult:
        ...

    @abstractmethod
    def extract_features(
        self,
        file_path: Path,
        *,
        defaults_out: set[str] | None = None,
        contract_defaults_out: set[str] | None = None,
    ) -> FeatureVector:
        """Extract features from ``file_path``.

        ``defaults_out`` and ``contract_defaults_out`` (M13 WS-C provenance,
        both optional): when a set is supplied, an analyzer that supports
        provenance records the *feature names* whose values in its output
        came from a policy default instead of a measurement --
        ``defaults_out`` for the EMBER2024 universal layer,
        ``contract_defaults_out`` for the PE contract's documented
        zero-fill of columns it could not derive. The returned vector must
        be bit-identical with or without the collectors. Analyzers without
        provenance support ignore both: absence of provenance is honest
        "unknown origin", never a fabricated classification.
        """
        ...

    def analyze(self, file_path: Path) -> AnalysisResult:
        """Run static analysis only.

        The returned result never carries an ``ml_result``: callers that want a
        model verdict must go through
        :class:`malguard.ml.inference.InferenceService`. Without a prediction
        the record's verdict is ``inconclusive``, never ``benign``.
        """
        # Reject before hashing: the digest would otherwise read the whole
        # oversized file just to discard it.
        enforce_size_limit(file_path.stat().st_size, self.file_type)
        started_at = datetime.now(timezone.utc)
        sha256 = sha256_file(file_path)
        features = self.extract_features(file_path)

        risk_result = risk_engine.compute(features, None)
        explanation = risk_explainer.explain(risk_result)

        return AnalysisResult(
            file_name=file_path.name,
            file_type=self.file_type,
            sha256=sha256,
            file_size=file_path.stat().st_size,
            is_malicious=None,
            ml_result=None,
            ml_error=None,
            risk_result=risk_result,
            explanation=explanation,
            features=features,
            started_at=started_at,
            completed_at=datetime.now(timezone.utc),
        )
