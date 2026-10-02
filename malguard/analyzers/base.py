from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
from pathlib import Path

from malguard.common.types import AnalysisResult, FeatureVector, ValidationResult
from malguard.common.utils.hash_utils import sha256_file
from malguard.risk.engine import risk_engine
from malguard.risk.explainer import risk_explainer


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

    @abstractmethod
    def validate(self, file_path: Path) -> ValidationResult:
        ...

    @abstractmethod
    def extract_features(self, file_path: Path) -> FeatureVector:
        ...

    def analyze(self, file_path: Path) -> AnalysisResult:
        """Run static analysis only.

        The returned result never carries an ``ml_result``: callers that want a
        model verdict must go through
        :class:`malguard.ml.inference.InferenceService`. Without a prediction
        the record's verdict is ``inconclusive``, never ``benign``.
        """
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
