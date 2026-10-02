"""The single authoritative path from extracted features to a model verdict.

Analyzers only extract and validate features. This service decides whether a
file type is inside a model's training population, hands the features to the
schema-validated :class:`malguard.ml.engine.MLEngine`, and is the only caller
of ``MLEngine.predict`` in the codebase.
"""

from __future__ import annotations

from malguard.common.types import MLResult
from malguard.ml.compatibility import ModelCompatibility, get_compatibility
from malguard.ml.engine import MLEngine


class UnsupportedFileType(ValueError):
    """The file type is outside the model's training population."""


class InferenceService:
    """Turn extracted features into a prediction, or refuse to."""

    def __init__(self, engine: MLEngine | None = None) -> None:
        self.engine = engine or MLEngine()

    def check(self, file_type: str, target_analyzer: str = "universal") -> ModelCompatibility:
        """Resolve (and enforce) the compatibility record for ``file_type``."""
        record = get_compatibility(target_analyzer)
        if record is None:
            raise UnsupportedFileType(
                f"no compatibility record for model family {target_analyzer!r}; "
                "refusing to run inference"
            )
        if not record.supports(file_type):
            raise UnsupportedFileType(record.refusal_reason(file_type))
        return record

    def predict(
        self,
        features: dict[str, float | int | str | bool],
        *,
        file_type: str,
        target_analyzer: str = "universal",
    ) -> MLResult:
        """Score ``features`` for a compatible file type.

        Raises :class:`UnsupportedFileType` when the file type was never part
        of the training population, and :class:`FeatureSchemaMismatch` when
        the feature vector does not satisfy the model's schema contract.
        Neither case ever yields a probability.
        """
        self.check(file_type, target_analyzer)
        return self.engine.predict(features, target_analyzer=target_analyzer)
