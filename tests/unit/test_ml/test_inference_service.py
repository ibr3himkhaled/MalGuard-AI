from __future__ import annotations

import pytest

from malguard.common.types import MLResult
from malguard.ml.inference import InferenceService, UnsupportedFileType
from malguard.ml.schema import FeatureSchemaMismatch


class _RecordingEngine:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def predict(self, features, **kwargs):
        self.calls.append(kwargs)
        return MLResult(
            prediction=1,
            confidence=0.9,
            model_name="fake",
            model_version="1.0",
        )


class _RejectingEngine:
    def predict(self, features, **kwargs):
        raise FeatureSchemaMismatch("feature schema mismatch: nope")


class TestRouting:
    @pytest.mark.parametrize("file_type", ["pe", "apk", "pdf"])
    def test_training_population_is_scored(self, file_type: str) -> None:
        engine = _RecordingEngine()
        result = InferenceService(engine=engine).predict({}, file_type=file_type)

        assert result.prediction == 1
        assert len(engine.calls) == 1

    @pytest.mark.parametrize("file_type", ["script", "archive", "unknown"])
    def test_formats_outside_training_are_refused_before_inference(
        self, file_type: str
    ) -> None:
        engine = _RecordingEngine()

        with pytest.raises(UnsupportedFileType) as excinfo:
            InferenceService(engine=engine).predict({}, file_type=file_type)

        assert engine.calls == [], "the model must never be reached"
        message = str(excinfo.value)
        assert "was not trained on" in message
        assert file_type in message
        assert "pe, apk, pdf" in message

    def test_unknown_model_family_is_refused(self) -> None:
        engine = _RecordingEngine()

        with pytest.raises(UnsupportedFileType):
            InferenceService(engine=engine).predict(
                {}, file_type="pe", target_analyzer="nonexistent"
            )

        assert engine.calls == []

    def test_schema_failures_propagate_unchanged(self) -> None:
        with pytest.raises(FeatureSchemaMismatch):
            InferenceService(engine=_RejectingEngine()).predict({}, file_type="pe")


class TestCheck:
    def test_check_returns_the_compatibility_record(self) -> None:
        record = InferenceService(engine=_RecordingEngine()).check("pe")
        assert record.supported_file_types == ("pe", "apk", "pdf")

    def test_check_refuses_script(self) -> None:
        with pytest.raises(UnsupportedFileType):
            InferenceService(engine=_RecordingEngine()).check("script")
