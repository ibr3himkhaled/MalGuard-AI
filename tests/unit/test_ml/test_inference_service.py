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
    @pytest.mark.parametrize("file_type", ["pdf", "apk"])
    def test_training_population_is_scored(self, file_type: str) -> None:
        engine = _RecordingEngine()
        result = InferenceService(engine=engine).predict(
            {}, file_type=file_type, target_analyzer=file_type
        )

        assert result.prediction == 1
        assert len(engine.calls) == 1

    def test_pe_default_target_is_refused_after_universal_retirement(self) -> None:
        """PE is no longer part of any contract's served population. The retired
        default path (file_type='pe', target_analyzer='universal') must refuse
        before inference; PE scoring goes through the explicit subtype-aware
        ``target_analyzer='pe'`` path."""
        engine = _RecordingEngine()
        with pytest.raises(UnsupportedFileType) as excinfo:
            InferenceService(engine=engine).predict({}, file_type="pe")
        assert engine.calls == [], "the model must never be reached"
        assert "was not trained on" in str(excinfo.value)

    def test_pdf_is_scored_only_by_its_own_contract(self) -> None:
        """PDF moved out of the universal population to the dedicated ``pdf``
        family; the universal target must refuse it, and the pdf target must
        score it."""
        engine = _RecordingEngine()
        service = InferenceService(engine=engine)

        with pytest.raises(UnsupportedFileType) as excinfo:
            service.predict({}, file_type="pdf")
        assert "was not trained on" in str(excinfo.value)
        assert engine.calls == []

        result = service.predict({}, file_type="pdf", target_analyzer="pdf")
        assert result.prediction == 1
        assert len(engine.calls) == 1

    def test_apk_is_scored_only_by_its_own_contract(self) -> None:
        """APK moved out of the universal population to the dedicated ``apk``
        contract; the universal target must refuse it, and the apk target must
        score it."""
        engine = _RecordingEngine()
        service = InferenceService(engine=engine)

        with pytest.raises(UnsupportedFileType) as excinfo:
            service.predict({}, file_type="apk")
        assert "was not trained on" in str(excinfo.value)
        assert engine.calls == []

        result = service.predict({}, file_type="apk", target_analyzer="apk")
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
        assert "pe" in message

    def test_unknown_model_family_is_refused(self) -> None:
        engine = _RecordingEngine()

        with pytest.raises(UnsupportedFileType):
            InferenceService(engine=engine).predict(
                {}, file_type="pe", target_analyzer="nonexistent"
            )

        assert engine.calls == []

    def test_schema_failures_propagate_unchanged(self) -> None:
        with pytest.raises(FeatureSchemaMismatch):
            InferenceService(engine=_RejectingEngine()).predict(
                {}, file_type="pdf", target_analyzer="pdf"
            )


class TestCheck:
    def test_check_returns_the_compatibility_record(self) -> None:
        service = InferenceService(engine=_RecordingEngine())
        # Universal is retired from production scoring: the PE request through
        # the retired default target is refused before any record is returned.
        with pytest.raises(UnsupportedFileType):
            service.check("pe")
        assert service.check("apk", "apk").supported_file_types == ("apk",)
        assert service.check("pdf", "pdf").supported_file_types == ("pdf",)

    def test_check_refuses_script(self) -> None:
        with pytest.raises(UnsupportedFileType):
            InferenceService(engine=_RecordingEngine()).check("script")
