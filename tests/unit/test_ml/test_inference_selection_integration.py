"""Production inference consults the recorded automatic selection."""

from __future__ import annotations


from malguard.common.types import MLResult
from malguard.ml.inference import InferenceService
from malguard.ml.model_selection import ModelSelectionManager


class _RecordingEngine:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def predict(self, features, **kwargs):
        self.calls.append(kwargs)
        return MLResult(prediction=1, confidence=0.9, model_name="fake", model_version="1.0")


class _SelectionManager:
    def __init__(self, resolved: dict | None, *, enforcement: str = "full_enforcement"):
        self.resolved = dict(resolved or {})
        if self.resolved:
            self.resolved["enforcement_mode"] = enforcement
        self.calls: list[str] = []

    def resolve_for_inference(self, route: str):
        self.calls.append(route)
        return dict(self.resolved) if self.resolved else None


def _resolved(**overrides):
    base = {
        "model_name": "winner_candidate",
        "model_version": "1.2.3",
        "target_analyzer": "pdf",
        "algorithm": "XGBoost",
        "artifact_sha256": "a" * 64,
        "schema_id": "s",
        "enforcement_mode": "full_enforcement",
        "is_active": True,
        "selection_policy_version": "2.0.0",
        "selection_reason": "best validation MCC",
    }
    base.update(overrides)
    return base


def test_service_has_a_selection_manager():
    service = InferenceService(engine=_RecordingEngine())
    assert isinstance(service.selection_manager, ModelSelectionManager)


def test_enforceable_selection_is_passed_explicitly_to_engine():
    engine = _RecordingEngine()
    manager = _SelectionManager(_resolved())
    service = InferenceService(engine=engine, selection_manager=manager)

    service.predict({}, file_type="pdf", target_analyzer="pdf")

    assert manager.calls == ["pdf"]
    assert engine.calls[0]["model_name"] == "winner_candidate"
    assert engine.calls[0]["model_version"] == "1.2.3"
    assert engine.calls[0]["target_analyzer"] == "pdf"


def test_report_only_selection_is_not_enforced():
    engine = _RecordingEngine()
    manager = _SelectionManager(_resolved(), enforcement="report_only")
    service = InferenceService(engine=engine, selection_manager=manager)

    service.predict({}, file_type="pdf", target_analyzer="pdf")

    # The selection is consulted but a report-only candidate never produces a
    # production verdict. The engine keeps its existing active-model resolution.
    assert manager.calls == ["pdf"]
    assert "model_name" not in engine.calls[0]
    meta = service.selection_metadata()
    assert meta["selected_model"] == "winner_candidate"
    assert meta["enforced"] is False
    assert meta["enforcement_mode"] == "report_only"


def test_no_selection_falls_back_without_a_model_override():
    engine = _RecordingEngine()
    manager = _SelectionManager(None)
    service = InferenceService(engine=engine, selection_manager=manager)

    service.predict({}, file_type="pdf", target_analyzer="pdf")

    assert "model_name" not in engine.calls[0]
    assert service.selection_metadata()["enforced"] is False


def test_selection_metadata_exposes_the_actual_decision():
    engine = _RecordingEngine()
    manager = _SelectionManager(_resolved())
    service = InferenceService(engine=engine, selection_manager=manager)

    service.predict({}, file_type="pdf", target_analyzer="pdf")
    meta = service.selection_metadata()

    assert meta["route"] == "pdf"
    assert meta["selected_model"] == "winner_candidate"
    assert meta["selected_version"] == "1.2.3"
    assert meta["algorithm"] == "XGBoost"
    assert meta["enforced"] is True
    assert meta["selection_policy_version"] == "2.0.0"


def test_pe_route_uses_subtype_path_and_not_route_selection(monkeypatch):

    engine = _RecordingEngine()
    manager = _SelectionManager(_resolved())
    service = InferenceService(engine=engine, selection_manager=manager)

    sentinel = object()
    monkeypatch.setattr(
        service,
        "predict_pe",
        lambda features, *, detection=None, file_size=None: sentinel,
    )

    result = service.predict({}, file_type="pe", target_analyzer="pe")
    assert result is sentinel
    assert manager.calls == []  # PE stays on its own subtype-gated path
