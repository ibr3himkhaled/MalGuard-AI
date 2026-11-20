"""RTF end-to-end validation through the application's real workflow.

The fixtures are harmless locally generated RTF documents and structural
controls (labelled as such). The experiment proves the full pipeline:
content-first detection, the RTF analyzer on the live upload path, honest
static-only risk results, and that no incompatible model is ever invoked ---
via an InferenceService.predict spy (the single documented inference path),
not merely by trusting an inconclusive verdict.
"""

from __future__ import annotations

import pytest

from tests.conftest import drain_in_flight_analyses, wait_for_analysis

RTF_HEADER = rb"{\rtf1"
SIMPLE_RTF = RTF_HEADER + rb"\ansi\deff0{\fonttbl{\f0 Arial;}}\f0\fs20 Harmless body text.\par}"
OBJECT_RTF = RTF_HEADER + rb"{\object\objemb{\objdata 4d45545a}}\par}"


@pytest.fixture(autouse=True)
def _no_leftover_jobs() -> None:  # type: ignore[misc]
    yield
    drain_in_flight_analyses()


class _InferenceSpy:
    """Records every trip through the single inference path."""

    def __init__(self, monkeypatch) -> None:
        from malguard.ml.inference import InferenceService

        self.calls: list[dict] = []
        self._original = InferenceService.predict

        def spy(self_service, features, *, file_type: str, target_analyzer: str):
            try:
                result = self._original(
                    self_service, features, file_type=file_type,
                    target_analyzer=target_analyzer,
                )
            except Exception:
                self.calls.append(
                    {"file_type": file_type, "target_analyzer": target_analyzer,
                     "scored": False, "model_name": None}
                )
                raise
            self.calls.append(
                {"file_type": file_type, "target_analyzer": target_analyzer,
                 "scored": result is not None,
                 "model_name": getattr(result, "model_name", None)}
            )
            return result

        monkeypatch.setattr(InferenceService, "predict", spy)


def _upload(client, filename: str, data: bytes) -> dict:
    response = client.post(
        "/api/v1/analyze/upload",
        files={"file": (filename, data, "application/octet-stream")},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _analyze(client, filename: str, data: bytes) -> tuple[dict, dict]:
    submitted = _upload(client, filename, data)
    return submitted, wait_for_analysis(client, submitted["analysis_id"])


class TestEndToEndWorkflow:
    def test_valid_rtf_is_analysed_statically_end_to_end(self, client, monkeypatch) -> None:
        spy = _InferenceSpy(monkeypatch)
        submitted, done = _analyze(client, "report.rtf", SIMPLE_RTF)
        assert submitted["file_type"] == "rtf"
        assert done["file_type"] == "rtf"
        assert done["status"] == "completed"
        assert done["verdict"] == "inconclusive"
        assert done["risk_score"] == 0.0
        assert done["risk_level"] == "low"
        assert done["is_scored"] is True
        assert done["risk_score_basis"] == (
            "static analysis indicators only; no model prediction was available"
        )
        assert done["model_name"] is None and done["model_version"] is None
        assert done["ml_prediction"] is None
        assert "was not trained on 'rtf' files" in (done["ml_error"] or "")
        # The universal record supports nothing after the PE model separation
        # (and nothing else since the pdf/apk family splits), so the served
        # list is empty.
        assert "supported file types: " in (done["ml_error"] or "")
        # the spy saw exactly the one refusal, never a scoring call
        assert spy.calls == [
            {"file_type": "rtf", "target_analyzer": "universal",
             "scored": False, "model_name": None}
        ]

    def test_object_declaration_scores_the_existing_embedded_factor(
        self, client, monkeypatch
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        _submitted, done = _analyze(client, "enriched.rtf", OBJECT_RTF)
        assert done["status"] == "completed"
        contributions = {
            f["factor_name"]: f["contribution"] for f in done["breakdown"]
        }
        assert contributions == {"Embedded Objects": 3.0}
        assert done["risk_score"] == 3.0
        assert done["risk_level"] == "low"
        assert done["verdict"] == "inconclusive"
        assert [c["file_type"] for c in spy.calls] == ["rtf"]
        assert all(c["scored"] is False for c in spy.calls)

    def test_detail_page_states_static_only(self, client) -> None:
        _submitted, done = _analyze(client, "report.rtf", SIMPLE_RTF)
        html = client.get(f"/dashboard/analysis/{done['analysis_id']}").text
        assert "RTF" in html
        assert "No model verdict for this file." in html
        assert "rule-based risk engine only." in html
        assert "Confirmed malicious" not in html

    def test_history_records_the_rtf_family(self, client) -> None:
        _submitted, done = _analyze(client, "report.rtf", SIMPLE_RTF)
        rows = client.get("/api/v1/analyze?limit=50").json()["items"]
        row = next(r for r in rows if r["analysis_id"] == done["analysis_id"])
        assert row["file_type"] == "rtf"


class TestRefusalsBeforeAnalysis:
    """Every rejection: 422, no analysis record, zero inference calls."""

    @pytest.mark.parametrize("filename", ["notes.rtf", "lorem.rtf", "empty.rtf"])
    def test_plaintext_and_empty_are_refused(self, client, monkeypatch, filename) -> None:
        spy = _InferenceSpy(monkeypatch)
        if filename == "empty.rtf":
            body = b""
        elif filename == "lorem.rtf":
            body = rb"ordinary text with {\rtf1 inside a body region"
        else:
            body = b"plain text, not a document\n"
        response = client.post(
            "/api/v1/analyze/upload", files={"file": (filename, body)}
        )
        assert response.status_code == 422, response.text
        detail = response.json()["detail"]
        assert "Unsupported file type" in detail or "RTF document header" in detail
        assert spy.calls == []

    def test_truncated_header_document_is_analysed_with_warning(
        self, client, monkeypatch
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        # header at offset 0, body truncated: an RTF family input that is
        # then measured (structure_complete=False) rather than fabricated.
        truncated = RTF_HEADER + b"\ansi{\fonttbl"
        _submitted, done = _analyze(client, "truncated.rtf", truncated)
        assert _submitted["file_type"] == "rtf"
        assert done["status"] == "completed"
        assert done["risk_score"] == 0.0
        assert done["verdict"] == "inconclusive"
        assert [c["file_type"] for c in spy.calls] == ["rtf"]
        assert all(c["scored"] is False for c in spy.calls)
        assert client.get("/api/v1/health").json()["status"] == "healthy"

    def test_pe_named_rtf_routes_as_pe_not_rtf(self, client, monkeypatch) -> None:
        """Routing-level regression: a different supported format renamed
        .rtf never reaches the RTF analyzer (detection decides by content)."""
        from malguard.common.constants import FileType
        from malguard.core.file_type_detector import file_type_detector

        verdict = file_type_detector.detect_from_bytes(b"MZ" + b"\x00" * 64, "ship.rtf")
        assert verdict.file_type == FileType.PE.value
        assert analyzer_router_has("rtf") is True  # analyzer exists, unused here


def analyzer_router_has(family: str) -> bool:
    from malguard.core.analyzer_router import analyzer_router

    return analyzer_router.get_analyzer(family) is not None
