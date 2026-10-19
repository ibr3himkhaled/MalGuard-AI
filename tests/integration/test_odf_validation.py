"""ODF end-to-end validation through the application's real workflow.

Fixtures are harmless synthetic OpenDocument packages built locally
(``build_odf_package``); they are not documents from an authoring tool and no
real-world malware was used. The suite proves the full pipeline: content-first
detection, the ODF analyzer on the live upload path, static-only risk
results, honest refusal of inference, and that malformed packages degrade
safely instead of crashing the service -- via the ``InferenceService.predict``
spy (the single documented inference path), never by trusting a verdict.
"""

from __future__ import annotations

import pytest

from tests.conftest import build_odf_package, drain_in_flight_analyses, wait_for_analysis

ODT = build_odf_package("text")
ODS = build_odf_package("spreadsheet")
ODP = build_odf_package("presentation")

RICH_ODT = build_odf_package(
    "text",
    content=(
        b"<office:document-content "
        b"xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" "
        b"xmlns:script=\"urn:oasis:names:tc:opendocument:xmlns:script:1.0\" "
        b"xmlns:draw=\"urn:oasis:names:tc:opendocument:xmlns:drawing:1.0\" "
        b"xmlns:text=\"urn:oasis:names:tc:opendocument:xmlns:text:1.0\" "
        b"xmlns:xlink=\"http://www.w3.org/1999/xlink\" "
        b"office:version=\"1.2\"><office:body><office:text>"
        b"<text:p><draw:frame><draw:object xlink:href=\"./objects/one\"/></draw:frame></text:p>"
        b"</office:text></office:body></office:document-content>"
    ),
)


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

        def spy(service, features, *, file_type: str, target_analyzer: str):
            try:
                result = self._original(
                    service, features, file_type=file_type, target_analyzer=target_analyzer
                )
            except Exception:
                self.calls.append(
                    {"file_type": file_type, "target_analyzer": target_analyzer, "scored": False}
                )
                raise
            self.calls.append(
                {"file_type": file_type, "target_analyzer": target_analyzer,
                 "scored": result is not None}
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
    @pytest.mark.parametrize(
        ("data", "name"), [(ODT, "report.odt"), (ODS, "book.ods"), (ODP, "deck.odp")]
    )
    def test_each_subtype_is_analysed_statically_end_to_end(
        self, client, monkeypatch, data, name
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        submitted, done = _analyze(client, name, data)
        assert submitted["file_type"] == "odf"
        assert done["file_type"] == "odf"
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
        assert "was not trained on 'odf' files" in (done["ml_error"] or "")
        # the spy saw exactly the one refusal, never a scoring call
        assert [c["file_type"] for c in spy.calls] == ["odf"]
        assert all(c["scored"] is False for c in spy.calls)

    def test_embedded_object_declares_the_existing_embedded_factor(
        self, client, monkeypatch
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        _submitted, done = _analyze(client, "enriched.odt", RICH_ODT)
        assert done["status"] == "completed"
        contributions = {f["factor_name"]: f["contribution"] for f in done["breakdown"]}
        assert contributions == {"Embedded Objects": 3.0}
        assert done["risk_score"] == 3.0
        assert done["risk_level"] == "low"
        assert done["verdict"] == "inconclusive"
        assert [c["file_type"] for c in spy.calls] == ["odf"]

    def test_detail_page_states_static_only(self, client) -> None:
        _submitted, done = _analyze(client, "report.odt", ODT)
        html = client.get(f"/dashboard/analysis/{done['analysis_id']}").text
        assert "No model verdict for this file." in html
        assert "rule-based risk engine only." in html
        assert "Confirmed malicious" not in html

    def test_history_records_the_odf_family(self, client) -> None:
        _submitted, done = _analyze(client, "report.odt", ODT)
        rows = client.get("/api/v1/analyze?limit=50").json()["items"]
        row = next(r for r in rows if r["analysis_id"] == done["analysis_id"])
        assert row["file_type"] == "odf"


class TestSafeHandling:
    """Malformed packages and refusals produce established behavior, never a 500."""

    @pytest.mark.parametrize(
        ("data", "name", "detail"),
        [
            (b"plain text, not a package\n", "notes.odt", "OpenDocument structure"),
            (b"", "empty.odp", "empty upload"),
            (b"plain text, not a package\n", "notes.ods", "OpenDocument structure"),
        ],
    )
    def test_non_odf_uploads_are_refused_before_persistence(
        self, client, monkeypatch, data, name, detail
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        response = client.post("/api/v1/analyze/upload", files={"file": (name, data)})
        assert response.status_code == 422, response.text
        assert detail in response.json()["detail"]
        assert spy.calls == []
        rows = client.get("/api/v1/analyze?limit=50").json()["items"]
        assert all(row["file_name"] != name for row in rows)

    def test_corrupt_package_routes_as_archive_and_degrades_safely(
        self, client, monkeypatch
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        _submitted, done = _analyze(client, "broken.odt", ODT[:40])
        # A truncated package is not ODF: content-first routing sends it to
        # the archive family, whose analyzer records the unreadable container
        # instead of crashing.
        assert done["status"] == "completed"
        assert done["file_type"] == "archive"
        assert all(c["scored"] is False for c in spy.calls)
        assert client.get("/api/v1/health").json()["status"] == "healthy"
