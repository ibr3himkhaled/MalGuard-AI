"""MSI end-to-end validation through the application's real workflow.

Fixtures are harmless, locally built synthetic CFB/MSI database containers
(``build_msi_bytes``); no real installer package is used, and nothing is
ever installed, executed, launched via ``msiexec``, or read at stream level.
The suite proves the full pipeline: multi-indicator content-first detection,
the MSI analyzer on the live upload path, static-only risk results, honest
refusal of inference (no MSI model exists; the compatibility gate refuses
the type), and that misleading or malformed inputs degrade safely -- via the
``InferenceService.predict`` spy (the single documented inference path),
never by trusting a verdict.
"""

from __future__ import annotations

import pytest

from tests.conftest import (
    build_legacy_office_cfb,
    build_legacy_office_cfb_fixture,
    build_msi_bytes,
    drain_in_flight_analyses,
    wait_for_analysis,
)

HARMLESS_MSI = build_msi_bytes()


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
    def test_msi_databases_are_analysed_statically_end_to_end(
        self, client, monkeypatch
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        submitted, done = _analyze(client, "installer.msi", HARMLESS_MSI)
        assert submitted["file_type"] == "msi"
        assert done["file_type"] == "msi"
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
        assert "was not trained on 'msi' files" in (done["ml_error"] or "")
        # the spy saw exactly the one refusal, never a scoring call
        assert spy.calls == [
            {"file_type": "msi", "target_analyzer": "universal", "scored": False}
        ]

    def test_the_router_resolves_the_msi_analyzer(self) -> None:
        """Selection is proven against the real router; the child-process
        worker cannot be spied in-process, while the live-path record below
        (file_type ``msi``, completed, never scored) can only be produced by
        the MSI analyzer running."""
        from malguard.common.constants import MSI_EXTENSIONS
        from malguard.core.analyzer_router import analyzer_router

        analyzer = analyzer_router.get_analyzer("msi")
        assert type(analyzer).__name__ == "MSIAnalyzer"
        assert analyzer.supported_extensions == MSI_EXTENSIONS
        assert analyzer.max_file_size == 50 * 1024 * 1024

    def test_no_breakdown_factor_is_created_for_msi(self, client) -> None:
        """No existing rule's semantics transfer, so the breakdown stays empty."""
        _submitted, done = _analyze(client, "installer.msi", HARMLESS_MSI)
        assert done["breakdown"] == []

    def test_msi_renamed_doc_routes_to_msi_in_the_real_workflow(
        self, client, monkeypatch
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        submitted, done = _analyze(client, "mislabelled.doc", HARMLESS_MSI)
        assert submitted["file_type"] == "msi"
        assert done["file_type"] == "msi"
        assert done["verdict"] == "inconclusive"
        assert [c["file_type"] for c in spy.calls] == ["msi"]

    def test_detail_page_states_static_only(self, client) -> None:
        _submitted, done = _analyze(client, "installer.msi", HARMLESS_MSI)
        html = client.get(f"/dashboard/analysis/{done['analysis_id']}").text
        assert "No model verdict for this file." in html
        assert "rule-based risk engine only." in html
        assert "Confirmed malicious" not in html

    def test_history_records_the_msi_family(self, client) -> None:
        _submitted, done = _analyze(client, "installer.msi", HARMLESS_MSI)
        rows = client.get("/api/v1/analyze?limit=50").json()["items"]
        row = next(r for r in rows if r["analysis_id"] == done["analysis_id"])
        assert row["file_type"] == "msi"


class TestSafeHandling:
    """Misleading and malformed uploads follow the established contract."""

    @pytest.mark.parametrize(
        ("data", "name", "detail"),
        [
            (b"plain text, not an installer\n", "notes.msi", "MSI database evidence"),
            (b"", "empty.msi", "empty upload"),
            (build_legacy_office_cfb_fixture("doc"), "report.msi", "MSI database evidence"),
            (
                build_legacy_office_cfb((("CustomAction", 2),)),
                "teaser.msi",
                "MSI database evidence",
            ),
            (HARMLESS_MSI[:400], "truncated.msi", "MSI database evidence"),
        ],
    )
    def test_non_msi_uploads_are_refused_before_persistence(
        self, client, monkeypatch, data, name, detail
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        response = client.post("/api/v1/analyze/upload", files={"file": (name, data)})
        assert response.status_code == 422, response.text
        assert detail in response.json()["detail"]
        assert spy.calls == []
        rows = client.get("/api/v1/analyze?limit=50").json()["items"]
        assert all(row["file_name"] != name for row in rows)

    def test_service_stays_healthy_after_malformed_msi(
        self, client, monkeypatch
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        client.post(
            "/api/v1/analyze/upload",
            files={"file": ("truncated.msi", HARMLESS_MSI[:400])},
        )
        assert client.get("/api/v1/health").json()["status"] == "healthy"
        assert spy.calls == []

    def test_no_experimental_candidate_is_selected_for_msi(
        self, client, monkeypatch
    ) -> None:
        """No MSI candidate exists; the routing decision is 'universal' and
        the compatibility gate refuses 'msi'."""
        spy = _InferenceSpy(monkeypatch)
        _submitted, done = _analyze(client, "installer.msi", HARMLESS_MSI)
        assert spy.calls == [
            {"file_type": "msi", "target_analyzer": "universal", "scored": False}
        ]
        assert "was not trained on 'msi' files" in (done["ml_error"] or "")
