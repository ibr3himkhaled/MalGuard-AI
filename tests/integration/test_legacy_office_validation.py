"""Legacy Office (OLE/CFB) validation through the real upload workflow.

Companion to ``test_ooxml_validation.py`` for the ``.doc``/``.xls``/``.ppt``
family: the synthetic CFB fixtures (built by ``tests.conftest``, labelled as
synthetic) travel the full path -- upload gate, signature-first detection,
legacy Office analyzer, risk engine, inference withholding, persistence and
the detail page -- using the same shared TestClient harness. Nothing here
touches a real document sample (none is available on this machine) and no
document content is ever executed.
"""

from __future__ import annotations

import pytest

from tests.conftest import (
    build_legacy_office_cfb,
    build_legacy_office_cfb_fixture,
    drain_in_flight_analyses,
    requires_model_artifacts,
    selected_model,
    wait_for_analysis,
)

pytestmark = pytest.mark.filterwarnings(
    "ignore::DeprecationWarning:alembic.*",
    "ignore::DeprecationWarning:starlette._exception_middleware",
)


@pytest.fixture(autouse=True)
def _no_leftover_jobs() -> None:  # type: ignore[misc]
    yield
    drain_in_flight_analyses()


def _upload(client, filename: str, data: bytes) -> dict:
    from fastapi.testclient import TestClient  # noqa: F401  (helps readers)

    response = client.post(
        "/api/v1/analyze/upload",
        files={"file": (filename, data, "application/octet-stream")},
    )
    assert response.status_code == 200, response.text
    return response.json()


def _analyze(client, filename: str, data: bytes) -> tuple[dict, dict]:
    submitted = _upload(client, filename, data)
    return submitted, wait_for_analysis(client, submitted["analysis_id"])


class TestWorkflowRouting:
    """The gate, detector and router agree on legacy Office content."""

    @requires_model_artifacts
    def test_valid_doc_is_detected_and_analysed_end_to_end(self, client) -> None:
        data = build_legacy_office_cfb_fixture("doc")
        submitted, done = _analyze(client, "report.doc", data)
        assert submitted["file_type"] == "legacy_office"
        assert done["file_type"] == "legacy_office"
        assert done["status"] == "completed"
        # The recorded legacy-Word selection scores the document; the verdict
        # follows its own prediction rather than a name pinned in this test.
        expected_name, expected_version = selected_model("legacy_word")
        assert done["model_name"] == expected_name
        assert done["model_version"] == expected_version
        assert done["ml_enforcement_eligible"] is False
        assert done["verdict"] == "inconclusive"
        assert done["verdict_reason"]
        assert done["ml_prediction"] in (0, 1)

    def test_valid_xls_and_ppt_are_detected_and_analysed(self, client) -> None:
        for name, subtype in (("sheet.xls", "xls"), ("deck.ppt", "ppt")):
            data = build_legacy_office_cfb_fixture(subtype)
            submitted, done = _analyze(client, name, data)
            assert submitted["file_type"] == "legacy_office", name
            assert done["status"] == "completed", name

    def test_text_disguised_as_legacy_office_is_refused(self, client) -> None:
        for name in ("notes.doc", "notes.xls", "notes.ppt"):
            response = client.post(
                "/api/v1/analyze/upload",
                files={"file": (name, b"plain text, not a document\n")},
            )
            assert response.status_code == 422, response.text
            assert "legacy Office" in response.json()["detail"]

    def test_unknown_cfb_is_never_guessed_as_doc(self, client) -> None:
        data = build_legacy_office_cfb((("SummaryInformation", 2),))
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("mystery.doc", data)},
        )
        assert response.status_code == 422, response.text
        assert "legacy Office" in response.json()["detail"]

    def test_empty_doc_is_refused(self, client) -> None:
        response = client.post(
            "/api/v1/analyze/upload", files={"file": ("empty.doc", b"")}
        )
        assert response.status_code == 422, response.text
        assert "empty upload" in response.json()["detail"]

    def test_truncated_cfb_does_not_crash_the_workflow(self, client) -> None:
        truncated = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 20
        response = client.post(
            "/api/v1/analyze/upload", files={"file": ("broken.doc", truncated)}
        )
        assert response.status_code == 422, response.text
        assert "legacy Office" in response.json()["detail"]
        health = client.get("/api/v1/health").json()
        assert health["status"] in ("healthy", "degraded")
        assert all(c.get("ok") for name, c in health["checks"].items() if name != "model")


@requires_model_artifacts
class TestMlWithholdingAndHonesty:
    """Static-only by contract: the inference refusal must be visible."""

    def test_vba_only_legacy_doc_carries_the_single_vba_factor(self, client) -> None:
        data = build_legacy_office_cfb_fixture("doc", vba=True)
        submitted, done = _analyze(client, "macros.doc", data)
        assert submitted["file_type"] == "legacy_office"
        assert done["status"] == "completed"
        # The recorded legacy-Word selection scores the document; the exact
        # model contribution belongs to that model, so assert the composition
        # (static + bounded model signal) rather than a pinned confidence.
        expected_name, _ = selected_model("legacy_word")
        assert done["model_name"] == expected_name
        assert done["is_scored"] is True
        # An advisory model may not add an enforceable risk signal.
        assert done["risk_score_basis"] == (
            "static analysis indicators only; the model produced no malicious signal"
        )
        assert done["ml_enforcement_eligible"] is False
        assert done["verdict"] == "inconclusive"
        assert done["is_malicious"] is None
        contributions = {
            f["factor_name"]: f["contribution"] for f in done["breakdown"]
        }
        assert contributions["Office Macro Project (VBA)"] == 12.0
        assert "Model prediction (malicious)" not in contributions
        vba = next(
            f for f in done["breakdown"]
            if f["factor_name"] == "Office Macro Project (VBA)"
        )
        assert "not a verdict of malicious behaviour" in vba["description"]
        assert done["risk_score"] == round(sum(contributions.values()), 1)
        assert done["risk_level"] == "low"

    def test_embedded_object_fixture_scores_the_embedded_factor(self, client) -> None:
        data = build_legacy_office_cfb_fixture("xls", embedded=True)
        _submitted, done = _analyze(client, "booklet.xls", data)
        assert done["status"] == "completed"
        # The recorded legacy-Excel selection contributes its bounded model
        # signal; the static embedded-object observation is exactly 6.0.
        expected_name, _ = selected_model("legacy_office")
        contributions = {
            f["factor_name"]: f["contribution"] for f in done["breakdown"]
        }
        embedded = contributions.pop("Embedded Objects")
        assert embedded == 6.0
        assert "Model prediction (malicious)" not in contributions
        assert not contributions
        assert done["risk_score"] == 6.0
        assert done["model_name"] == expected_name

    def test_detail_page_states_static_only_and_not_a_verdict(self, client) -> None:
        data = build_legacy_office_cfb_fixture("doc", vba=True)
        _submitted, done = _analyze(client, "macros.doc", data)
        html = client.get(f"/dashboard/analysis/{done['analysis_id']}").text
        assert "Format: <strong" in html
        assert "LEGACY_OFFICE" in html
        assert "Office Macro Project (VBA)" in html
        assert "not a verdict of malicious behaviour" in html
        assert "Confirmed malicious" not in html

    def test_history_records_the_legacy_office_family(self, client) -> None:
        data = build_legacy_office_cfb_fixture("doc")
        _submitted, first = _analyze(client, "report.doc", data)
        _submitted, second = _analyze(
            client, "macros.doc", build_legacy_office_cfb_fixture("doc", vba=True)
        )
        rows = client.get("/api/v1/analyze?limit=50").json()["items"]
        typed = {row["file_type"] for row in rows}
        assert {"legacy_office", "ooxml"} & typed == {"legacy_office"}
        assert first["analysis_id"] and second["analysis_id"]

    def test_ppt_uses_the_legacy_powerpoint_selection(self, client) -> None:
        """The dedicated PowerPoint selection serves .ppt."""
        data = build_legacy_office_cfb_fixture("ppt")
        _submitted, done = _analyze(client, "deck.ppt", data)
        expected_name, expected_version = selected_model("legacy_powerpoint")
        assert done["model_name"] == expected_name
        assert done["model_version"] == expected_version
        assert done["ml_prediction"] in (0, 1)
        assert done["ml_error"] is None
        assert "static analysis" in done["risk_score_basis"]
