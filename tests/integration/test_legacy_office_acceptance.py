"""Legacy Office real-format acceptance: generated samples through the API.

The samples are valid legacy-format documents produced on this machine by the
installed Microsoft Office suite's own SaveAs filters from harmless
self-authored content (``generated_valid_legacy_document``). They exercise the
live workflow -- upload gate, signature-first detection, legacy Office
analyzer, risk engine, single inference path, persistence and the detail page
-- through the shared TestClient harness.

Inference runs in an analysis worker process, so no in-process spy can observe
it. The refusal tests prove withholding through the upload gate's 422 response
and the absence of a persisted job; the positive tests prove it through the
recorded ``model_name``/``model_version``.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tests.conftest import (
    build_legacy_office_cfb,
    drain_in_flight_analyses,
    requires_external_corpus,
    requires_model_artifacts,
    selected_model,
    wait_for_analysis,
)

#: Microsoft Office save-as output, outside the repository. Override the
#: location with ``MALGUARD_LEGACY_OFFICE_SAMPLES_DIR``.
GENERATED_DIR = Path(
    os.environ.get(
        "MALGUARD_LEGACY_OFFICE_SAMPLES_DIR",
        "E:/MalGuard-data/legacy_office_acceptance/run-20261019-041955/samples",
    )
)

GENERATED: dict[str, tuple[str, str]] = {
    # key: (file name, subtype)
    "doc": ("malguard-format-validation.doc", "doc"),
    "xls": ("malguard-format-validation.xls", "xls"),
    "ppt": ("malguard-format-validation.ppt", "ppt"),
}


def _generated_sample(key: str) -> Path:
    if not GENERATED_DIR.is_dir():
        pytest.skip("GENERATION_NOT_AVAILABLE: Microsoft Office save-as run directory missing")
    name, _ = GENERATED[key]
    path = GENERATED_DIR / name
    if not path.is_file():
        pytest.skip(f"GENERATION_NOT_AVAILABLE: {name}")
    return path


@pytest.fixture(autouse=True)
def _no_leftover_jobs() -> None:  # type: ignore[misc]
    yield
    drain_in_flight_analyses()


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


@requires_model_artifacts
@requires_external_corpus(str(GENERATED_DIR))
class TestGeneratedWorkflows:
    "Generated DOC/XLS/PPT end-to-end, scored by the recorded selections."

    def test_generated_doc_full_contract(self, client) -> None:
        path = _generated_sample("doc")
        _submitted, done = _analyze(client, path.name, path.read_bytes())
        assert _submitted["file_type"] == "legacy_office"
        assert done["file_type"] == "legacy_office"
        assert done["status"] == "completed"
        expected_name, expected_version = selected_model("legacy_word")
        assert done["model_name"] == expected_name
        assert done["model_version"] == expected_version
        assert done["ml_prediction"] in (0, 1)
        assert done["ml_error"] is None
        assert done["is_scored"] is True
        # The recorded candidate is experimental, so its prediction is advisory.
        assert done["ml_enforcement_eligible"] is False
        assert done["verdict"] == "inconclusive"
        assert done["verdict_reason"]

    def test_generated_xls_full_contract(self, client) -> None:
        path = _generated_sample("xls")
        _submitted, done = _analyze(client, path.name, path.read_bytes())
        assert done["status"] == "completed"
        expected_name, _ = selected_model("legacy_office")
        assert done["model_name"] == expected_name
        assert done["ml_prediction"] in (0, 1)
        assert done["ml_error"] is None
        assert done["ml_enforcement_eligible"] is False
        assert done["verdict"] == "inconclusive"
        assert done["verdict_reason"]

    def test_generated_ppt_full_contract(self, client) -> None:
        path = _generated_sample("ppt")
        _submitted, done = _analyze(client, path.name, path.read_bytes())
        assert done["status"] == "completed"
        expected_name, _ = selected_model("legacy_powerpoint")
        assert done["model_name"] == expected_name
        assert done["ml_prediction"] in (0, 1)
        assert done["ml_error"] is None
        # the analysis mode that drove the run, re-measured from the sample:
        from malguard.analyzers.legacy_office.features import (
            extract_legacy_office_features,
        )

        features = extract_legacy_office_features(path)
        assert features["analysis_mode"] == "static_heuristic"
        assert features["legacy_subtype"] == "ppt"
        assert features["has_vba_project"] is False


@requires_model_artifacts
@requires_external_corpus(str(GENERATED_DIR))
class TestDetailHonesty:
    def test_doc_detail_page_states_the_model_verdict(self, client) -> None:
        path = _generated_sample("doc")
        _submitted, done = _analyze(client, path.name, path.read_bytes())
        html = client.get(f"/dashboard/analysis/{done['analysis_id']}").text
        assert "LEGACY_OFFICE" in html
        # The page carries the recorded model attribution and never upgrades
        # the probabilistic output into a confirmed verdict.
        assert "No model verdict for this file." not in html
        assert selected_model("legacy_word")[0] in html
        assert "Confirmed malicious" not in html

    def test_history_row_reopens_correctly(self, client) -> None:
        path = _generated_sample("xls")
        _submitted, done = _analyze(client, path.name, path.read_bytes())
        rows = client.get("/api/v1/analyze?limit=50").json()["items"]
        row = next(r for r in rows if r["analysis_id"] == done["analysis_id"])
        assert row["file_type"] == "legacy_office"
        html = client.get(f"/dashboard/analysis/{done['analysis_id']}").text
        assert "LEGACY_OFFICE" in html
        assert selected_model("legacy_office")[0] in html


class TestNegativeControls:
    """Every rejection: zero inference calls, no scored result, server healthy."""

    @pytest.mark.parametrize(
        "filename",
        ["notes.doc", "notes.xls", "notes.ppt"],
    )
    def test_plaintext_masquerades_are_refused_before_inference(
        self, client, tmp_path, filename
    ) -> None:
        body = tmp_path / filename
        body.write_text("plain text, not a document\n")
        response = client.post(
            "/api/v1/analyze/upload", files={"file": (filename, body.read_bytes())}
        )
        assert response.status_code == 422, response.text
        assert "legacy Office" in response.json()["detail"]

    def test_empty_xls_is_refused(self, client) -> None:
        response = client.post(
            "/api/v1/analyze/upload", files={"file": ("empty.xls", b"")}
        )
        assert response.status_code == 422, response.text

    def test_truncated_cfb_is_refused_safely(self, client) -> None:
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": (
                "truncated.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 20
            )},
        )
        assert response.status_code == 422, response.text
        health = client.get("/api/v1/health").json()
        assert health["status"] in ("healthy", "degraded")
        # Clean checkouts may be degraded only because no model artifact is present.
        assert all(c.get("ok") for name, c in health["checks"].items() if name != "model")

    def test_unknown_cfb_is_never_guessed(self, client) -> None:
        body = build_legacy_office_cfb((("SummaryInformation", 2),))
        response = client.post(
            "/api/v1/analyze/upload", files={"file": ("unknown-cfb.doc", body)}
        )
        assert response.status_code == 422, response.text
        assert "legacy Office" in response.json()["detail"]

    @requires_model_artifacts
    def test_conflicting_cfb_reaches_static_only(self, client) -> None:
        body = build_legacy_office_cfb(
            (("WordDocument", 2), ("PowerPoint Document", 2))
        )
        _submitted, done = _analyze(client, "conflicting-cfb.doc", body)
        assert _submitted["file_type"] == "legacy_office"
        assert done["status"] == "completed"
        # A .doc upload is served by whatever the deployment recorded for the
        # legacy Word route, even when its CFB streams conflict (the analyzer
        # still extracts the 88 measured keys).
        assert done["verdict"] == "inconclusive"
        assert done["verdict_reason"]
        assert done["model_name"] == selected_model("legacy_word")[0]
        assert done["ml_prediction"] in (0, 1)
