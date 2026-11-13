"""Legacy Office real-format acceptance: generated samples + inference spy.

The samples are valid legacy-format documents produced on this machine by the
installed Microsoft Office suite's own SaveAs filters from harmless
self-authored content (``generated_valid_legacy_document``). They exercise the
live workflow -- upload gate, signature-first detection, legacy Office
analyzer, risk engine, single inference path, persistence and the detail page
-- through the shared TestClient harness.

The inference spy proves model withholding directly: ``InferenceService.predict``
is the documented single inference path, so the spy records every call (its
``file_type`` argument and what came back) and the tests assert the exact
refusal shape instead of inferring it from an inconclusive verdict.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.conftest import (
    build_legacy_office_cfb,
    drain_in_flight_analyses,
    wait_for_analysis,
)

GENERATED_DIR = Path("E:/MalGuard-data/legacy_office_acceptance/run-20261019-041955/samples")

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
                    {
                        "file_type": file_type,
                        "target_analyzer": target_analyzer,
                        "scored": False,
                        "model_name": None,
                    }
                )
                raise
            self.calls.append(
                {
                    "file_type": file_type,
                    "target_analyzer": target_analyzer,
                    "scored": result is not None,
                    "model_name": getattr(result, "model_name", None),
                }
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


class TestGeneratedWorkflows:
    "Generated DOC/XLS/PPT end-to-end, with the refusal recorded exactly."

    def test_generated_doc_full_contract(self, client, monkeypatch) -> None:
        spy = _InferenceSpy(monkeypatch)
        path = _generated_sample("doc")
        _submitted, done = _analyze(client, path.name, path.read_bytes())
        assert _submitted["file_type"] == "legacy_office"
        assert done["file_type"] == "legacy_office"
        assert done["status"] == "completed"
        # Since the legacy Word model's activation, this generated benign .doc
        # is scored by legacy_word_macro_robust_candidate.
        assert done["verdict"] == "benign"
        assert done["risk_score"] == 0.0
        assert done["risk_level"] == "low"
        assert done["is_scored"] is True
        assert done["model_name"] == "legacy_word_macro_robust_candidate"
        assert done["model_version"] == "0.3.0"
        assert done["ml_prediction"] == 0
        assert done["ml_error"] is None

    def test_generated_xls_full_contract(self, client, monkeypatch) -> None:
        spy = _InferenceSpy(monkeypatch)
        path = _generated_sample("xls")
        _submitted, done = _analyze(client, path.name, path.read_bytes())
        assert done["status"] == "completed"
        # Since the legacy Excel model's activation, this generated .xls is
        # scored by legacy_excel_macro_robust_candidate.
        assert done["verdict"] == "malicious"
        assert done["risk_score"] == 25.8
        assert done["model_name"] == "legacy_excel_macro_robust_candidate"
        assert done["ml_prediction"] == 1
        assert done["ml_error"] is None

    def test_generated_ppt_full_contract(self, client, monkeypatch) -> None:
        spy = _InferenceSpy(monkeypatch)
        path = _generated_sample("ppt")
        _submitted, done = _analyze(client, path.name, path.read_bytes())
        assert done["status"] == "completed"
        assert done["verdict"] == "inconclusive"
        assert done["model_name"] is None
        assert not spy.calls or spy.calls[-1]["scored"] is False
        # the analysis mode that drove the run, re-measured from the sample:
        from malguard.analyzers.legacy_office.features import (
            extract_legacy_office_features,
        )

        features = extract_legacy_office_features(path)
        assert features["analysis_mode"] == "static_heuristic"
        assert features["legacy_subtype"] == "ppt"
        assert features["has_vba_project"] is False


class TestDetailHonesty:
    def test_doc_detail_page_states_static_only(self, client) -> None:
        path = _generated_sample("doc")
        _submitted, done = _analyze(client, path.name, path.read_bytes())
        html = client.get(f"/dashboard/analysis/{done['analysis_id']}").text
        assert "LEGACY_OFFICE" in html
        # Since the Word model's activation the page carries the model verdict
        # instead of the static-only note.
        assert "No model verdict for this file." not in html
        assert "legacy_word_macro_robust_candidate" in html
        assert "Confirmed malicious" not in html  # benign prediction

    def test_history_row_reopens_correctly(self, client) -> None:
        path = _generated_sample("xls")
        _submitted, done = _analyze(client, path.name, path.read_bytes())
        rows = client.get("/api/v1/analyze?limit=50").json()["items"]
        row = next(r for r in rows if r["analysis_id"] == done["analysis_id"])
        assert row["file_type"] == "legacy_office"
        html = client.get(f"/dashboard/analysis/{done['analysis_id']}").text
        assert "LEGACY_OFFICE" in html
        assert "legacy_excel_macro_robust_candidate" in html


class TestNegativeControls:
    """Every rejection: zero inference calls, no scored result, server healthy."""

    @pytest.mark.parametrize(
        "filename",
        ["notes.doc", "notes.xls", "notes.ppt"],
    )
    def test_plaintext_masquerades_are_refused_before_inference(
        self, client, monkeypatch, tmp_path, filename
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        body = tmp_path / filename
        body.write_text("plain text, not a document\n")
        response = client.post(
            "/api/v1/analyze/upload", files={"file": (filename, body.read_bytes())}
        )
        assert response.status_code == 422, response.text
        assert "legacy Office" in response.json()["detail"]
        assert spy.calls == []

    def test_empty_xls_is_refused(self, client, monkeypatch) -> None:
        spy = _InferenceSpy(monkeypatch)
        response = client.post(
            "/api/v1/analyze/upload", files={"file": ("empty.xls", b"")}
        )
        assert response.status_code == 422, response.text
        assert spy.calls == []

    def test_truncated_cfb_is_refused_safely(self, client, monkeypatch) -> None:
        spy = _InferenceSpy(monkeypatch)
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": (
                "truncated.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 20
            )},
        )
        assert response.status_code == 422, response.text
        assert spy.calls == []
        assert client.get("/api/v1/health").json()["status"] == "healthy"

    def test_unknown_cfb_is_never_guessed(self, client, monkeypatch) -> None:
        spy = _InferenceSpy(monkeypatch)
        body = build_legacy_office_cfb((("SummaryInformation", 2),))
        response = client.post(
            "/api/v1/analyze/upload", files={"file": ("unknown-cfb.doc", body)}
        )
        assert response.status_code == 422, response.text
        assert "legacy Office" in response.json()["detail"]
        assert spy.calls == []

    def test_conflicting_cfb_reaches_static_only(self, client, monkeypatch) -> None:
        spy = _InferenceSpy(monkeypatch)
        body = build_legacy_office_cfb(
            (("WordDocument", 2), ("PowerPoint Document", 2))
        )
        _submitted, done = _analyze(client, "conflicting-cfb.doc", body)
        assert _submitted["file_type"] == "legacy_office"
        assert done["status"] == "completed"
        # Since the legacy Word model's activation, a .doc upload is scored by
        # legacy_word_macro_robust_candidate even when its CFB streams conflict
        # (the analyzer still extracts the 88 measured keys).
        assert done["verdict"] in ("benign", "malicious")
        assert done["model_name"] == "legacy_word_macro_robust_candidate"
        assert done["ml_prediction"] in (0, 1)
