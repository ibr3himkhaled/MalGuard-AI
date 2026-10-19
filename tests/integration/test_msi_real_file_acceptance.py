"""Real-file MSI acceptance against an out-of-repo validated sample.

The sample (``wix-cli-x64.msi``) is a *genuine* Windows Installer database
obtained from the official WiX Toolset project's GitHub release (published
SHA-256 on the release assets, byte-verified locally; Authenticode Valid,
signed by FireGiant with a Microsoft timestamp authority). It is staged in
the established real-file corpus directory **outside the repository** -- it
is never committed. Everything below is read-only static inspection: no
installation, no ``msiexec``, no stream-body reads, no cabinet extraction,
no network requests. When the sample is absent (any other machine, CI) every
real-file test skips with a marked reason; the synthetic regression tests
for the same layout live in the non-gated suites.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.conftest import drain_in_flight_analyses, wait_for_analysis

#: The staged genuine-sample corpus lives **outside** the repository and is
#: never committed; every real-file test below skips when this machine lacks
#: it (same convention as the OOXML real-sample tests).
REAL_SAMPLES_DIR = Path(r"E:\MalGuard-data\real_file_validation\samples")


def _real_msi() -> Path:
    """The staged genuine MSI, when this machine has the validated corpus."""
    path = REAL_SAMPLES_DIR / "wix-cli-x64.msi"
    if not path.is_file():
        pytest.skip("REAL_SAMPLE_NOT_AVAILABLE: wix-cli-x64.msi")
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


class TestRealFileDetection:
    def test_genuine_msi_is_recognized_from_content(self) -> None:
        from pathlib import Path

        from malguard.core.file_type_detector import file_type_detector

        path = _real_msi()
        validation = file_type_detector.detect(Path(path))
        assert validation.valid
        assert validation.file_type == "msi"
        assert validation.mime_type == "application/x-msi"
        assert not validation.error

    def test_cfb_magic_without_directory_never_routes_to_legacy_office(self) -> None:
        """Routing guard: a truncated slice of the genuine CFB is refused as
        MSI-unknown, never misrouted to any other family."""
        from malguard.core.file_type_detector import file_type_detector

        data = (REAL_SAMPLES_DIR / "wix-cli-x64.msi").read_bytes()[:64]
        validation = file_type_detector.detect_from_bytes(data, "wix-cli-x64.msi")
        assert validation.file_type == "unknown"
        assert "MSI database evidence" in (validation.error or "")


class TestRealFileAnalyzer:
    def test_structural_inventory_is_honest_and_bounded(self) -> None:
        from malguard.analyzers.msi.features import extract_msi_features
        from malguard.analyzers.msi.package import inspect_msi_file

        summary = inspect_msi_file(_real_msi())
        assert summary.inventory_readable
        assert summary.confirmed
        assert summary.summary_information_stream
        # Real authoring-tool mangling: plain system/table names are absent
        # and must not be claimed; the mangled evidence is recorded instead.
        desktop = summary.mangled_string_pool_present or summary.mangled_table_streams_present
        assert desktop, "real mangled layout not recognized"
        assert len(summary.stream_names) == 42
        assert summary.duplicate_stream_names == 0
        assert summary.table_contents_decoded is False
        features = extract_msi_features(_real_msi())
        assert features["table_contents_decoded"] is False
        assert features["package_properties_decoded"] is False
        assert "num_embedded_files" not in features
        assert "network_indicators" not in features
        assert features["window_truncated"] is False
        assert features["file_size"] == 12365824
        assert features["in_window_bytes"] == 12365824


class TestRealFileWorkflow:
    def test_real_msi_completes_statically_through_the_real_api(
        self, client, monkeypatch
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        data = (REAL_SAMPLES_DIR / "wix-cli-x64.msi").read_bytes()
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("wix-cli-x64.msi", data, "application/octet-stream")},
        )
        assert response.status_code == 200, response.text
        submitted = response.json()
        assert submitted["file_type"] == "msi"
        done = wait_for_analysis(client, submitted["analysis_id"])
        assert done["status"] == "completed"
        assert done["file_type"] == "msi"
        assert done["verdict"] == "inconclusive"
        assert done["risk_score"] == 0.0
        assert done["risk_level"] == "low"
        assert done["is_scored"] is True
        assert done["risk_score_basis"] == (
            "static analysis indicators only; no model prediction was available"
        )
        assert done["breakdown"] == []
        assert done["model_name"] is None and done["model_version"] is None
        assert "was not trained on 'msi' files" in (done["ml_error"] or "")
        assert spy.calls == [
            {"file_type": "msi", "target_analyzer": "universal", "scored": False}
        ]

    def test_history_and_health_after_the_real_package(self, client) -> None:
        data = (REAL_SAMPLES_DIR / "wix-cli-x64.msi").read_bytes()
        submitted = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("wix-cli-x64.msi", data, "application/octet-stream")},
        ).json()
        done = wait_for_analysis(client, submitted["analysis_id"])
        assert done["status"] == "completed"
        rows = client.get("/api/v1/analyze?limit=50").json()["items"]
        row = next(r for r in rows if r["analysis_id"] == done["analysis_id"])
        assert row["file_type"] == "msi"
        assert client.get("/api/v1/health").json()["status"] == "healthy"

    def test_truncated_real_msi_is_honestly_refused(self, client) -> None:
        """A truncated corpus file must never be guessed into the family."""
        data = (REAL_SAMPLES_DIR / "wix-cli-x64.msi").read_bytes()[:600]
        response = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("wix-cli-x64.msi", data, "application/octet-stream")},
        )
        assert response.status_code == 422, response.text
        assert "MSI database evidence" in response.json()["detail"]
        assert client.get("/api/v1/health").json()["status"] == "healthy"
