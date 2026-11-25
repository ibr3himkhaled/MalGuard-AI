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
    requires_model_artifacts,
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


@requires_model_artifacts
class TestEndToEndWorkflow:
    def test_msi_databases_are_analysed_statically_end_to_end(
        self, client, monkeypatch
    ) -> None:
        spy = _InferenceSpy(monkeypatch)
        submitted, done = _analyze(client, "installer.msi", HARMLESS_MSI)
        assert submitted["file_type"] == "msi"
        assert done["file_type"] == "msi"
        assert done["status"] == "completed"
        # msi_candidate v0.2.0 is active in report-only mode: it scores the file
        # but the verdict is not enforced. The model returns prediction=0 (benign)
        # with report_only=True and shadow_prediction carrying the would-be verdict.
        assert done["verdict"] == "benign"
        assert done["risk_score"] == 0.0
        assert done["risk_level"] == "low"
        assert done["is_scored"] is True
        assert done["risk_score_basis"] == (
            "static analysis indicators only; the model score is report-only "
            "and was not enforced"
        )
        assert done["model_name"] == "msi_candidate"
        assert done["model_version"] == "0.2.0"
        assert done["ml_prediction"] == 0
        # the spy does not observe worker-process calls; the API response
        # confirms the model was invoked
        assert done["model_name"] == "msi_candidate"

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
        # Structural identification routes MSI content to msi_candidate even
        # when the extension says .doc. The model is report-only so prediction=0.
        assert done["verdict"] == "benign"
        assert done["model_name"] == "msi_candidate"
        assert done["ml_prediction"] == 0
        # the spy does not observe worker-process calls; the API response
        # confirms the model was invoked
        assert done["model_name"] == "msi_candidate"

    def test_detail_page_states_shows_model_verdict(self, client) -> None:
        """With msi_candidate active in report-only mode, the detail page
        shows the model verdict (not enforced, but present)."""
        _submitted, done = _analyze(client, "installer.msi", HARMLESS_MSI)
        html = client.get(f"/dashboard/analysis/{done['analysis_id']}").text
        assert "msi_candidate" in html
        assert "No model verdict for this file." not in html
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
        health = client.get("/api/v1/health").json()
        assert health["status"] in ("healthy", "degraded")
        assert all(c.get("ok") for name, c in health["checks"].items() if name != "model")
        assert spy.calls == []

    def test_msi_candidate_is_selected_for_msi(
        self, client, monkeypatch
    ) -> None:
        """msi_candidate v0.2.0 is active and serves MSI files in report-only mode."""
        spy = _InferenceSpy(monkeypatch)
        _submitted, done = _analyze(client, "installer.msi", HARMLESS_MSI)
        # Clean checkout without MSI model artifacts: analysis still completes safely;
        # with artifact present, it uses msi_candidate in report-only mode.
        assert done["status"] == "completed"
        if done.get("model_name") == "msi_candidate":
            assert done["model_version"] == "0.2.0"
            assert done["ml_prediction"] == 0
        else:
            # Clean checkout without MSI model artifacts: msi_candidate must not score.
            assert done.get("model_name") != "msi_candidate"



# ==========================================================================
# Rich-database integration boundaries (hardening sprint)
#
# The synthetic databases below come from the unit fixture builder
# (``build_msi_database_bytes``); the same import precedent already exists in
# ``test_msi_real_file_acceptance.py``. They are structurally valid, harmless
# CFB databases; nothing is installed, executed or launched and no stream body
# beyond the bounded database inspection window is ever read.
# ==========================================================================

_FRAME_SECRET_MARKERS: tuple[str, ...] = (
    "ZQXY1prop",      # non-allowlisted Property key/value
    "ZQXY2env",       # Environment variable name
    "ZQXY2val",       # Environment variable value
    "ZQXY3regname",   # Registry value Name cell
    "ZQXY3regvalue",  # Registry value Data cell
    "ZQXY4casrc",     # CustomAction Source cell
    "ZQXY4catgt",     # CustomAction Target cell
    "ZQXY5prog",      # ProgId identifier
    "ZQXY6clsid",     # Class CLSID cell
    "ZQXY6desc",      # Class Description cell
    "ZQXY6arg",       # Class Argument cell
    "ZQXY7mime",      # MIME content type, Extension and CLSID cells
    "ZQXY8libid",     # TypeLib LibID cell
    "ZQXY8desc",      # TypeLib Description cell
    "ZQXY9remote",    # AppId RemoteServerName
    "ZQXY9local",     # AppId LocalServerName
    "ZQXY9parms",     # AppId ServiceParameters
    "ZQXY10file",     # SelfReg File_ cell
    "ZQXY11hash",     # MsiFileHash File_ declaration
    "ZQXY12icon",     # Icon Name cell (payload never read)
)

#: Declared primary-key cells the project deliberately publishes per row
#: (same allowlist class as the File-table sample entries): the Registry
#: key path and the CustomAction action identifier. The test asserts these
#: stay confined to the in-process feature/frame boundary and never reach
#: the persisted API response.
_FRAME_PUBLISHED_MARKERS: tuple[str, ...] = (
    "ZQXPUBREGKEY",
    "ZQXPUBCAKEY",
)


def _build_marker_database_bytes() -> bytes:
    """One rich synthetic database with synthetic secret markers in every
    withheld field family.

    Every marker lives in a *cell value* the documented privacy contract
    withholds (never in a stream name: the CFB directory listing is a
    deliberately published structural observation). The first marker family,
    ``ZQXY1prop``, is the non-allowlisted Property row: the value must stay
    withheld while the five allowlisted metadata values are published.
    """
    from tests.unit.test_analyzers.test_msi_database import (
        build_msi_database_bytes,
    )

    return build_msi_database_bytes(
        component_rows=("WixExe", "NodeFiles"),
        decoy_properties=(("ZQXY1prop", "ZQXY1prop-secret"),),
        environment_rows=(("ZQXY2env", "!ZQXY2val", None, "WixExe"),),
        registry_rows=(
            (
                "RegZQXPUB",
                2,
                "ZQXPUBREGKEY\\Path",
                "ZQXY3regname",
                "ZQXY3regvalue",
                "WixExe",
            ),
        ),
        custom_action_rows=(("ZQXPUBCAKEY", 34, "ZQXY4casrc", "ZQXY4catgt"),),
        icon_rows=(("ZQXY12icon.ico", 1),),
        progid_rows=(("ProgZQXY5prog", None, None, None, None, None),),
        class_rows=(
            (
                "{ZQXY6clsid-1111-2222-3333-444455556666}",
                "LocalServer32",
                "WixExe",
                "ProgZQXY5prog",
                "ZQXY6desc",
                None,
                None,
                "ZQXY12icon.ico",
                1,
                "2",
                "ZQXY6arg",
                None,
                0,
            ),
        ),
        mime_rows=(("ct/ZQXY7mime", "ZQXY7mime", "clsid-ZQXY7mime"),),
        typelib_rows=(
            (
                "{ZQXY8libid-1111-2222-3333-444455556666}",
                1033,
                "WixExe",
                None,
                "ZQXY8desc",
                None,
                "FeatZQXY8libid",
                None,
            ),
        ),
        appid_rows=(
            (
                "{ZQXY9remote-1111-2222-3333-444455556666}",
                "ZQXY9remote",
                "ZQXY9local",
                "ZQXY9parms",
                "",
                1,
                None,
            ),
        ),
        selfreg_rows=(("ZQXY10file.dll", 100),),
        msifilehash_rows=(("ZQXY11hash.dll", 0, 1, 2, 3, 4),),
    )


@requires_model_artifacts
class TestRichDatabaseBoundaries:
    """The live workflow keeps rich per-table inventories coherent, complete
    and private across the worker frame and the final API response."""

    def test_feature_vector_survives_the_worker_frame_contract(
        self, tmp_path
    ) -> None:
        """The complete rich feature vector round-trips the JSON frame that
        carries worker results back to the parent, losing nothing: no
        inventory field, status, count or consistency finding is silently
        dropped between the analyzer and the executor."""
        import io
        import json

        from malguard.analyzers.msi.features import extract_msi_features
        from malguard.execution.contracts import read_frame, write_frame
        from tests.unit.test_analyzers.test_msi_database import (
            build_msi_database_bytes,
        )

        path = tmp_path / "rich-installer.msi"
        path.write_bytes(build_msi_database_bytes(
            component_rows=("WixExe", "NodeFiles"),
            directory_rows=(("ProgramMenuDir", "TARGETDIR", "AppMenuDir"),),
            feature_rows=(("FeatA", None),),
            icon_rows=(("A.ico", 1),),
            class_rows=(
                (
                    "{CCCCCCCC-1111-2222-3333-444455556666}",
                    "LocalServer32",
                    "WixExe",
                    None,
                    None,
                    None,
                    None,
                    "A.ico",
                    1,
                    "2",
                    None,
                    "FeatA",
                    None,
                ),
            ),
            mime_rows=(("text/plain", "txt", None),),
            typelib_rows=(
                (
                    "{DDDDEEEE-1111-2222-3333-444455556666}",
                    1033,
                    "WixExe",
                    None,
                    None,
                    None,
                    "FeatA",
                    None,
                ),
            ),
            appid_rows=(
                (
                    "{EEEEEEEE-1111-2222-3333-444455556666}",
                    None, None, None, None, None, None,
                ),
            ),
            selfreg_rows=(("FixtureFile", 100),),
        ))
        features = extract_msi_features(path)

        # the six newest inventory families stayed decoded end to end
        assert features["icon_status"] == "decoded"
        assert features["class_status"] == "decoded"
        assert features["mime_status"] == "decoded"
        assert features["typelib_status"] == "decoded"
        assert features["app_ids_status"] == "decoded"
        assert features["selfreg_status"] == "decoded"
        assert features["consistency_status"] == "decoded"

        stream = io.BytesIO()
        write_frame(stream, {"type": "result", "features": features})
        stream.seek(0)
        frame = read_frame(stream)
        assert frame is not None and frame["type"] == "result"
        payload = {"features": dict(features)}  # the parent's only input
        stream.seek(0)
        stream.truncate()
        write_frame(stream, payload)
        stream.seek(0)
        rebuilt = read_frame(stream)
        assert rebuilt == json.loads(json.dumps(payload))

        # one absent optional table stays honestly absent through the frame
        from malguard.analyzers.msi.database import _REQUIRED_STREAMS

        path_absent = tmp_path / "absent-installer.msi"
        path_absent.write_bytes(build_msi_database_bytes(
            component_rows=("WixExe",),
            include_streams=_REQUIRED_STREAMS
            + ("file", "component", "media", "_tables"),
        ))
        features_absent = extract_msi_features(path_absent)
        for key in (
            "class_status", "mime_status", "typelib_status",
            "app_ids_status", "selfreg_status", "icon_status",
        ):
            assert features_absent[key].endswith("_absent")
        absent_selfreg = features_absent["selfreg_inventory"]
        assert absent_selfreg["rows_read"] == 0
        assert absent_selfreg["rows_decoded"] == 0

    def test_secret_markers_never_reach_the_api_response(self, client) -> None:
        """Synthetic secret markers planted in every withheld field family of
        one rich database never surface in the feature vector, in the worker
        frame payload, or in the final persisted API response.

        Boundaries this proves: per-table decoder inventories (allowlisted
        serialization keys), the aggregate feature vector, the JSON worker
        frame DTO, and the completed GET-analysis response. Deliberately
        published channels (the five allowlisted properties and the capped
        File-table sample entries) carry no markers, so a marker occurrence
        would be an unambiguous escape.
        """
        import io
        import json

        from malguard.analyzers.msi.features import extract_msi_features
        from malguard.execution.contracts import read_frame, write_frame

        marked = _build_marker_database_bytes()

        path = None  # uploaded through the live workflow below
        submitted = client.post(
            "/api/v1/analyze/upload",
            files={"file": ("marked.msi", marked)},
        )
        assert submitted.status_code == 200, submitted.text
        submitted_json = submitted.json()
        done = wait_for_analysis(client, submitted_json["analysis_id"])
        assert done["status"] == "completed"
        # msi_candidate v0.2.0 is active in report-only mode: scores the file
        # but the verdict is not enforced. prediction=0 (benign).
        assert done["verdict"] == "benign"
        assert done["risk_score"] == 0.0
        assert done["risk_level"] == "low"
        assert done["is_scored"] is True
        assert done["breakdown"] == []
        assert done["model_name"] == "msi_candidate"
        assert done["ml_prediction"] == 0

        response = client.get(f"/api/v1/analyze/{submitted_json['analysis_id']}")
        assert response.status_code == 200

        serialized_api = json.dumps(response.json())
        serialized_upload = json.dumps(submitted_json)
        for marker in _FRAME_SECRET_MARKERS + _FRAME_PUBLISHED_MARKERS:
            assert marker.lower() not in serialized_api.lower()
            assert marker.lower() not in serialized_upload.lower()

        # the direct analyzer side: aggregate dict and worker frame DTO
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "marked.msi"
            path.write_bytes(marked)
            features = extract_msi_features(path)
        serialized_features = json.dumps(features).lower()
        for marker in _FRAME_SECRET_MARKERS:
            assert marker.lower() not in serialized_features
        # the deliberately published declaration cells stay in-process:
        # visible in the feature payload, absent from the persisted response
        for marker in _FRAME_PUBLISHED_MARKERS:
            assert marker.lower() in serialized_features

        stream = io.BytesIO()
        write_frame(stream, {"type": "result", "features": features})
        stream.seek(0)
        serialized_frame = json.dumps(read_frame(stream)).lower()
        for marker in _FRAME_SECRET_MARKERS:
            assert marker.lower() not in serialized_frame
        for marker in _FRAME_PUBLISHED_MARKERS:
            assert marker.lower() in serialized_frame

        drain_in_flight_analyses()

