from __future__ import annotations

from fastapi.testclient import TestClient

from malguard.ml.compatibility import (
    KNOWN_FILE_TYPES,
    MODEL_COMPATIBILITY,
    compatibility_matrix,
    get_compatibility,
    is_supported,
)
from tests.conftest import requires_models  # noqa: E402

#: This module asserts properties of the shipped deployment, not of the
#: source. The guard skips it where those artefacts are absent -- a clean
#: checkout and every CI runner -- and asserts normally where they exist.
pytestmark = requires_models

SUPPORTED = ("pe", "apk", "pdf")
#: Refused since the migration sprint. ``legacy_office`` (and ``ooxml``,
#: ``rtf``, ``odf``, ``elf`` and ``msi``) were never part of the training
#: population: they are refused by the matrix, never silently unsupported.
UNSUPPORTED = (
    "script",
    "archive",
    "unknown",
    "ooxml",
    "legacy_office",
    "rtf",
    "odf",
    "elf",
    "msi",
)


class TestCompatibilityMatrix:
    def test_universal_model_scores_exactly_the_training_population(self) -> None:
        record = get_compatibility("universal")
        assert record is not None
        assert record.supported_file_types == SUPPORTED

    def test_file_types_outside_training_are_refused(self) -> None:
        for file_type in UNSUPPORTED:
            assert not is_supported("universal", file_type), file_type

    def test_file_types_inside_training_are_allowed(self) -> None:
        for file_type in SUPPORTED:
            assert is_supported("universal", file_type), file_type

    def test_matrix_covers_every_known_file_type(self) -> None:
        for row in compatibility_matrix():
            assert set(row["file_types"]) == set(KNOWN_FILE_TYPES)
            assert row["supported_file_types"] == list(SUPPORTED)
            assert set(row["unsupported_file_types"]) == set(UNSUPPORTED)

    def test_matrix_records_the_schema_version(self) -> None:
        for row in compatibility_matrix():
            assert row["schema_version"]

    def test_unknown_model_family_is_not_routable(self) -> None:
        assert get_compatibility("does-not-exist") is None
        assert not is_supported("does-not-exist", "pe")

    def test_every_registered_family_has_a_rationale(self) -> None:
        for record in MODEL_COMPATIBILITY.values():
            assert record.rationale.strip()


class TestCompatibilityEndpoint:
    def test_matrix_is_exposed_through_the_api(self, client: TestClient) -> None:
        response = client.get("/api/v1/models/compatibility")
        assert response.status_code == 200
        matrix = response.json()["matrix"]
        universal = next(row for row in matrix if row["target_analyzer"] == "universal")
        assert universal["file_types"]["pe"] == "supported"
        assert universal["file_types"]["apk"] == "supported"
        assert universal["file_types"]["pdf"] == "supported"
        assert universal["file_types"]["script"] == "unsupported"
        assert universal["file_types"]["archive"] == "unsupported"
        assert universal["file_types"]["unknown"] == "unsupported"

    def test_dashboard_models_page_shows_the_matrix(self, client: TestClient) -> None:
        html = client.get("/dashboard/models").text
        assert "Scores:" in html
        assert "Not scored:" in html
        assert "script" in html
