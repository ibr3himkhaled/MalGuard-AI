from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from malguard.ml.compatibility import (
    KNOWN_FILE_TYPES,
    MODEL_COMPATIBILITY,
    compatibility_matrix,
    get_compatibility,
    is_supported,
)

#: Expected compatibility policy per target analyzer.
#: This is the authoritative source derived from MODEL_COMPATIBILITY.
EXPECTED_COMPATIBILITY: dict[str, dict[str, Any]] = {
    "universal": {
        "supported_file_types": (),
        "unsupported_file_types": (
            "pe",
            "pdf",
            "apk",
            "script",
            "archive",
            "unknown",
            "ooxml",
            "legacy_office",
            "elf",
            "msi",
        ),
        "schema_version": "1.0.0",
    },
    "pdf": {
        "supported_file_types": ("pdf",),
        "unsupported_file_types": (
            "pe",
            "apk",
            "script",
            "archive",
            "unknown",
            "ooxml",
            "legacy_office",

            "elf",
            "msi",
        ),
        "schema_version": "1.0.0",
    },
    "apk": {
        "supported_file_types": ("apk",),
        "unsupported_file_types": (
            "pe",
            "pdf",
            "script",
            "archive",
            "unknown",
            "ooxml",
            "legacy_office",

            "elf",
            "msi",
        ),
        "schema_version": "1.0.0",
    },
    "elf": {
        "supported_file_types": ("elf",),
        "unsupported_file_types": (
            "pe",
            "apk",
            "pdf",
            "script",
            "archive",
            "ooxml",
            "legacy_office",

            "msi",
            "unknown",
        ),
        "schema_version": "0.2.0",
    },
    "win64": {
        "supported_file_types": ("pe",),
        "unsupported_file_types": (
            "apk",
            "pdf",
            "script",
            "archive",
            "ooxml",
            "legacy_office",

            "elf",
            "msi",
            "unknown",
        ),
        "schema_version": "3.0.0",
    },
    "script": {
        "supported_file_types": ("script",),
        "unsupported_file_types": (
            "pe",
            "apk",
            "pdf",
            "archive",
            "ooxml",
            "legacy_office",

            "elf",
            "msi",
            "unknown",
        ),
        "schema_version": "0.1.0",
    },
    "powershell": {
        "supported_file_types": ("script",),
        "unsupported_file_types": (
            "pe",
            "apk",
            "pdf",
            "archive",
            "ooxml",
            "legacy_office",

            "elf",
            "msi",
            "unknown",
        ),
        "schema_version": "0.1.0",
    },
    "legacy_office": {
        "supported_file_types": ("legacy_office",),
        "unsupported_file_types": (
            "pe",
            "apk",
            "pdf",
            "script",
            "archive",
            "ooxml",

            "elf",
            "msi",
            "unknown",
        ),
        "schema_version": "0.1.0",
    },
    "legacy_word": {
        "supported_file_types": ("legacy_office",),
        "unsupported_file_types": (
            "pe",
            "apk",
            "pdf",
            "script",
            "archive",
            "ooxml",

            "elf",
            "msi",
            "unknown",
        ),
        "schema_version": "0.1.0",
    },
    "legacy_powerpoint": {
        "supported_file_types": ("legacy_office",),
        "unsupported_file_types": (
            "pe",
            "apk",
            "pdf",
            "script",
            "archive",
            "ooxml",

            "elf",
            "msi",
            "unknown",
        ),
        "schema_version": "0.1.0",
    },
    "powerpoint_ooxml": {
        "supported_file_types": ("ooxml",),
        "unsupported_file_types": (
            "pe",
            "apk",
            "pdf",
            "script",
            "archive",
            "legacy_office",

            "elf",
            "msi",
            "unknown",
        ),
        "schema_version": "0.1.0",
    },
    # Dedicated MSI route: the analyzer answers only genuine MSI packages and
    # declares no PE or Legacy Office coverage.
    "msi": {
        "supported_file_types": ("msi",),
        "unsupported_file_types": (
            "pe",
            "apk",
            "pdf",
            "script",
            "archive",
            "ooxml",
            "legacy_office",

            "elf",
            "unknown",
        ),
        "schema_version": "1.0.0",
    },
    # Dedicated Word/Excel OOXML contracts. Each is permitted the ``ooxml``
    # container but is narrowed to one structural subtype by the routing layer
    # and the executor; the compatibility matrix is a policy record, not a claim
    # that any of them may answer the whole container.
    **{
        name: {
            "supported_file_types": ("ooxml",),
            "unsupported_file_types": (
                "pe",
                "apk",
                "pdf",
                "script",
                "archive",
                "legacy_office",

                "elf",
                "msi",
                "unknown",
            ),
            "schema_version": "0.1.0",
        }
        for name in ("docx_ooxml", "docm_ooxml", "xlsx_ooxml", "xlsm_ooxml")
    },
    # Dedicated archive-format contracts. Each archive format is a distinct
    # population with its own dedicated candidate, schema, and serving route.
    # Each supports only the ``archive`` file type.
    **{
        name: {
            "supported_file_types": ("archive",),
            "unsupported_file_types": (
                "pe",
                "apk",
                "pdf",
                "script",
                "unknown",
                "ooxml",
                "legacy_office",

                "elf",
                "msi",
            ),
            "schema_version": "1.0.0",
        }
        for name in ("zip", "rar", "sevenzip", "tar", "gzip")
    },
}

#: Legacy SUPPORTED/UNSUPPORTED kept for universal-specific tests.
#: PDF moved to the dedicated `pdf` family in the PDF pipeline separation task,
#: and PE moved to the dedicated per-subtype family in the PE model separation
#: task (win32/win64/dotnet candidates). The universal contract now supports
#: nothing: it is retired from production scoring entirely.
SUPPORTED: tuple[str, ...] = ()
UNSUPPORTED = (
    "pe",
    "pdf",
    "apk",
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


def _ensure_all_models_have_expected_entries() -> None:
    """Ensure every registered compatibility record has an expected entry."""
    for target in MODEL_COMPATIBILITY:
        assert target in EXPECTED_COMPATIBILITY, f"Missing expected compatibility for {target}"
    for target in EXPECTED_COMPATIBILITY:
        assert target in MODEL_COMPATIBILITY, f"Unexpected expected compatibility for {target}"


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
        """Every registered compatibility record must cover all known file types
        with an explicit supported/unsupported verdict."""
        for row in compatibility_matrix():
            assert set(row["file_types"]) == set(KNOWN_FILE_TYPES)
            target = row["target_analyzer"]
            expected = EXPECTED_COMPATIBILITY[target]
            assert row["supported_file_types"] == list(expected["supported_file_types"]), target
            expected_unsupported = set(expected["unsupported_file_types"])
            assert set(row["unsupported_file_types"]) == expected_unsupported, target

    def test_matrix_records_the_schema_version(self) -> None:
        for row in compatibility_matrix():
            target = row["target_analyzer"]
            expected = EXPECTED_COMPATIBILITY[target]
            assert row["schema_version"] == expected["schema_version"], target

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
        # PE model separation task: universal no longer declares pe coverage;
        # PE is answered by the dedicated per-subtype model family.
        assert universal["file_types"]["pe"] == "unsupported"
        assert universal["file_types"]["apk"] == "unsupported"
        # PDF moved to the dedicated `pdf` family (PDF pipeline separation).
        assert universal["file_types"]["pdf"] == "unsupported"
        pdf = next(row for row in matrix if row["target_analyzer"] == "pdf")
        assert pdf["file_types"]["pdf"] == "supported"
        assert pdf["file_types"]["pe"] == "unsupported"
        assert universal["file_types"]["script"] == "unsupported"
        assert universal["file_types"]["archive"] == "unsupported"
        assert universal["file_types"]["unknown"] == "unsupported"
        apk = next(row for row in matrix if row["target_analyzer"] == "apk")
        assert apk["file_types"]["apk"] == "supported"
        assert apk["file_types"]["pe"] == "unsupported"
        assert apk["file_types"]["pdf"] == "unsupported"

    def test_dashboard_models_page_shows_the_matrix(self, client: TestClient) -> None:
        """The models page renders the matrix the API publishes.

        The page itself is a React view of ``/api/v1/models/compatibility``;
        what the server still owns is the matrix, and every route in it.
        """
        assert client.get("/dashboard/models").status_code == 200
        matrix = client.get("/api/v1/models/compatibility")
        assert matrix.status_code == 200
        body = matrix.text
        assert "pdf" in body
        assert "zip" in body
        routes = matrix.json()["matrix"]
        assert routes, "the compatibility matrix is empty"
        first = routes[0] if isinstance(routes, list) else next(iter(routes.values()))
        assert first, "a route without a selection is not a matrix"
