"""Unit tests for the MSI static analyzer: bounded directory inspection only.

Fixtures are synthetic, deterministic, harmless CFB containers built locally
(``build_msi_bytes`` / ``build_legacy_office_cfb``); nothing here installs,
executes, launches ``msiexec``, reads a stream body or touches a model. The
detection contract, the multi-indicator identity rule, the honesty
boundaries (no decoded tables, no embedded-file counts) and the absence of
any risk scoring are all exercised on bytes alone.
"""

from __future__ import annotations

import pytest

from malguard.analyzers.msi.features import extract_msi_features
from malguard.analyzers.msi.package import inspect_msi_bytes, inspect_msi_file
from malguard.common.constants import FileType
from malguard.core.file_type_detector import file_type_detector
from tests.conftest import (
    MSI_MANGLED_STRING_DATA,
    MSI_MANGLED_STRING_POOL,
    build_legacy_office_cfb,
    build_legacy_office_cfb_fixture,
    build_msi_bytes,
)

HARMLESS_MSI = build_msi_bytes()
MANGLED_MSI = build_msi_bytes(
    system_streams=(MSI_MANGLED_STRING_POOL, MSI_MANGLED_STRING_DATA),
    table_streams=("\u4840\u3F3F\u4577\u446C\u4478\u44B2\u4453",),
)


# ---- detection: CFB magic + extension never claim the family ----


class TestDetectionAndRouting:
    def test_valid_msi_database_named_msi_is_confirmed(self, tmp_path) -> None:
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        validation = file_type_detector.detect(path)
        assert validation.valid
        assert validation.file_type == FileType.MSI.value

    def test_valid_msi_renamed_doc_is_content_first(self, tmp_path) -> None:
        """A genuine MSI named .doc reaches MSI, never the legacy analyzer."""
        path = tmp_path / "mislabelled.doc"
        path.write_bytes(HARMLESS_MSI)
        validation = file_type_detector.detect(path)
        assert validation.valid
        assert validation.file_type == FileType.MSI.value

    def test_legacy_office_document_named_msi_is_not_msi(self, tmp_path) -> None:
        path = tmp_path / "document.msi"
        path.write_bytes(build_legacy_office_cfb_fixture("doc"))
        validation = file_type_detector.detect(path)
        assert not validation.valid
        assert validation.file_type == FileType.UNKNOWN.value

    def test_generic_cfb_without_database_evidence_is_refused(self, tmp_path) -> None:
        path = tmp_path / "opaque.msi"
        path.write_bytes(build_legacy_office_cfb((("SomeData", 2),)))
        validation = file_type_detector.detect(path)
        assert not validation.valid
        assert validation.error and "MSI database evidence" in validation.error

    def test_single_misleading_stream_name_never_confirms(self, tmp_path) -> None:
        path = tmp_path / "teaser.msi"
        path.write_bytes(build_legacy_office_cfb((("CustomAction", 2),)))
        validation = file_type_detector.detect(path)
        assert not validation.valid
        assert validation.file_type == FileType.UNKNOWN.value

    def test_mangled_layout_is_confirmed(self, tmp_path) -> None:
        path = tmp_path / "mangled.msi"
        path.write_bytes(MANGLED_MSI)
        validation = file_type_detector.detect(path)
        assert validation.valid
        assert validation.file_type == FileType.MSI.value

    def test_text_body_named_msi_is_refused(self, tmp_path) -> None:
        path = tmp_path / "text.msi"
        path.write_bytes(b"not an installer at all")
        validation = file_type_detector.detect(path)
        assert not validation.valid
        assert validation.error and "MSI database evidence" in validation.error

    def test_truncated_cfb_header_is_refused(self, tmp_path) -> None:
        path = tmp_path / "short.msi"
        path.write_bytes(HARMLESS_MSI[:400])
        validation = file_type_detector.detect(path)
        assert not validation.valid
        assert validation.file_type == FileType.UNKNOWN.value

    def test_empty_upload_is_refused_with_empty_reason(self, tmp_path) -> None:
        path = tmp_path / "empty.msi"
        path.write_bytes(b"")
        validation = file_type_detector.detect(path)
        assert not validation.valid
        assert validation.error == "empty upload: no content to identify"


# ---- analyzer: directory inventory, honesty, no unbounded output ----


class TestStructuralInspection:
    def test_validated_core_structures_are_recorded(self, tmp_path) -> None:
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        summary = inspect_msi_file(path)
        assert summary.inventory_readable
        assert summary.confirmed
        assert summary.summary_information_stream
        assert "_stringpool" in summary.system_stream_names
        assert "customaction" in summary.recognized_tables
        assert summary.stream_count >= 8

    def test_headline_table_flags_map_to_inventory(self, tmp_path) -> None:
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        features = extract_msi_features(path)
        assert features["has_property_table"] is True
        assert features["has_file_table"] is True
        assert features["has_component_table"] is True
        assert features["has_media_table"] is True
        assert features["has_customaction_table"] is True
        assert features["has_installexecutesequence_table"] is True
        assert features["has_installuisequence_table"] is False
        assert features["recognized_table_count"] == 7

    def test_table_contents_are_never_claimed_decoded(self, tmp_path) -> None:
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        summary = inspect_msi_file(path)
        assert summary.table_contents_decoded is False
        features = extract_msi_features(path)
        assert features["table_contents_decoded"] is False
        assert features["package_properties_decoded"] is False

    def test_no_embedded_file_or_network_keys_are_emitted(self, tmp_path) -> None:
        """No cabinet count and no URL count exists without stream reads."""
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        features = extract_msi_features(path)
        assert "num_embedded_files" not in features
        assert "network_indicators" not in features

    def test_duplicate_stream_names_are_counted(self, tmp_path) -> None:
        path = tmp_path / "dupes.msi"
        path.write_bytes(
            build_legacy_office_cfb(
                (
                    ("_StringPool", 2),
                    ("_StringData", 2),
                    ("Property", 2),
                    ("Property", 2),
                    ("Component", 2),
                    ("Component", 2),
                    ("Component", 2),
                    ("\x05SummaryInformation", 2),
                )
            )
        )
        summary = inspect_msi_file(path)
        assert summary.duplicate_stream_names == 3
        features = extract_msi_features(path)
        assert features["duplicate_stream_names"] == 3

    def test_recorded_stream_names_are_bounded(self, tmp_path) -> None:
        path = tmp_path / "wide.msi"
        path.write_bytes(
            build_legacy_office_cfb(
                tuple(
                    [("Property", 2), ("Media", 2), ("\x05SummaryInformation", 2)]
                    * 40
                )
            )
        )
        summary = inspect_msi_file(path)
        assert len(summary.stream_names) <= 48

    def test_unreadable_cfb_returns_honest_unreadable_summary(self, tmp_path) -> None:
        path = tmp_path / "short.msi"
        path.write_bytes(HARMLESS_MSI[:400])
        summary = inspect_msi_file(path)
        assert summary.inventory_readable is False
        assert summary.confirmed is False
        assert summary.structural_warnings == ["cfb_directory_unreadable"]
        assert summary.table_contents_decoded is False


# ---- risk engine: presence is never a verdict ----


class TestRiskAndVerdictSemantics:
    def test_features_carry_no_risk_engine_keys(self, tmp_path) -> None:
        """No existing rule's semantics transfer to directory observations."""
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        features = extract_msi_features(path)
        assert "num_embedded_files" not in features
        assert "network_indicators" not in features
        assert features["analysis_mode"] == "static_heuristic"

    def test_customaction_presence_is_not_scored(self, tmp_path) -> None:
        """The CustomAction observation stays exactly that -- no verdict."""
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        features = extract_msi_features(path)
        assert features["has_customaction_table"] is True
        custom_action_features = dict(features)
        path_without = tmp_path / "no_ca.msi"
        path_without.write_bytes(
            build_msi_bytes(
                table_streams=(
                    "Property",
                    "File",
                    "Component",
                    "Directory",
                    "Media",
                    "InstallExecuteSequence",
                )
            )
        )
        features_without = extract_msi_features(path_without)
        assert features_without["has_customaction_table"] is False
        # The two feature sets differ only in their observations: nothing in
        # either carries a risk-weighted key, so no rule can fire on one and
        # not the other.
        risk_facing = {"num_embedded_files", "network_indicators"}
        assert not risk_facing & set(custom_action_features)
        assert not risk_facing & set(features_without)

    def test_inspect_bytes_matches_file_path(self, tmp_path) -> None:
        path = tmp_path / "installer.msi"
        path.write_bytes(MANGLED_MSI)
        from_file = inspect_msi_file(path)
        from_bytes = inspect_msi_bytes(MANGLED_MSI, len(MANGLED_MSI))
        assert from_file.confirmed == from_bytes.confirmed
        assert from_file.mangled_string_pool_present is True
        assert from_file.mangled_table_streams_present is True

    def test_out_of_window_msi_is_flagged_honestly(self, tmp_path) -> None:
        path = tmp_path / "installer.msi"
        padded = HARMLESS_MSI + b"\x00" * (17 * 1024 * 1024)
        path.write_bytes(padded)
        summary = inspect_msi_file(path)
        assert summary.window_truncated is True
        assert summary.confirmed is True  # directory still inside the window
        features = extract_msi_features(path)
        assert features["window_truncated"] is True
        assert features["in_window_bytes"] == 16 * 1024 * 1024


# ---- guard: streaming fixtures never degrade into false MSI claims ----


class TestNegativeGuards:
    @pytest.mark.parametrize(
        ("subtype", "name"),
        [("doc", "report.msi"), ("xls", "sheet.msi"), ("ppt", "slides.msi")],
    )
    def test_each_legacy_subtype_named_msi_stays_refused(
        self, tmp_path, subtype: str, name: str
    ) -> None:
        path = tmp_path / name
        path.write_bytes(build_legacy_office_cfb_fixture(subtype))
        validation = file_type_detector.detect(path)
        assert not validation.valid
        assert validation.file_type == FileType.UNKNOWN.value

    def test_missing_summary_keeps_two_table_fallback_off(self, tmp_path) -> None:
        path = tmp_path / "nosummary.msi"
        path.write_bytes(
            build_msi_bytes(system_streams=(), summary_information=False)
        )
        validation = file_type_detector.detect(path)
        assert not validation.valid


class TestNon512SectorCfbLayout:
    """4 KiB-sector compound files: the layout real authoring tools ship.

    MS-CFB places sector ``N`` at ``(N + 1) * sector_size``; that coincides
    with ``512 + N * size`` only for 512-byte sectors, so 4 KiB-sector files
    were mis-walked (and a genuine installer refused) until the real-file
    acceptance run exposed it. These fixtures reproduce the layout without
    ever carrying a real installer: ``build_legacy_office_cfb(sector_shift=12)``.
    """

    def test_4kib_sector_msi_fixture_is_walked_and_confirmed(self, tmp_path) -> None:
        data = build_legacy_office_cfb(
            (
                (MSI_MANGLED_STRING_POOL, 2),
                ("\x05SummaryInformation", 2),
                ("\u4840\u3F3F\u4577\u446C\u4478\u44B2\u4453", 2),
            ),
            sector_shift=12,
        )
        validation = file_type_detector.detect_from_bytes(data, "installer.msi")
        assert validation.valid
        assert validation.file_type == FileType.MSI.value
        summary = inspect_msi_bytes(data, len(data))
        assert summary.inventory_readable
        assert summary.confirmed
        assert summary.mangled_string_pool_present
        assert summary.summary_information_stream

    def test_4kib_sector_legacy_office_fixture_still_routes_as_legacy(self, tmp_path) -> None:
        data = build_legacy_office_cfb(
            (("WordDocument", 2), ("1Table", 2)),
            sector_shift=12,
        )
        validation = file_type_detector.detect_from_bytes(data, "probe.doc")
        assert validation.valid
        assert validation.file_type == FileType.LEGACY_OFFICE.value

    def test_4kib_sector_generic_cfb_is_refused(self, tmp_path) -> None:
        data = build_legacy_office_cfb((("SomeData", 2),), sector_shift=12)
        validation = file_type_detector.detect_from_bytes(data, "opaque.msi")
        assert not validation.valid
        assert validation.file_type == FileType.UNKNOWN.value

    def test_512_byte_sector_behavior_is_unchanged(self, tmp_path) -> None:
        data = build_legacy_office_cfb_fixture("doc")
        validation = file_type_detector.detect_from_bytes(data, "probe.doc")
        assert validation.valid
        assert validation.file_type == FileType.LEGACY_OFFICE.value
        msi = build_msi_bytes()
        assert file_type_detector.detect_from_bytes(msi, "probe.msi").file_type == (
            FileType.MSI.value
        )
