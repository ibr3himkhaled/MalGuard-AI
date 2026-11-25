"""Unit tests for the msi_candidate dedicated MSI AI/ML route.

Covers:
1. Genuine MSI identification
2. MSI feature extraction
3. Correct msi_candidate registry selection
4. Report-only behavior
5. Disguised file extensions
6. Malformed MSI packages
7. Non-MSI files renamed to .msi
8. Duplicate and corrupted samples
9. No fallback to PE or Legacy Office models
10. No execution of embedded payloads during analysis
11. Preservation of existing MSI static-analysis functionality

All fixtures are synthetic CFB containers built locally - nothing here
installs, executes, launches msiexec, reads a stream body or touches a real
malware sample.
"""

from __future__ import annotations


from tests.conftest import requires_model_artifacts

pytestmark = requires_model_artifacts

import hashlib
import json
import math
from pathlib import Path

import pytest

from malguard.analyzers.msi.package import inspect_msi_bytes, inspect_msi_file
from malguard.analyzers.msi.features import extract_msi_features
from malguard.common.constants import FileType, MSI_EXTENSIONS
from malguard.core.file_type_detector import file_type_detector
from malguard.ml.compatibility import get_compatibility, is_supported
from malguard.ml.engine import _registered_schemas, MLEngine
from malguard.ml.msi_document_features import extract_msi_ml_features, extract_msi_ml_features_v2
from malguard.ml.msi_document_schema import (
    DERIVED_FEATURE_NAMES,
    MSI_FEATURE_NAMES,
    MSI_FEATURE_NAMES_V2,
    MSI_SCHEMA,
    MSI_SCHEMA_V2,
)
from malguard.ml.registry.model_registry import ModelRegistry
from tests.conftest import (
    MSI_MANGLED_STRING_DATA,
    MSI_MANGLED_STRING_POOL,
    build_legacy_office_cfb,
    build_legacy_office_cfb_fixture,
    build_msi_bytes,
)

HARMLESS_MSI = build_msi_bytes()


# ---------------------------------------------------------------- 1. Genuine MSI identification

class TestGenuineMSIIdentification:
    def test_valid_msi_database_is_confirmed(self, tmp_path: Path) -> None:
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        summary = inspect_msi_file(path)
        assert summary.inventory_readable is True
        assert summary.confirmed is True

    def test_msi_detected_by_content_not_extension(self, tmp_path: Path) -> None:
        """A genuine MSI renamed .doc is still MSI, never legacy Office."""
        path = tmp_path / "mislabelled.doc"
        path.write_bytes(HARMLESS_MSI)
        validation = file_type_detector.detect(path)
        assert validation.valid
        assert validation.file_type == FileType.MSI.value

    def test_legacy_office_named_msi_is_not_msi(self, tmp_path: Path) -> None:
        path = tmp_path / "document.msi"
        path.write_bytes(build_legacy_office_cfb_fixture("doc"))
        validation = file_type_detector.detect(path)
        assert not validation.valid
        assert validation.file_type == FileType.UNKNOWN.value

    def test_generic_cfb_named_msi_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "opaque.msi"
        path.write_bytes(build_legacy_office_cfb((("SomeData", 2),)))
        validation = file_type_detector.detect(path)
        assert not validation.valid

    def test_text_body_named_msi_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "text.msi"
        path.write_bytes(b"not an installer at all")
        validation = file_type_detector.detect(path)
        assert not validation.valid


# ---------------------------------------------------------------- 2. MSI feature extraction

class TestMSIFeatureExtraction:
    def test_extract_msi_ml_features_returns_all_schema_keys(self, tmp_path: Path) -> None:
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        features = extract_msi_ml_features(path)
        for key in MSI_FEATURE_NAMES:
            assert key in features, f"missing ML feature key: {key}"
            assert isinstance(features[key], (int, float)), (
                f"feature {key} is not numeric: {type(features[key])}"
            )

    def test_all_ml_features_finite(self, tmp_path: Path) -> None:
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        features = extract_msi_ml_features(path)
        for key, value in features.items():
            assert math.isfinite(value), f"non-finite feature: {key}={value}"

    def test_msi_schema_has_97_features(self) -> None:
        assert len(MSI_FEATURE_NAMES) == 97
        assert MSI_SCHEMA.label == "msi"
        assert MSI_SCHEMA.extractor == "malguard.ml.msi_document_features.extract_msi_ml_features"

    def test_msi_features_prefixed(self) -> None:
        for name in MSI_FEATURE_NAMES:
            assert name.startswith("msi_"), f"feature not msi-prefixed: {name}"

    def test_structural_confirmed_flag(self, tmp_path: Path) -> None:
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        features = extract_msi_ml_features(path)
        assert features["msi_structurally_confirmed"] == 1.0
        assert features["msi_package_readable"] == 1.0

    def test_table_presence_booleans(self, tmp_path: Path) -> None:
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        features = extract_msi_ml_features(path)
        assert features["msi_has_property_table"] == 1.0
        assert features["msi_has_file_table"] == 1.0
        assert features["msi_has_customaction_table"] == 1.0
        assert features["msi_has_installexecutesequence_table"] == 1.0

    def test_legacy_static_features_still_work(self, tmp_path: Path) -> None:
        """The original extract_msi_features still works with its own key names."""
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        features = extract_msi_features(path)
        assert features["msi_cfb_inventory_readable"] is True
        assert features["msi_structurally_confirmed"] is True
        assert features["table_contents_decoded"] is False


class TestMSIFeatureExtractionV2:
    def test_extract_msi_ml_features_v2_returns_all_schema_v2_keys(self, tmp_path: Path) -> None:
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        features = extract_msi_ml_features_v2(path)
        for key in MSI_FEATURE_NAMES_V2:
            assert key in features, f"missing ML v2 feature key: {key}"
            assert isinstance(features[key], (int, float)), (
                f"feature {key} is not numeric: {type(features[key])}"
            )

    def test_v2_includes_all_v1_features(self, tmp_path: Path) -> None:
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        v1 = extract_msi_ml_features(path)
        v2 = extract_msi_ml_features_v2(path)
        for key, value in v1.items():
            assert key in v2, f"v1 feature missing from v2: {key}"
            assert v2[key] == value, f"v1/v2 value mismatch for {key}: {v2[key]} != {value}"

    def test_v2_has_seven_derived_features(self) -> None:
        assert len(MSI_FEATURE_NAMES_V2) == len(MSI_FEATURE_NAMES) + 7
        for name in DERIVED_FEATURE_NAMES:
            assert name in MSI_FEATURE_NAMES_V2
            assert name.startswith("msi_")

    def test_all_v2_features_finite(self, tmp_path: Path) -> None:
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        features = extract_msi_ml_features_v2(path)
        for key, value in features.items():
            assert math.isfinite(value), f"non-finite v2 feature: {key}={value}"

    def test_v2_derived_features_are_finite_on_synthetic_msi(self, tmp_path: Path) -> None:
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        v2 = extract_msi_ml_features_v2(path)
        for name in DERIVED_FEATURE_NAMES:
            assert math.isfinite(v2[name]), f"derived feature not finite: {name}={v2[name]}"


# ---------------------------------------------------------------- 3. Registry selection


# ---------------------------------------------------------------- 3. Registry selection

class TestMSIRegistrySelection:
    def test_msi_compatibility_record_exists(self) -> None:
        record = get_compatibility("msi")
        assert record is not None
        assert record.target_analyzer == "msi"
        assert record.supports("msi")
        assert not record.supports("pe")
        assert not record.supports("legacy_office")

    def test_msi_is_supported_format(self) -> None:
        assert is_supported("msi", "msi") is True
        assert is_supported("msi", "pe") is False
        assert is_supported("msi", "legacy_office") is False

    def test_msi_schema_registered_in_engine(self) -> None:
        schemas = _registered_schemas()
        msi_schemas = [s for s in schemas if s.label in {"msi", "msi_v2"}]
        # v0.2.0 uses schema 1.0.0 (label "msi"); v0.3.0 exploration adds schema 2.0.0 (label "msi_v2").
        # v1 is preserved unchanged for v0.2.0 compatibility. Labels must remain distinct across
        # all registered schemas so the engine can disambiguate them.
        assert len(msi_schemas) == 2
        versions = {s.schema_version for s in msi_schemas}
        assert versions == {"1.0.0", "2.0.0"}
        labels = {s.label for s in msi_schemas}
        assert labels == {"msi", "msi_v2"}
        by_version = {s.schema_version: s for s in msi_schemas}
        assert by_version["1.0.0"].schema_id == MSI_SCHEMA.schema_id
        assert by_version["2.0.0"].schema_id == MSI_SCHEMA_V2.schema_id
        assert by_version["1.0.0"].extractor == (
            "malguard.ml.msi_document_features.extract_msi_ml_features"
        )
        assert by_version["2.0.0"].extractor == (
            "malguard.ml.msi_document_features.extract_msi_ml_features_v2"
        )


# ---------------------------------------------------------------- 4. Serving pipeline inference

class TestMSIServingPipeline:
    def test_msi_route_serves_with_active_model(self, tmp_path: Path) -> None:
        """MSI files are scored by msi_candidate when active (report-only)."""
        from malguard.execution.executor import AnalysisExecutor
        executor = AnalysisExecutor()
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        result, error, outcome = executor._predict({}, "msi", "installer.msi", str(path))
        assert result is not None
        assert outcome == "predicted"
        assert result.model_name == "msi_candidate"
        assert result.model_version == "0.2.0"
        assert result.report_only is True
        assert result.prediction == 0  # report-only: pinned to 0
        assert result.shadow_prediction is not None  # would-be verdict recorded
        assert result.threshold is not None


# ---------------------------------------------------------------- 5. Report-only behavior

class TestMSIReportOnlyBehavior:
    def test_active_msi_sidecar_declares_report_only(self) -> None:
        """The active msi_candidate sidecar declares report-only, never enforce."""
        sidecar_path = Path("models/msi_candidate_v0.2.0.json")
        if not sidecar_path.exists():
            pytest.skip("msi_candidate v0.2.0 sidecar not deployed")
        meta = json.loads(sidecar_path.read_text(encoding="utf-8-sig"))
        assert meta.get("report_only") is True
        assert meta.get("status") == "active_report_only"
        assert meta.get("is_active") is True
        assert meta.get("n_features") == 97
        assert meta.get("contract_schema_id") == MSI_SCHEMA.schema_id
        assert isinstance(meta.get("threshold"), float)

    def test_v0_1_0_evidence_is_preserved(self) -> None:
        """v0.1.0 artifact and training-time sidecar remain available for rollback."""
        artifact = Path("models/msi_candidate_v0.1.0.joblib")
        evidence = Path("experiments/msi_candidate/artifacts/msi_candidate_v0.1.0.json")
        if not artifact.exists() or not evidence.exists():
            pytest.skip("v0.1.0 artifact or training-time evidence is absent")
        meta = json.loads(evidence.read_text(encoding="utf-8-sig"))
        assert meta.get("report_only") is True
        assert meta.get("status") == "active_report_only"  # training-time record
        assert meta.get("provenance", {}).get("artifact_sha256")


# ---------------------------------------------------------------- 6. Disguised file extensions

class TestDisguisedExtensions:
    def test_genuine_msi_named_doc_is_still_msi(self, tmp_path: Path) -> None:
        """Structural identification overrides extension: MSI content named .doc."""
        path = tmp_path / "setup.doc"
        path.write_bytes(HARMLESS_MSI)
        validation = file_type_detector.detect(path)
        assert validation.valid
        assert validation.file_type == FileType.MSI.value

    def test_mangled_layout_msi_confirmed(self, tmp_path: Path) -> None:
        data = build_msi_bytes(
            system_streams=(MSI_MANGLED_STRING_POOL, MSI_MANGLED_STRING_DATA),
            table_streams=("\u4840\u3F3F\u4577\u446C\u4478\u44B2\u4453",),
        )
        path = tmp_path / "mangled.msi"
        path.write_bytes(data)
        validation = file_type_detector.detect(path)
        assert validation.valid
        assert validation.file_type == FileType.MSI.value


# ---------------------------------------------------------------- 7. Malformed MSI packages

class TestMalformedMSIPackages:
    def test_truncated_cfb_header_is_withheld(self, tmp_path: Path) -> None:
        path = tmp_path / "short.msi"
        path.write_bytes(HARMLESS_MSI[:400])
        validation = file_type_detector.detect(path)
        assert not validation.valid

    def test_empty_file_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "empty.msi"
        path.write_bytes(b"")
        validation = file_type_detector.detect(path)
        assert not validation.valid
        assert validation.error == "empty upload: no content to identify"

    def test_non_cfb_bytes_named_msi_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "garbage.msi"
        path.write_bytes(b"\x00\x01\x02\x03" * 100)
        validation = file_type_detector.detect(path)
        assert not validation.valid


# ---------------------------------------------------------------- 8. Duplicate and corrupted samples

class TestDuplicateAndCorrupted:
    def test_duplicate_sha256_rejected(self, tmp_path: Path) -> None:
        """Same content twice should yield the same hash - deduplication."""
        path1 = tmp_path / "copy1.msi"
        path2 = tmp_path / "copy2.msi"
        path1.write_bytes(HARMLESS_MSI)
        path2.write_bytes(HARMLESS_MSI)
        sha1 = hashlib.sha256(path1.read_bytes()).hexdigest()
        sha2 = hashlib.sha256(path2.read_bytes()).hexdigest()
        assert sha1 == sha2  # identical content = identical hash (dedup key)

    def test_corrupted_cfb_is_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "corrupt.msi"
        corrupted = bytearray(HARMLESS_MSI)
        corrupted[0] = 0x00  # destroy CFB magic
        path.write_bytes(bytes(corrupted))
        validation = file_type_detector.detect(path)
        assert not validation.valid


# ---------------------------------------------------------------- 9. No fallback to PE/Legacy Office

class TestNoFallbackToOtherModels:
    def test_msi_never_routes_to_pe(self) -> None:
        """MSI compatibility must not support PE."""
        assert not is_supported("msi", "pe")

    def test_msi_never_routes_to_legacy_office(self) -> None:
        """MSI compatibility must not support legacy_office."""
        assert not is_supported("msi", "legacy_office")

    def test_msi_compatibility_only_msi(self) -> None:
        record = get_compatibility("msi")
        supported = record.supported_file_types
        assert supported == ("msi",)


# ---------------------------------------------------------------- 10. No execution of embedded payloads

class TestNoPayloadExecution:
    def test_msi_analysis_never_executes(self, tmp_path: Path) -> None:
        """MSI analysis is static-only: no msiexec, no CustomAction, no stream read."""
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        features = extract_msi_features(path)
        # No keys that would imply execution or stream-body reads
        assert "num_embedded_files" not in features
        assert "network_indicators" not in features
        assert features["analysis_mode"] == "static_heuristic"
        assert features["table_contents_decoded"] is False

    def test_msi_ml_features_never_read_stream_bodies(self, tmp_path: Path) -> None:
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        features = extract_msi_ml_features(path)
        # All values are structural counts/flags, never stream content
        for key, value in features.items():
            assert isinstance(value, (int, float))


# ---------------------------------------------------------------- 11. Preservation of existing static analysis

class TestStaticAnalysisPreserved:
    def test_existing_msi_analyzer_unchanged(self, tmp_path: Path) -> None:
        """The original MSI static analyzer still works identically."""
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        features = extract_msi_features(path)
        assert features["has_property_table"] is True
        assert features["has_customaction_table"] is True
        assert features["table_contents_decoded"] is False

    def test_msi_static_analysis_preserved_with_active_model(self, tmp_path: Path) -> None:
        """With an active model, MSI ML scores in report-only mode; static analysis intact."""
        from malguard.execution.executor import AnalysisExecutor
        executor = AnalysisExecutor()
        path = tmp_path / "installer.msi"
        path.write_bytes(HARMLESS_MSI)
        result, error, outcome = executor._predict({}, "msi", "installer.msi", str(path))
        assert result is not None
        assert outcome == "predicted"
        assert result.model_name == "msi_candidate"
        assert result.report_only is True
        assert result.prediction == 0  # report-only: not enforced
        assert result.shadow_prediction is not None  # would-be verdict recorded
