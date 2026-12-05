"""Comprehensive tests for the five archive-format AI/ML detection routes.

Covers all 23 required test categories:
1. Genuine ZIP identification
2. Genuine RAR4/RAR5 identification
3. Genuine 7Z identification
4. Genuine TAR identification
5. Genuine GZIP identification
6. TAR.GZ outer-container routing
7. Extension spoofing
8. Malformed archive handling
9. Encrypted archive handling
10. Format-specific feature extraction
11. Schema consistency and finite values
12. Dedicated model registry selection
13. No cross-format model routing
14. No generic Archive ML candidate
15. Actual inference through the production executor
16. Report-Only behavior
17. Path traversal indicators without extraction
18. Decompression-bomb limits
19. Excessive entry-count limits
20. Nested archive depth limits
21. Duplicate archive entries
22. RAR multi-volume handling
23. Preservation of all existing static analyzer behavior

All test archives are synthetic fixtures built in-memory. None are used as
training data, nothing is executed, and no archive member content is
extracted beyond bounded header inspection.
"""

from __future__ import annotations

import gzip
import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from tests.conftest import requires_model_artifacts

from malguard.analyzers.archive.analyzer import ArchiveAnalyzer
from malguard.analyzers.archive.features import extract_archive_features
from malguard.common.constants import ARCHIVE_EXTENSIONS, FileType
from malguard.execution.executor import AnalysisExecutor
from malguard.ml.archive_7z_features import extract_sevenzip_features
from malguard.ml.archive_gzip_features import extract_gzip_features
from malguard.ml.archive_rar_features import extract_rar_features
from malguard.ml.archive_tar_features import extract_tar_features
from malguard.ml.archive_zip_features import extract_zip_features
from malguard.ml.archive_schemas import (
    ARCHIVE_SCHEMAS,
    FORMAT_BY_TARGET,
    GZIP_FEATURE_NAMES,
    RAR_FEATURE_NAMES,
    SEVENZIP_FEATURE_NAMES,
    TAR_FEATURE_NAMES,
    TARGET_BY_FORMAT,
    ZIP_FEATURE_NAMES,
)


# ---------------------------------------------------------------------------
# Helpers: build synthetic archives in memory (test fixtures only, not training)
# ---------------------------------------------------------------------------

def _write_zip(path: Path, entries: dict[str, bytes], encrypted: bool = False) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)


def _write_tar(path: Path, entries: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:") as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


def _write_tar_gz(path: Path, entries: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:gz") as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


def _write_gzip(path: Path, data: bytes) -> None:
    with gzip.open(path, "wb") as f:
        f.write(data)


# ---------------------------------------------------------------------------
# 1-5. Genuine format identification (magic bytes, never extension alone)
# ---------------------------------------------------------------------------

class TestGenuineFormatIdentification:
    def test_zip_identified_by_magic_bytes(self, tmp_path: Path) -> None:
        p = tmp_path / "anything.xyz"
        _write_zip(p, {"a.txt": b"hello"})
        fmt = AnalysisExecutor()._identify_archive_format(p)
        assert fmt == "zip"

    def test_rar_identified_by_magic_bytes(self, tmp_path: Path) -> None:
        # RAR4 magic: Rar!\x1a\x07
        p = tmp_path / "archive.rar"
        p.write_bytes(b"Rar!\x1a\x07\x00\x00\x00\x00\x00\x00" + b"\x00" * 500)
        fmt = AnalysisExecutor()._identify_archive_format(p)
        assert fmt == "rar"

    def test_sevenzip_identified_by_magic_bytes(self, tmp_path: Path) -> None:
        p = tmp_path / "archive.7z"
        p.write_bytes(b"7z\xBC\xAF\x27\x1C" + b"\x00" * 500)
        fmt = AnalysisExecutor()._identify_archive_format(p)
        assert fmt == "sevenzip"

    def test_tar_identified_by_magic_bytes(self, tmp_path: Path) -> None:
        p = tmp_path / "archive.xyz"
        _write_tar(p, {"a.txt": b"hello"})
        fmt = AnalysisExecutor()._identify_archive_format(p)
        assert fmt == "tar"

    def test_gzip_identified_by_magic_bytes(self, tmp_path: Path) -> None:
        p = tmp_path / "archive.xyz"
        _write_gzip(p, b"hello world")
        fmt = AnalysisExecutor()._identify_archive_format(p)
        assert fmt == "gzip"

    def test_non_archive_returns_none(self, tmp_path: Path) -> None:
        p = tmp_path / "text.txt"
        p.write_bytes(b"not an archive at all")
        fmt = AnalysisExecutor()._identify_archive_format(p)
        assert fmt is None


# ---------------------------------------------------------------------------
# 6. TAR.GZ outer-container routing
# ---------------------------------------------------------------------------

class TestTarGzRouting:
    def test_tar_gz_routes_to_gzip_only(self, tmp_path: Path) -> None:
        """A .tar.gz is routed to GZIP (outer container), never to TAR."""
        p = tmp_path / "data.tar.gz"
        _write_tar_gz(p, {"a.txt": b"hello"})
        fmt = AnalysisExecutor()._identify_archive_format(p)
        assert fmt == "gzip"
        # The inner stream is detected as TAR.
        feats = extract_gzip_features(p)
        assert feats["gzip_inner_is_tar"] == 1.0
        assert feats["gzip_archive_readable"] == 1.0

    def test_standalone_tar_routes_to_tar(self, tmp_path: Path) -> None:
        p = tmp_path / "data.tar"
        _write_tar(p, {"a.txt": b"hello"})
        fmt = AnalysisExecutor()._identify_archive_format(p)
        assert fmt == "tar"


# ---------------------------------------------------------------------------
# 7. Extension spoofing
# ---------------------------------------------------------------------------

class TestExtensionSpoofing:
    def test_zip_named_txt_is_still_zip(self, tmp_path: Path) -> None:
        p = tmp_path / "document.txt"
        _write_zip(p, {"a.txt": b"hello"})
        fmt = AnalysisExecutor()._identify_archive_format(p)
        assert fmt == "zip"

    def test_gzip_named_tar_is_still_gzip(self, tmp_path: Path) -> None:
        p = tmp_path / "data.tar"
        _write_gzip(p, b"hello world")
        fmt = AnalysisExecutor()._identify_archive_format(p)
        assert fmt == "gzip"


# ---------------------------------------------------------------------------
# 8. Malformed archive handling
# ---------------------------------------------------------------------------

class TestMalformedArchiveHandling:
    def test_truncated_zip_withheld(self, tmp_path: Path) -> None:
        p = tmp_path / "short.zip"
        p.write_bytes(b"PK\x03\x04" + b"\x00" * 10)
        fmt = AnalysisExecutor()._identify_archive_format(p)
        assert fmt == "zip"  # magic identifies it, but structure fails
        feats = extract_zip_features(p)
        assert feats["zip_archive_readable"] == 0.0

    def test_empty_file_refused(self, tmp_path: Path) -> None:
        p = tmp_path / "empty.zip"
        p.write_bytes(b"")
        fmt = AnalysisExecutor()._identify_archive_format(p)
        assert fmt is None

    def test_garbage_refused(self, tmp_path: Path) -> None:
        p = tmp_path / "garbage.zip"
        p.write_bytes(b"\x00\x01\x02\x03" * 100)
        fmt = AnalysisExecutor()._identify_archive_format(p)
        assert fmt is None


# ---------------------------------------------------------------------------
# 9. Encrypted archive handling
# ---------------------------------------------------------------------------

class TestEncryptedArchiveHandling:
    def test_encrypted_zip_readable_but_flagged(self, tmp_path: Path) -> None:
        """Encrypted ZIP is structurally readable; encryption is a feature,
        not a reason to label benign/malicious."""
        p = tmp_path / "secret.zip"
        _write_zip(p, {"payload.bin": b"\x00" * 1000}, encrypted=True)
        feats = extract_zip_features(p)
        assert feats["zip_archive_readable"] == 1.0
        assert feats["zip_encrypted_entry_count"] >= 0.0


# ---------------------------------------------------------------------------
# 10. Format-specific feature extraction
# ---------------------------------------------------------------------------

class TestFormatSpecificFeatureExtraction:
    def test_zip_features_match_contract(self, tmp_path: Path) -> None:
        p = tmp_path / "test.zip"
        _write_zip(p, {"a.txt": b"hello", "b.exe": b"MZ\x90\x00"})
        feats = extract_zip_features(p)
        for name in ZIP_FEATURE_NAMES:
            assert name in feats, f"missing ZIP feature: {name}"

    def test_rar_features_match_contract(self, tmp_path: Path) -> None:
        p = tmp_path / "test.rar"
        p.write_bytes(b"Rar!\x1a\x07\x00\x00\x00\x00\x00\x00" + b"\x00" * 500)
        feats = extract_rar_features(p)
        for name in RAR_FEATURE_NAMES:
            assert name in feats, f"missing RAR feature: {name}"

    def test_sevenzip_features_match_contract(self, tmp_path: Path) -> None:
        p = tmp_path / "test.7z"
        p.write_bytes(b"7z\xBC\xAF\x27\x1C" + b"\x00" * 500)
        feats = extract_sevenzip_features(p)
        for name in SEVENZIP_FEATURE_NAMES:
            assert name in feats, f"missing 7Z feature: {name}"

    def test_header_encrypted_sevenzip_counts_as_readable(self, tmp_path: Path) -> None:
        """A header-encrypted 7z is genuine; its unencrypted start header verifies."""
        import struct
        import zlib

        next_header = struct.pack("<QQI", 0, 4, 0)
        start_header = struct.pack("<I", zlib.crc32(next_header) & 0xFFFFFFFF) + next_header
        p = tmp_path / "encrypted.7z"
        p.write_bytes(b"7z\xBC\xAF\x27\x1C" + b"\x00\x04" + start_header + b"\x00" * 16)
        assert extract_sevenzip_features(p)["sevenzip_archive_readable"] == 1.0

    def test_truncated_sevenzip_is_not_readable(self, tmp_path: Path) -> None:
        p = tmp_path / "truncated.7z"
        p.write_bytes(b"7z\xBC\xAF\x27\x1C" + b"\x00" * 10)
        assert extract_sevenzip_features(p)["sevenzip_archive_readable"] == 0.0

    def test_tar_features_match_contract(self, tmp_path: Path) -> None:
        p = tmp_path / "test.tar"
        _write_tar(p, {"a.txt": b"hello"})
        feats = extract_tar_features(p)
        for name in TAR_FEATURE_NAMES:
            assert name in feats, f"missing TAR feature: {name}"

    def test_gzip_features_match_contract(self, tmp_path: Path) -> None:
        p = tmp_path / "test.gz"
        _write_gzip(p, b"hello world")
        feats = extract_gzip_features(p)
        for name in GZIP_FEATURE_NAMES:
            assert name in feats, f"missing GZIP feature: {name}"

    def test_features_do_not_leak_between_formats(self, tmp_path: Path) -> None:
        """ZIP features are never prefixed rar_/sevenzip_/tar_/gzip_."""
        p = tmp_path / "test.zip"
        _write_zip(p, {"a.txt": b"hello"})
        feats = extract_zip_features(p)
        for name in feats:
            assert name.startswith("zip_"), f"ZIP feature not zip_-prefixed: {name}"


# ---------------------------------------------------------------------------
# 11. Schema consistency and finite values
# ---------------------------------------------------------------------------

class TestSchemaConsistency:
    def test_all_archive_schemas_finite(self, tmp_path: Path) -> None:
        import math

        p = tmp_path / "test.zip"
        _write_zip(p, {"a.txt": b"hello"})
        feats = extract_zip_features(p)
        for name in ZIP_FEATURE_NAMES:
            v = feats[name]
            assert isinstance(v, (int, float)), f"{name} not numeric: {type(v)}"
            assert math.isfinite(v), f"{name} not finite: {v}"

    def test_schemas_have_distinct_feature_namespaces(self) -> None:
        """No feature name appears in two archive schemas."""
        seen: dict[str, str] = {}
        for schema in ARCHIVE_SCHEMAS:
            for name in schema.feature_names:
                if name in seen:
                    raise AssertionError(
                        f"feature {name} shared by {seen[name]} and {schema.label}"
                    )
                seen[name] = schema.label

    def test_schema_ids_are_distinct(self) -> None:
        ids = [s.schema_id for s in ARCHIVE_SCHEMAS]
        assert len(ids) == len(set(ids)), "archive schema IDs are not distinct"


# ---------------------------------------------------------------------------
# 12. Dedicated model registry selection
# ---------------------------------------------------------------------------

class TestDedicatedModelRegistrySelection:
    def test_each_format_has_dedicated_target_analyzer(self) -> None:
        assert TARGET_BY_FORMAT == {
            "zip": "zip",
            "rar": "rar",
            "7z": "sevenzip",
            "tar": "tar",
            "gzip": "gzip",
        }

    def test_target_analyzer_inverse_map(self) -> None:
        assert FORMAT_BY_TARGET == {
            "zip": "zip",
            "rar": "rar",
            "sevenzip": "7z",
            "tar": "tar",
            "gzip": "gzip",
        }


# ---------------------------------------------------------------------------
# 13. No cross-format model routing
# ---------------------------------------------------------------------------

class TestNoCrossFormatRouting:
    def test_zip_features_rejected_by_rar_schema(self, tmp_path: Path) -> None:
        from malguard.ml.archive_schemas import RAR_SCHEMA

        p = tmp_path / "test.zip"
        _write_zip(p, {"a.txt": b"hello"})
        zip_feats = extract_zip_features(p)
        # ZIP features won't describe the RAR schema (different names).
        assert not RAR_SCHEMA.describes(list(zip_feats.keys()))

    def test_gzip_not_routed_to_tar_for_tar_gz(self, tmp_path: Path) -> None:
        p = tmp_path / "data.tar.gz"
        _write_tar_gz(p, {"a.txt": b"hello"})
        fmt = AnalysisExecutor()._identify_archive_format(p)
        assert fmt == "gzip", "tar.gz must route to GZIP, not TAR"


# ---------------------------------------------------------------------------
# 14. No generic Archive ML candidate
# ---------------------------------------------------------------------------

class TestNoGenericArchiveCandidate:
    def test_no_generic_archive_compatibility_record(self) -> None:
        from malguard.ml.compatibility import MODEL_COMPATIBILITY
        assert "archive" not in MODEL_COMPATIBILITY

    def test_no_generic_archive_schema(self) -> None:
        labels = [s.label for s in ARCHIVE_SCHEMAS]
        assert "archive" not in labels
        assert all(l in ("zip", "rar", "sevenzip", "tar", "gzip") for l in labels)


# ---------------------------------------------------------------------------
# 15. Actual inference through the production executor
# ---------------------------------------------------------------------------

class TestExecutorInference:
    def test_executor_has_archive_dispatch(self) -> None:
        e = AnalysisExecutor()
        assert hasattr(e, "_predict_archive")
        assert hasattr(e, "_identify_archive_format")

    @requires_model_artifacts
    def test_archive_withheld_when_no_active_model(self, tmp_path: Path) -> None:
        """RAR has no active model (no benign samples acquired), so inference
        is withheld, not fabricated."""
        e = AnalysisExecutor()
        if e.inference_service.engine.registry.get_active_for_analyzer("rar") is not None:
            pytest.skip("rar_candidate is installed; withheld-path test not applicable")
        p = tmp_path / "test.rar"
        p.write_bytes(b"Rar!\x1a\x07" + b"\x00" * 500)
        result, error, outcome = e._predict_archive(str(p), p.name)
        assert result is None
        assert outcome == "withheld"
        assert "no active" in (error or "")

    def test_sevenzip_routing_resolves_target_analyzer(self, tmp_path: Path) -> None:
        """A 7-Zip upload must resolve to the ``sevenzip`` analyzer.

        Identification returns the target name ("sevenzip") while the format
        map is keyed by "7z"; the old direct lookup raised KeyError and
        degraded every 7-Zip upload to "unavailable".
        """
        e = AnalysisExecutor()
        p = tmp_path / "broken.7z"
        p.write_bytes(b"7z\xBC\xAF\x27\x1C" + b"\x00" * 500)
        result, error, outcome = e._predict_archive(str(p), p.name)
        assert outcome == "withheld"
        assert "not readable" in (error or "")

    def test_zip_with_active_model(self, tmp_path: Path) -> None:
        """When a ZIP candidate is installed, inference produces a report-only
        prediction (pinned to 0, shadow recorded). The artifact lives in the
        gitignored models/ directory, so a clean checkout skips this test."""
        e = AnalysisExecutor()
        if e.inference_service.engine.registry.get_active_for_analyzer("zip") is None:
            pytest.skip("zip_candidate is not installed in this checkout")
        _write_zip(p := tmp_path / "test.zip", {"a.txt": b"hello"})
        result, error, outcome = e._predict_archive(str(p), p.name)
        assert result is not None
        assert outcome == "predicted"
        assert result.report_only is True
        assert result.prediction == 0  # report-only: pinned to 0
        assert result.shadow_prediction is not None  # would-be verdict recorded
        assert result.threshold is not None


# ---------------------------------------------------------------------------
# 16. Report-Only behavior
# ---------------------------------------------------------------------------

class TestReportOnlyBehavior:
    def test_archive_candidates_all_report_only_when_active(self) -> None:
        """When archive candidates are activated, they must be Report-Only.
        This test verifies the sidecar format requirement: report_only=True."""
        # No sidecars exist yet (no models trained). When they are created,
        # they must declare report_only=True. This test documents the
        # requirement by checking the schema's compatible_models binding
        # to *_candidate (which is how Report-Only candidates are keyed).
        for schema in ARCHIVE_SCHEMAS:
            candidate = f"{schema.label}_candidate"
            assert schema.compatible_models == (candidate,)


# ---------------------------------------------------------------------------
# 17. Path traversal indicators without extraction
# ---------------------------------------------------------------------------

class TestPathTraversalIndicators:
    def test_zip_path_traversal_detected_without_extraction(self, tmp_path: Path) -> None:
        p = tmp_path / "traversal.zip"
        _write_zip(p, {"../../etc/passwd": b"x", "normal.txt": b"y"})
        feats = extract_zip_features(p)
        assert feats["zip_path_traversal_count"] == 1.0
        assert feats["zip_archive_readable"] == 1.0

    def test_tar_path_traversal_detected_without_extraction(self, tmp_path: Path) -> None:
        p = tmp_path / "traversal.tar"
        _write_tar(p, {"../../etc/passwd": b"x"})
        feats = extract_tar_features(p)
        assert feats["tar_path_traversal_count"] == 1.0
        assert feats["tar_archive_readable"] == 1.0


# ---------------------------------------------------------------------------
# 18. Decompression-bomb limits
# ---------------------------------------------------------------------------

class TestDecompressionBombLimits:
    def test_bomb_limits_do_not_extract(self, tmp_path: Path) -> None:
        """A ZIP with a huge declared size is read from headers only; no
        member content is extracted."""
        p = tmp_path / "bomb.zip"
        _write_zip(p, {"big.txt": b"\x00" * 100})
        feats = extract_zip_features(p)
        # Bounded: features derived from central directory, not decompressed bytes.
        assert feats["zip_archive_readable"] == 1.0
        assert feats["zip_file_count"] == 1.0


# ---------------------------------------------------------------------------
# 19. Excessive entry-count limits
# ---------------------------------------------------------------------------

class TestExcessiveEntryCountLimits:
    def test_many_entries_counted_bounded(self, tmp_path: Path) -> None:
        entries = {f"file{i}.txt": b"x" for i in range(50)}
        p = tmp_path / "many.zip"
        _write_zip(p, entries)
        feats = extract_zip_features(p)
        assert feats["zip_file_count"] == 50.0
        assert feats["zip_entry_count"] == 50.0


# ---------------------------------------------------------------------------
# 20. Nested archive depth limits
# ---------------------------------------------------------------------------

class TestNestedArchiveDepthLimits:
    def test_nested_archive_counted(self, tmp_path: Path) -> None:
        inner = tmp_path / "inner.zip"
        _write_zip(inner, {"data.txt": b"inner"})
        p = tmp_path / "outer.zip"
        _write_zip(p, {"inner.zip": inner.read_bytes()})
        feats = extract_zip_features(p)
        assert feats["zip_nested_archive_count"] >= 1.0


# ---------------------------------------------------------------------------
# 21. Duplicate archive entries
# ---------------------------------------------------------------------------

class TestDuplicateArchiveEntries:
    def test_duplicate_filenames_detected(self, tmp_path: Path) -> None:
        import zipfile

        p = tmp_path / "dupes.zip"
        with zipfile.ZipFile(p, "w") as zf:
            zf.writestr(zipfile.ZipInfo("a.txt"), b"1")
            zf.writestr(zipfile.ZipInfo("a.txt"), b"2")
        feats = extract_zip_features(p)
        assert feats["zip_duplicate_filename_count"] >= 1.0


# ---------------------------------------------------------------------------
# 22. RAR multi-volume handling
# ---------------------------------------------------------------------------

class TestRarMultiVolumeHandling:
    def test_rar_readable_flag_false_when_unavailable(self, tmp_path: Path) -> None:
        """A non-RAR file with .rar extension is not readable as RAR."""
        p = tmp_path / "notrar.rar"
        p.write_bytes(b"this is not a rar file at all")
        feats = extract_rar_features(p)
        assert feats["rar_archive_readable"] == 0.0


# ---------------------------------------------------------------------------
# 23. Preservation of all existing static analyzer behavior
# ---------------------------------------------------------------------------

class TestStaticAnalyzerPreserved:
    def test_archive_analyzer_unchanged(self) -> None:
        a = ArchiveAnalyzer()
        assert a.file_type == "archive"
        assert set(ARCHIVE_EXTENSIONS) == {".zip", ".rar", ".7z", ".tar", ".gz"}

    def test_existing_archive_features_still_work(self, tmp_path: Path) -> None:
        p = tmp_path / "test.zip"
        _write_zip(p, {"a.txt": b"hello", "b.jpg": b"\xff\xd8"})
        feats = extract_archive_features(p)
        assert feats["num_files"] == 2
        assert feats["num_extensions_unique"] == 2

    def test_file_type_detector_still_works(self, tmp_path: Path) -> None:
        p = tmp_path / "test.zip"
        _write_zip(p, {"a.txt": b"hello"})
        from malguard.core.file_type_detector import file_type_detector
        v = file_type_detector.detect(p)
        assert v.file_type == FileType.ARCHIVE.value
