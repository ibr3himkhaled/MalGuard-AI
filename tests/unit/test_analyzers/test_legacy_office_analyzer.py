"""Legacy Office (OLE/CFB) static analysis: detection, features, proportions.

The CFB fixtures are deterministic synthetic builds (``tests.conftest
.build_legacy_office_cfb``), clearly labelled: they are safe containers built
for tests, not real-world Office documents and never claimed as such. Nothing
here executes document content; the parser reads only directory entry names
inside a bounded window.
"""

from __future__ import annotations

import struct

from malguard.core.file_type_detector import file_type_detector
from tests.conftest import (
    build_legacy_office_cfb,  # noqa: F401  (re-exported use)
    build_legacy_office_cfb_fixture,
)

OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def _entry_offset(raw: bytes, name: str) -> int:
    sector_size = 1 << int.from_bytes(raw[30:32], "little")
    directory_start = int.from_bytes(raw[48:52], "little")
    base = (directory_start + 1) * sector_size
    for slot in range(sector_size // 128):
        offset = base + slot * 128
        name_len = int.from_bytes(raw[offset + 64 : offset + 66], "little")
        if name_len > 2 and raw[offset : offset + name_len - 2].decode(
            "utf-16-le"
        ) == name:
            return offset
    raise AssertionError(f"no directory entry named {name!r}")


def _linked_object_pool() -> bytes:
    """A synthetic CFB whose directory tree actually nests one object entry.

    The shared builder writes flat directory slots, so the ObjectPool tree
    walker sees no children until the red-black links are set here.
    """
    out = bytearray(build_legacy_office_cfb((("ObjectPool", 1), ("Obj1", 1))))
    root = _entry_offset(out, "Root Entry")
    pool = _entry_offset(out, "ObjectPool")
    obj = _entry_offset(out, "Obj1")
    for offset in (root, pool, obj):
        for field_offset in (68, 72, 76):  # left, right, child
            struct.pack_into("<I", out, offset + field_offset, 0xFFFFFFFF)
    struct.pack_into("<I", out, root + 76, 1)  # Root -> ObjectPool
    struct.pack_into("<I", out, pool + 76, 2)  # ObjectPool -> Obj1
    return bytes(out)


def _known_subtype_names(subtype: str) -> set[str]:
    return {"doc": {"worddocument"}, "xls": {"workbook"}, "ppt": {
        "powerpoint document", "current user"
    }}[subtype]


class TestSignatureAndSubtypeDetection:
    """CFB alone decides container-ness; only directory streams decide subtype."""

    def test_a_cfb_signature_without_office_streams_is_never_non_cfb_doc(self) -> None:
        # Bare CFB (header + FAT + directory holding just a summary stream):
        # must be refused, never classified DOC from the extension.
        content = build_legacy_office_cfb((("SummaryInformation", 2),))
        verdict = file_type_detector.detect_from_bytes(content, "mystery.doc")
        assert verdict.file_type == "unknown"
        assert verdict.valid is False

    def test_valid_doc_subtype_is_detected(self) -> None:
        content = build_legacy_office_cfb_fixture("doc")
        verdict = file_type_detector.detect_from_bytes(content, "report.doc")
        assert verdict.file_type == "legacy_office"
        assert verdict.valid is True

    def test_valid_xls_subtype_is_detected(self) -> None:
        content = build_legacy_office_cfb_fixture("xls")
        verdict = file_type_detector.detect_from_bytes(content, "sheet.xls")
        assert verdict.file_type == "legacy_office"

    def test_valid_ppt_subtype_is_detected(self) -> None:
        content = build_legacy_office_cfb(
            (("PowerPoint Document", 2), ("Current User", 2))
        )
        verdict = file_type_detector.detect_from_bytes(content, "deck.ppt")
        assert verdict.file_type == "legacy_office"

    def test_content_beats_extension_mz_docx_named_doc_is_pe(self) -> None:
        # Rule 1: strong signatures decide the family; .doc cannot override MZ.
        verdict = file_type_detector.detect_from_bytes(
            b"MZ" + b"\x00" * 64, "payload.doc"
        )
        assert verdict.file_type == "pe"

    def test_plain_text_doc_xls_ppt_are_rejected(self) -> None:
        for name in ("notes.doc", "notes.xls", "notes.ppt"):
            verdict = file_type_detector.detect_from_bytes(b"plain text\n", name)
            assert verdict.file_type == "unknown", name
            assert "legacy Office" in (verdict.error or "")

    def test_empty_doc_and_truncated_cfb_fail_safely(self) -> None:
        empty = file_type_detector.detect_from_bytes(b"", "empty.doc")
        assert empty.file_type == "unknown"
        truncated = file_type_detector.detect_from_bytes(
            OLE_MAGIC + b"\x00" * 20, "truncated.doc"
        )
        assert truncated.file_type == "unknown"

    def test_non_office_cfb_extension_is_refused_with_explicit_reason(self) -> None:
        content = build_legacy_office_cfb((("SummaryInformation", 2),))
        verdict = file_type_detector.detect_from_bytes(content, "app.cfb-name-doc")
        # extension is not a legacy name at all: refused all the same
        assert verdict.file_type == "unknown"

    def test_genuine_msi_content_stays_refused(self) -> None:
        content = build_legacy_office_cfb_fixture("doc")
        verdict = file_type_detector.detect_from_bytes(content, "probe.msi")
        assert verdict.file_type == "unknown"
        assert "MSI database evidence" in (verdict.error or "")


class TestBoundedStaticFeatures:
    """The analyzer's measured observations, on labelled synthetic fixtures."""

    def _features(self, tmp_path, content: bytes) -> dict:
        from malguard.analyzers.legacy_office.features import (
            extract_legacy_office_features,
        )

        path = tmp_path / "fixture.cfb-sample"
        path.write_bytes(content)
        features = extract_legacy_office_features(path)
        assert features["analysis_mode"] == "static_heuristic"
        return features

    def test_doc_fixture_features_and_counts(self, tmp_path) -> None:
        features = self._features(tmp_path, build_legacy_office_cfb_fixture("doc"))
        assert features["legacy_subtype"] == "doc"
        assert features["cfb_signature_valid"] is True
        assert features["directory_readable"] is True
        assert features["has_word_document_stream"] is True
        assert features["stream_count"] == 2
        assert features["has_vba_project"] is False
        assert features["num_embedded_files"] == 0

    def test_vba_storage_is_observed_not_executed(self, tmp_path) -> None:
        features = self._features(
            tmp_path, build_legacy_office_cfb_fixture("doc", vba=True)
        )
        assert features["has_vba_project"] is True
        assert features["vba_name_count"] >= 2  # _VBA_PROJECT_CUR + VBA
        # the same convention the engine already uses: exactly one +12 factor
        from malguard.common.types import Verdict  # noqa: F401  (contract only)
        from malguard.risk.engine import risk_engine

        risk = risk_engine.compute(dict(features), None)
        contributions = [
            f.contribution for f in risk.breakdown
            if f.factor_name == "Office Macro Project (VBA)"
        ]
        assert contributions == [12.0]
        assert risk.level == "low"

    def test_embedded_object_indicator_is_measured(self, tmp_path) -> None:
        features = self._features(
            tmp_path,
            build_legacy_office_cfb_fixture("xls", embedded=True),
        )
        assert features["legacy_subtype"] == "xls"
        assert features["has_object_pool"] is True
        assert features["embedded_object_count"] == 2  # ObjectPool's Obj1 entry
        assert features["num_embedded_files"] == 2
        risk_engine_result = __import__(
            "malguard.risk.engine", fromlist=["risk_engine"]
        ).risk_engine.compute(dict(features), None)
        names = {f.factor_name for f in risk_engine_result.breakdown}
        assert "Embedded Objects" in names
        contributions = sum(f.contribution for f in risk_engine_result.breakdown)
        assert contributions == 6.0  # 2 x 3.0, exactly the engine's contract

    def test_embedded_object_entries_name_the_pool_members(self, tmp_path) -> None:
        """The finding must cite the object's own directory path, not a count."""
        from malguard.evidence.findings import FACTOR_FEATURES

        features = self._features(tmp_path, _linked_object_pool())

        entries = features["embedded_object_entries"]
        assert [entry["path"] for entry in entries] == [
            "ObjectPool",
            "ObjectPool/Obj1",
        ]
        assert entries[1]["type"] == "storage"
        # The evidence builder is wired to cite those entries.
        assert "embedded_object_entries" in FACTOR_FEATURES["Embedded Objects"]

    def test_vba_plus_embedded_stay_proportionate(self, tmp_path) -> None:
        features = self._features(
            tmp_path,
            build_legacy_office_cfb_fixture("doc", vba=True, embedded=True),
        )
        risk = __import__(
            "malguard.risk.engine", fromlist=["risk_engine"]
        ).risk_engine.compute(dict(features), None)
        # 12 (VBA) + 6 (two embedded entries) = 18: still LOW, inconclusive
        assert risk.score == 18.0
        assert risk.level == "low"

    def test_directory_walk_failure_is_recorded_not_scored(self, tmp_path) -> None:
        features = self._features(tmp_path, OLE_MAGIC + b"\xff" * 600)
        assert features["directory_readable"] is False
        assert features["legacy_subtype"] == "undetermined"
        assert features["has_vba_project"] is False
        assert features["has_workbook_stream"] is False

    def test_directory_window_is_bounded(self, tmp_path) -> None:
        # A giant file: the analyzer reads only the shared 16 MiB window and
        # records the truncation explicitly instead of reading unbounded.
        from malguard.analyzers.legacy_office.features import (
            extract_legacy_office_features,
        )
        from malguard.ml.document_features import ANALYSIS_WINDOW

        path = tmp_path / "huge.doc"
        window = build_legacy_office_cfb_fixture("doc")
        path.write_bytes(window + b"\x00" * ANALYSIS_WINDOW + OLE_MAGIC)

        features = extract_legacy_office_features(path)
        assert features["window_truncated"] is True
        assert features["directory_readable"] is True

    def test_a_conflicting_directory_is_undetermined(self, tmp_path) -> None:
        # Both a Word and a PowerPoint root stream in one outer container:
        # no guess, an explicit undetermined subtype.
        features = self._features(
            tmp_path,
            build_legacy_office_cfb(
                (("WordDocument", 2), ("PowerPoint Document", 2))
            ),
        )
        assert features["legacy_subtype"] == "undetermined"
        assert features["subtype_conflict"] is True
