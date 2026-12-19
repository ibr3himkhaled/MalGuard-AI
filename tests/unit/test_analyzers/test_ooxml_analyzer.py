"""Static analysis of Office Open XML packages: the bounded capability contract.

The fixtures are synthetic ZIP packages built in memory and written to
``tmp_path``; no real document is used and nothing in a fixture is ever
"opened" by Office code. The analyzer remains static and the application may
route confirmed subtypes to separate report-only ML candidates; neither path
turns a model prediction into an enforced verdict.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from malguard.analyzers.ooxml.features import extract_ooxml_features
from malguard.common.constants import OOXML_EXTENSIONS
from malguard.core.analyzer_router import analyzer_router
from malguard.core.file_type_detector import file_type_detector
from malguard.ml.compatibility import MODEL_COMPATIBILITY

CT = "[Content_Types].xml"
RELS_NS = 'xmlns="http://schemas.openxmlformats.org/package/2006/relationships"'


def build_package(entries: dict[str, bytes | str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def write(tmp_path: Path, name: str, data: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


DOCX_CT = (
    f'<Types {RELS_NS}><Override PartName="/word/document.xml" ContentType='
    '"application/vnd.openxmlformats-officedocument.wordprocessingml.document"/></Types>'
)
DOCM_CT = (
    f'<Types {RELS_NS}><Override PartName="/word/document.xml" ContentType='
    '"application/vnd.ms-word.document.macroEnabled.12"/></Types>'
)
XLSX_CT = (
    f'<Types {RELS_NS}><Override PartName="/xl/workbook.xml" ContentType='
    '"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"/></Types>'
)
XLSM_CT = (
    f'<Types {RELS_NS}><Override PartName="/xl/workbook.xml" ContentType='
    '"application/vnd.ms-excel.sheet.macroEnabled.12"/></Types>'
)
PPTX_CT = (
    f'<Types {RELS_NS}><Override PartName="/ppt/presentation.xml" ContentType='
    '"application/vnd.openxmlformats-officedocument.presentationml.presentation"/></Types>'
)
PPTM_CT = (
    f'<Types {RELS_NS}><Override PartName="/ppt/presentation.xml" ContentType='
    '"application/vnd.ms-powerpoint.presentation.macroEnabled.12"/></Types>'
)

RELS_CLEAN = (
    f'<?xml version="1.0"?><Relationships {RELS_NS}>'
    '<Relationship Id="rId1" Type="x/doc" Target="word/document.xml"/>'
    "</Relationships>"
)
RELS_EXTERNAL = (
    f'<?xml version="1.0"?><Relationships {RELS_NS}>'
    '<Relationship Id="rId1" Type="x/doc" Target="word/document.xml"/>'
    '<Relationship Id="rId2" Type="x/hyper" Target="https://a.example/x" TargetMode="External"/>'
    '<Relationship Id="rId3" Type="x/hyper" Target="https://b.example/y" TargetMode="External"/>'
    "</Relationships>"
)

VALID_DOCX = {
    CT: DOCX_CT,
    "_rels/.rels": RELS_CLEAN,
    "word/document.xml": "<w:document/>",
    "word/styles.xml": "<w:styles/>",
}
VALID_XLSX = {CT: XLSX_CT, "xl/workbook.xml": "<workbook/>"}
VALID_PPTX = {CT: PPTX_CT, "ppt/presentation.xml": "<presentation/>"}
MACRO_DOCM = {
    CT: DOCM_CT,
    "_rels/.rels": RELS_EXTERNAL,
    "word/document.xml": "<w:document/>",
    "word/vbaProject.bin": b"VBA project image (data, never executed)",
    "word/embeddings/oleObject1.bin": b"\xd0\xcf\x11\xe0 embedded OLE (data)",
    "word/activeX/activeX1.bin": b"ActiveX part (data)",
}
MACRO_XLSM = {CT: XLSM_CT, "xl/workbook.xml": "<w/>", "xl/vbaProject.bin": b"x"}
MACRO_PPTM = {CT: PPTM_CT, "ppt/presentation.xml": "<p/>", "ppt/vbaProject.bin": b"p"}


class TestIdentification:
    """Structural identification: content decides, extensions cannot override."""

    def test_valid_docx_identified(self, tmp_path: Path) -> None:
        validation = file_type_detector.detect_from_bytes(build_package(VALID_DOCX), "paper.docx")
        assert validation.file_type == "ooxml"
        assert validation.valid
        assert validation.mime_type == (
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        )

    def test_valid_xlsx_identified(self, tmp_path: Path) -> None:
        validation = file_type_detector.detect_from_bytes(build_package(VALID_XLSX), "book.xlsx")
        assert validation.file_type == "ooxml"
        assert validation.mime_type == (
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        )

    def test_valid_pptx_identified(self, tmp_path: Path) -> None:
        validation = file_type_detector.detect_from_bytes(build_package(VALID_PPTX), "deck.pptx")
        assert validation.file_type == "ooxml"

    def test_macro_enabled_families_detected(self, tmp_path: Path) -> None:
        for name, entries in (
            ("a.docm", MACRO_DOCM),
            ("b.xlsm", MACRO_XLSM),
            ("c.pptm", MACRO_PPTM),
        ):
            path = write(tmp_path, name, build_package(entries))
            features = extract_ooxml_features(path)
            assert features["ooxml_subtype"] == name.split(".")[1]
            assert features["has_vba_project"] is True
            assert features["macro_part_count"] >= 1

    def test_generic_zip_renamed_docx_is_not_office(self) -> None:
        data = build_package({"a.txt": "not an office package", "b/x.dtd": "<!ELEMENT>"})
        validation = file_type_detector.detect_from_bytes(data, "renamed.docx")
        assert validation.file_type == "archive"
        assert analyzer_router.get_analyzer("archive") is not None

    def test_office_content_under_zip_extension_stays_an_archive(self) -> None:
        """DOCX renamed .zip follows the existing content-detection policy."""
        validation = file_type_detector.detect_from_bytes(build_package(VALID_DOCX), "paper.zip")
        assert validation.file_type == "archive"

    def test_text_as_docx_is_refused(self) -> None:
        validation = file_type_detector.detect_from_bytes(b"plain text, not a program\n", "x.docx")
        assert not validation.valid
        assert validation.file_type == "unknown"

    def test_empty_docx_is_refused(self) -> None:
        validation = file_type_detector.detect_from_bytes(b"", "empty.docx")
        assert not validation.valid
        assert validation.error == "empty upload: no content to identify"

    def test_malformed_package_fails_safely_as_an_archive(self, tmp_path: Path) -> None:
        path = write(tmp_path, "broken.docx", b"PK\x03\x04" + b"\x00" * 60)
        validation = file_type_detector.detect(path)
        assert validation.file_type == "archive"
        # And the archive analyzer path handles the truncated container safely.
        features = analyzer_router.get_analyzer("archive").extract_features(path)
        assert features["num_files"] == 0


class TestBoundedInspection:
    """Budget and content limits degrade honestly; nothing oversized is read."""

    def test_excessive_member_count_truncates(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from config.settings import settings

        monkeypatch.setattr(settings, "max_archive_entries", 3)
        entries = dict(VALID_DOCX)
        entries.update({f"part{i}.xml": "<x/>" for i in range(10)})
        features = extract_ooxml_features(write(tmp_path, "wide.docx", build_package(entries)))
        assert features["limits_truncated"] is True
        assert features["truncated_reason"] == "max_archive_entries"
        assert features["file_count"] == 0

    def test_excessive_uncompressed_size_truncates(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from config.settings import settings

        monkeypatch.setattr(settings, "max_total_extracted_mb", 0)
        entries = dict(VALID_DOCX)
        entries["word/big.xml"] = "x" * 100_000
        features = extract_ooxml_features(write(tmp_path, "big.docx", build_package(entries)))
        assert features["limits_truncated"] is True
        assert features["truncated_reason"] == "max_total_extracted_mb"

    def test_no_package_member_is_ever_extracted_to_disk(
        self, tmp_path: Path
    ) -> None:
        """Inspection opens members in-memory only; no new files appear."""
        path = write(tmp_path, "doc.docx", build_package(MACRO_DOCM))
        before = {p.name for p in tmp_path.iterdir()}
        extract_ooxml_features(path)
        assert {p.name for p in tmp_path.iterdir()} == before


class TestIndicators:
    """Each indicator measures the documented property, nothing more."""

    def test_macro_indicator_measured_without_execution(self, tmp_path: Path) -> None:
        path = write(tmp_path, "macro.docm", build_package(MACRO_DOCM))
        result = analyzer_router.get_analyzer("ooxml").analyze(path)
        assert result.risk_result.score >= 12.0
        finding = next(f for f in result.risk_result.breakdown if "VBA" in f.factor_name)
        assert finding.severity.value == "medium"
        assert "never executed" in finding.description

    def test_external_relationship_indicator_measured(self, tmp_path: Path) -> None:
        features = extract_ooxml_features(write(tmp_path, "out.docx", build_package({
            CT: DOCX_CT, "_rels/.rels": RELS_EXTERNAL, "word/document.xml": "<w/>",
        })))
        assert features["external_relationship_count"] == 2
        assert features["relationship_count"] == 3
        assert features["network_indicators"] == 2

    def test_embedded_and_activex_parts_are_counted_not_opened(self, tmp_path: Path) -> None:
        features = extract_ooxml_features(write(tmp_path, "m.docm", build_package(MACRO_DOCM)))
        assert features["embedded_object_count"] == 1
        assert features["active_x_count"] == 1
        assert features["num_embedded_files"] == 2

    def test_malformed_relationship_xml_is_a_recorded_warning(self, tmp_path: Path) -> None:
        broken_rels = b"\x00\x01\x02 not xml at all <<>>"
        path = write(tmp_path, "badrels.docx", build_package({
            CT: DOCX_CT, "_rels/.rels": broken_rels, "word/document.xml": "<w/>",
        }))
        features = extract_ooxml_features(path)
        assert features["xml_parse_warning_count"] == 1
        assert features["external_relationship_count"] == 0
        # The analysis still completes with the observation, not a crash.
        result = analyzer_router.get_analyzer("ooxml").analyze(path)
        assert result.status == "completed"

    def test_unreadable_content_types_leaves_subtype_undetermined(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An unreadable (e.g. encrypted) declaration -> 'undetermined', not a guess."""
        import malguard.analyzers.ooxml.package as package_module

        monkeypatch.setattr(
            package_module, "_read_member", lambda archive, info: b""
        )
        features = extract_ooxml_features(
            write(tmp_path, "enc.docx", build_package(VALID_DOCX))
        )
        assert features["content_types_readable"] is False
        assert features["ooxml_subtype"] == "undetermined"
        # The family is still structural (the word/ tree is visible by name).
        assert features["ooxml_family"] == "word"


class TestStaticOnlyStatus:
    """No fabricated ML, no prepared vector, candidates untouched."""

    def test_analysis_mode_and_verdict_are_static_only(self, tmp_path: Path) -> None:
        path = write(tmp_path, "paper.docx", build_package(VALID_DOCX))
        result = analyzer_router.get_analyzer("ooxml").analyze(path)
        assert result.features["analysis_mode"] == "static_heuristic"
        assert result.verdict == "inconclusive"
        assert result.is_malicious is None
        assert result.ml_result is None
        assert result.risk_result.model_name is None

    def test_the_universal_contract_never_accepts_ooxml(self) -> None:
        universal = MODEL_COMPATIBILITY["universal"]
        assert not universal.supports("ooxml")
        assert "ooxml" in universal.unsupported_file_types

    def test_document_candidates_remain_inactive_on_disk(self) -> None:
        repo = Path(__file__).resolve().parents[3]
        for sidecar in (
            "exp-010-document-model/document_type_candidate.sidecar.json",
            "exp-011-document-malware/document_malware_candidate.sidecar.json",
        ):
            import json

            metadata = json.loads((repo / "experiments" / sidecar).read_text(encoding="utf-8"))
            assert metadata.get("is_active") is False, sidecar

    def test_analyzer_never_emits_a_model_shaped_vector(self, tmp_path: Path) -> None:
        path = write(tmp_path, "paper.docx", build_package(VALID_DOCX))
        features = extract_ooxml_features(path)
        banned = ("entropy", "suspicious_api_count", "has_encoded_payload")
        assert not any(key in features for key in banned)


class TestFrontOfHouse:
    """The upload page presents the real capability status."""

    def test_ui_group_lists_six_ooxml_formats(self, client) -> None:
        from malguard.dashboard.presentation import UPLOAD_TYPE_GROUPS

        office = dict(UPLOAD_TYPE_GROUPS)["Office documents (static analysis)"]
        assert set(office) == set(OOXML_EXTENSIONS)
        assert len(office) == 6
        # Nothing is planned any more: every listed name has landed a
        # static-analysis capability, so the planned group is gone entirely.
        assert "Planned (not analysable yet)" not in dict(UPLOAD_TYPE_GROUPS)

    def test_the_console_is_told_which_ooxml_routes_are_static_only(
        self, client
    ) -> None:
        """The page is a React view now, so the contract is the JSON it reads."""
        payload = client.get("/api/v1/ui/bootstrap").json()
        capabilities = payload["capabilities"]
        listed = {
            ext
            for group in capabilities["formats"]
            for ext in (group["extensions"] if isinstance(group, dict) else group)
        } if capabilities.get("formats") else set()
        assert set(OOXML_EXTENSIONS) <= listed, sorted(listed)[:20]
        routes = {
            route.get("route") or route.get("name")
            for route in capabilities.get("routes", [])
        }
        for route in (
            "docx_ooxml",
            "docm_ooxml",
            "xlsx_ooxml",
            "xlsm_ooxml",
            "powerpoint_ooxml",
        ):
            assert route in routes, sorted(r for r in routes if r)[:20]
        # The console must be able to say these routes are report-only.
        assert "report_only" in str(capabilities) or "report-only" in str(capabilities)
