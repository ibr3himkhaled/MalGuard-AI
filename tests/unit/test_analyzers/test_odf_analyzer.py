"""OpenDocument (ODF) static analysis: content-first detection, bounded
package inspection, honest features.

All fixtures are harmless locally built synthetic ZIP packages (structural
markers only, never script bodies). Files produced this way are synthetic
fixtures, not documents from a real authoring tool, and the tests never
execute anything: no LibreOffice, no scripts, no embedded object, no link is
ever opened or resolved.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from malguard.analyzers.odf.features import extract_odf_features
from malguard.core.file_type_detector import file_type_detector
from tests.conftest import build_odf_package

ODT = build_odf_package("text")
ODS = build_odf_package("spreadsheet")
ODP = build_odf_package("presentation")

RICH_CONTENT = (
    b"<office:document-content "
    b"xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" "
    b"xmlns:script=\"urn:oasis:names:tc:opendocument:xmlns:script:1.0\" "
    b"xmlns:draw=\"urn:oasis:names:tc:opendocument:xmlns:drawing:1.0\" "
    b"xmlns:text=\"urn:oasis:names:tc:opendocument:xmlns:text:1.0\" "
    b"xmlns:xlink=\"http://www.w3.org/1999/xlink\" "
    b"office:version=\"1.2\"><office:body><office:text>"
    b"<text:p><draw:frame><draw:object xlink:href=\"./objects/one\"/></draw:frame></text:p>"
    b"<text:p><text:a xlink:href=\"https://example.invalid/x\">link</text:a></text:p>"
    b"<text:p><text:a xlink:href=\"https://example.invalid/y\">link2</text:a></text:p>"
    b"<script:event-listener script:language=\"LibreOffice Basic\" "
    b"script:event-name=\"dom:click\"/>"
    b"</office:text></office:body></office:document-content>"
)


def _features(tmp_path: Path, data: bytes, name: str = "probe.odt") -> dict:
    path = tmp_path / name
    path.write_bytes(data)
    features = extract_odf_features(path)
    assert features["analysis_mode"] == "static_heuristic"
    return features


class TestDetectionContract:
    """The package's own mimetype decides; the filename never does."""

    def test_valid_text_document_is_odf(self) -> None:
        verdict = file_type_detector.detect_from_bytes(ODT, "report.odt")
        assert verdict.file_type == "odf"
        assert verdict.valid is True
        assert verdict.mime_type == "application/vnd.oasis.opendocument.text"

    @pytest.mark.parametrize(
        ("data", "name", "mime"),
        [
            (ODS, "sheet.ods", "application/vnd.oasis.opendocument.spreadsheet"),
            (ODP, "deck.odp", "application/vnd.oasis.opendocument.presentation"),
        ],
    )
    def test_each_subtype_is_recognised(self, data, name, mime) -> None:
        verdict = file_type_detector.detect_from_bytes(data, name)
        assert verdict.file_type == "odf"
        assert verdict.mime_type == mime

    def test_subtype_is_declared_by_content_not_extension(self, tmp_path) -> None:
        # ODS content wearing an .odt name: the family is still odf, and the
        # analyzer records WHICH package subtype the content declared -- the
        # extension never remaps the analysis.
        features = _features(tmp_path, ODS, "mislabeled.odt")
        assert features["odf_subtype"] == "spreadsheet"

    def test_plain_text_named_odf_is_refused(self) -> None:
        verdict = file_type_detector.detect_from_bytes(
            b"plain text, not a package\n", "notes.odt"
        )
        assert verdict.file_type == "unknown"
        assert verdict.valid is False
        assert "OpenDocument structure" in (verdict.error or "")

    def test_empty_input_is_refused(self) -> None:
        verdict = file_type_detector.detect_from_bytes(b"", "empty.ods")
        assert verdict.file_type == "unknown"

    def test_generic_zip_named_odt_is_not_odf(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("notes.txt", "plain archive\n")
        verdict = file_type_detector.detect_from_bytes(buffer.getvalue(), "trap.odt")
        assert verdict.file_type == "archive"

    def test_ooxml_package_named_odt_is_not_odf(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("[Content_Types].xml", "<Types/>")
            archive.writestr("word/document.xml", "<w/>")
        verdict = file_type_detector.detect_from_bytes(buffer.getvalue(), "docx.odt")
        assert verdict.file_type == "archive"

    def test_non_odf_mimetype_declares_not_odf(self) -> None:
        # A package whose mimetype entry declares something else is not ODF,
        # even with Office-looking member names around it.
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            mimetype_info = zipfile.ZipInfo("mimetype")
            mimetype_info.compress_type = zipfile.ZIP_STORED
            archive.writestr(mimetype_info, b"application/x-mystery")
            archive.writestr("content.xml", b"<office:x/>")
            archive.writestr("META-INF/manifest.xml", b"<manifest:manifest/>")
        verdict = file_type_detector.detect_from_bytes(buffer.getvalue(), "odd.odt")
        assert verdict.file_type == "archive"

    def test_odf_package_named_an_unrelated_extension_stays_content_first(self) -> None:
        # ZIP-content named .pdf behaves exactly as the documented content rule:
        # a package stays an archive outside its Office names.
        verdict = file_type_detector.detect_from_bytes(ODT, "report.pdf")
        assert verdict.file_type == "archive"

    def test_missing_mimetype_falls_back_to_content_proof(self, tmp_path) -> None:
        features = _features(
            tmp_path, build_odf_package(None, mimetype=False), "mimetypeless.odt"
        )
        assert features["mimetype_entry_present"] is False
        assert features["content_fallback_accepted"] is True
        assert features["has_content_xml"] is True
        assert features["has_manifest"] is True
        # A subtype is never guessed when the package did not declare one.
        assert features["odf_subtype"] == "undetermined"

    def test_deflated_mimetype_is_recorded_not_refused(self, tmp_path) -> None:
        features = _features(tmp_path, build_odf_package("text", mimetype_stored=False))
        assert features["mimetype_stored_uncompressed"] is False
        assert features["odf_subtype"] == "text"  # the value still decides

    def test_duplicate_mimetype_entries_are_counted_and_read_deterministically(
        self, tmp_path
    ) -> None:
        features = _features(tmp_path, build_odf_package("text", duplicate_mimetype=True))
        assert features["duplicate_member_count"] >= 1
        assert features["odf_subtype"] == "text"  # first occurrence decides

    def test_corrupt_package_is_never_odf(self) -> None:
        verdict = file_type_detector.detect_from_bytes(ODT[:40], "broken.odt")
        assert verdict.file_type == "archive"  # identical to a corrupt .zip

    def test_corrupt_package_analysis_degrades_to_an_observation(self, tmp_path) -> None:
        features = _features(tmp_path, ODT[:40])
        assert features["package_readable"] is False
        assert features["odf_subtype"] == "undetermined"
        assert features["num_embedded_files"] == 0


class TestStaticIndicators:
    """Measured observations; nothing opened, nothing decoded, nothing scored unjustly."""

    def test_valid_harmless_document_is_clean(self, tmp_path) -> None:
        features = _features(tmp_path, ODT)
        assert features["odf_subtype"] == "text"
        assert features["mimetype_first_member"] is True
        assert features["mimetype_stored_uncompressed"] is True
        assert features["mimetype_declared"] == "application/vnd.oasis.opendocument.text"
        assert features["has_content_xml"] is True
        assert features["has_manifest"] is True
        assert features["manifest_entry_count"] == 2
        assert features["script_member_count"] == 0
        assert features["event_listener_count"] == 0
        assert features["external_link_count"] == 0
        assert features["embedded_object_count"] == 0
        assert features["num_embedded_files"] == 0
        assert features["network_indicators"] == 0

    def test_styles_member_is_recorded(self, tmp_path) -> None:
        features = _features(tmp_path, build_odf_package("text", styles=True))
        assert features["has_styles_xml"] is True

    def test_scripts_and_libraries_are_counted_not_run(self, tmp_path) -> None:
        package = build_odf_package(
            "text",
            manifest=False,
            extra_members=[
                ("META-INF/manifest.xml", (
                    b"<manifest:manifest xmlns:manifest=\"urn:oasis:names:"
                    b"tc:opendocument:xmlns:manifest:1.0\">"
                    b"<manifest:file-entry manifest:full-path=\"Basic/Standard/Module1.xml\" "
                    b"manifest:media-type=\"text/xml\"/>"
                    b"<manifest:file-entry manifest:full-path=\"Scripts/python/macro.py\" "
                    b"manifest:media-type=\"application/vnd.sun.star.script.python\"/>"
                    b"</manifest:manifest>"
                )),
                ("Basic/Standard/Module1.xml", b"<basic:harmless/>"),
                ("Scripts/python/macro.py", b'print("inert")'),
            ],
        )
        features = _features(tmp_path, package)
        assert features["script_member_count"] == 2
        assert features["manifest_script_media_types"] == 1
        assert "Basic/Standard/Module1.xml" in features["script_member_names"]

    def test_event_listeners_are_counted_with_languages(self, tmp_path) -> None:
        features = _features(tmp_path, build_odf_package("text", content=RICH_CONTENT))
        assert features["event_listener_count"] == 1
        assert features["event_listener_languages"] == ["LibreOffice Basic"]

    def test_external_links_are_counted_never_followed(self, tmp_path) -> None:
        features = _features(tmp_path, build_odf_package("text", content=RICH_CONTENT))
        assert features["external_link_count"] == 2
        assert features["network_indicators"] == 2
        assert features["external_targets"] == [
            "https://example.invalid/x", "https://example.invalid/y"
        ]

    def test_embedded_objects_are_counted_never_opened(self, tmp_path) -> None:
        features = _features(tmp_path, build_odf_package("text", content=RICH_CONTENT))
        assert features["embedded_object_count"] == 1
        assert features["num_embedded_files"] == 1

    def test_malformed_xml_is_a_warning_not_a_crash(self, tmp_path) -> None:
        features = _features(tmp_path, build_odf_package("text", content=b"<office:torn"))
        assert features["xml_parse_warning_count"] == 1
        assert features["external_link_count"] == 0

    def test_encrypted_member_is_recorded_never_decrypted(self, tmp_path) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            mimetype_info = zipfile.ZipInfo("mimetype")
            mimetype_info.compress_type = zipfile.ZIP_STORED
            archive.writestr(mimetype_info, b"application/vnd.oasis.opendocument.text")
            archive.writestr("content.xml", b"<x/>")
            archive.writestr("Pictures/pic1.png", b"\x00\x01\x02\x03")
        data = bytearray(buffer.getvalue())
        # zipfile.writestr does not persist a set encryption flag, and the
        # reader honours the CENTRAL DIRECTORY record, not the local header.
        # Flip bit 0 of the general-purpose flag in the member's central
        # record (PK\x01\x02: flag at +8, name at +46).
        position = 0
        while True:
            position = data.find(b"PK\x01\x02", position)
            if position < 0:
                break
            name_length = int.from_bytes(data[position + 28 : position + 30], "little")
            name = bytes(data[position + 46 : position + 46 + name_length])
            if name == b"Pictures/pic1.png":
                flags = int.from_bytes(data[position + 8 : position + 10], "little")
                data[position + 8 : position + 10] = (flags | 0x1).to_bytes(2, "little")
                break
            position += 4
        features = _features(tmp_path, bytes(data))
        assert features["mimetype_entry_present"] is True
        assert features["mimetype_declared"] == "application/vnd.oasis.opendocument.text"
        assert features["encrypted_member_count"] == 1
        assert features["unreadable_member_count"] == 0


class TestBoundedInspection:
    """Budget and content limits degrade honestly; nothing oversized is read."""

    def test_excessive_member_count_truncates(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from config.settings import settings

        monkeypatch.setattr(settings, "max_archive_entries", 3)
        package = build_odf_package("text")
        buffer = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(package)) as source, zipfile.ZipFile(
            buffer, "w"
        ) as archive:
            for name in source.namelist():
                archive.writestr(name, source.read(name))
            for index in range(6):
                archive.writestr(f"part{index}.xml", "<x/>")
        features = _features(tmp_path, buffer.getvalue())
        assert features["limits_truncated"] is True
        assert features["truncated_reason"] == "max_archive_entries"
        assert features["file_count"] == 3

    def test_decompression_bomb_truncates(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from config.settings import settings

        monkeypatch.setattr(settings, "max_decompression_ratio", 10)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            mimetype_info = zipfile.ZipInfo("mimetype")
            mimetype_info.compress_type = zipfile.ZIP_STORED
            archive.writestr(mimetype_info, b"application/vnd.oasis.opendocument.text")
            archive.writestr("content.xml", b"<x/>" * 10)  # tiny compressed
            bomb = zipfile.ZipInfo("Payload/big.bin")
            bomb.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(bomb, b"\x00" * 50_000)  # 50k -> ratio far > 10
        features = _features(tmp_path, buffer.getvalue())
        assert features["limits_truncated"] is True
        assert features["truncated_reason"] == "max_decompression_ratio"


class TestRiskProportions:
    """Only the engine's own rules consume ODF observations; scripts do NOT."""

    def _risk(self, features: dict):
        from malguard.risk.engine import risk_engine

        return risk_engine.compute(features, None)

    def test_embedded_object_gets_the_existing_factor(self, tmp_path) -> None:
        features = dict(_features(tmp_path, build_odf_package("text", content=RICH_CONTENT)))
        features["network_indicators"] = 0
        risk = self._risk(features)
        embedded = [f for f in risk.breakdown if f.factor_name == "Embedded Objects"]
        assert len(embedded) == 1
        assert embedded[0].contribution == 3.0
        assert risk.level == "low"

    def test_links_get_the_existing_network_factor(self, tmp_path) -> None:
        features = dict(_features(tmp_path, build_odf_package("text", content=RICH_CONTENT)))
        features["num_embedded_files"] = 0
        risk = self._risk(features)
        network = [f for f in risk.breakdown if f.factor_name == "Network Indicators"]
        assert len(network) == 1
        assert network[0].contribution == 8.0  # 2 x 4.0, the engine's own rule
        assert risk.level == "low"

    def test_script_evidence_is_not_mapped_to_the_vba_rule(self, tmp_path) -> None:
        package = build_odf_package(
            "text",
            extra_members=[("Basic/Standard/Module1.xml", b"<basic:harmless/>")],
        )
        features = dict(_features(tmp_path, package))
        assert features["script_member_count"] == 1
        risk = self._risk(features)
        vba = [f for f in risk.breakdown if "VBA" in f.factor_name]
        assert vba == []  # Basic libraries are not VBA; reported, never scored
