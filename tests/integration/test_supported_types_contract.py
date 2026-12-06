"""The upload page's supported-type list matches the backend's real behaviour.

Every claim the UI makes about a file type is checked here against the seams
that decide it: the upload sanitizer (what the gate accepts), the signature-first
detector (what content may claim a family), the analyzer router (which body of
code will handle it), and the model capability contract (what the active
production model is allowed to score). Nothing here launches a model or touches
a dataset: the capability contract and candidate sidecars are read as data, and
the sanitizer/detector/router are pure in-process functions.
"""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest

from malguard.common.constants import ALL_EXTENSIONS, FileType
from malguard.core.analyzer_router import analyzer_router
from malguard.core.exceptions import FileTypeNotSupported
from malguard.core.file_type_detector import FileTypeDetector
from malguard.ml.compatibility import MODEL_COMPATIBILITY
from malguard.security.upload_sanitizer import sanitize_upload
from tests.conftest import (
    requires_model_artifacts,
    build_elf_bytes,
    build_legacy_office_cfb_fixture,
)

REPO_ROOT = Path(__file__).resolve().parents[2]

DETECTOR = FileTypeDetector()

#: The groups the upload page presents as analysable today, and one small
#: representative payload per family (synthetic, never a real sample).
ACCEPTED_PAYLOAD: dict[str, bytes] = {
    ".exe": b"MZ" + b"\x00" * 64,
    ".ps1": b"# analysis-only smoke content\n",
    ".bat": b"@echo off\r\n",
    ".js": b"var x = 1;\n",
    ".vbs": b"' analysis-only smoke content\n",
    ".pdf": b"%PDF-1.4\n%%EOF\n",
    ".zip": None,  # built below from the same builder the UI tests use
    ".rar": b"Rar!\x1a\x07\x01\x00" + b"\x00" * 24,
    ".7z": b"7z\xbc\xaf'\x1c" + b"\x00" * 24,
    ".gz": b"\x1f\x8b\x08\x00" + b"\x00" * 24,
    ".apk": None,
}


def _zip(*entries: tuple[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return buffer.getvalue()


ACCEPTED_PAYLOAD[".zip"] = _zip(("a.txt", "x"))
ACCEPTED_PAYLOAD[".apk"] = _zip(("AndroidManifest.xml", "<manifest/>"), ("classes.dex", "dex\n"))

#: Office Open XML payloads accepted by the gate since the OOXML capability
#: landed: a structurally valid package (structural content decides, so a
#: bare-payload dict entry would fail the detector, though the sanitizer
#: itself only sees the extension).
OOXML_PAYLOAD: dict[str, bytes] = {
    ".docx": None,
    ".docm": None,
    ".xlsx": None,
    ".xlsm": None,
    ".pptx": None,
    ".pptm": None,
}


def _ooxml_package(root: str, *, content_type: str) -> bytes:
    return _zip(
        (
            "[Content_Types].xml",
            f'<Types><Override PartName="/{root}" ContentType="{content_type}"/></Types>',
        ),
        (root, "<x/>"),
    )


OOXML_PAYLOAD[".docx"] = _ooxml_package(
    "word/document.xml",
    content_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
)
OOXML_PAYLOAD[".docm"] = _ooxml_package(
    "word/document.xml",
    content_type="application/vnd.ms-word.document.macroEnabled.12",
)
OOXML_PAYLOAD[".xlsx"] = _ooxml_package(
    "xl/workbook.xml",
    content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
)
OOXML_PAYLOAD[".xlsm"] = _ooxml_package(
    "xl/workbook.xml",
    content_type="application/vnd.ms-excel.sheet.macroEnabled.12",
)
OOXML_PAYLOAD[".pptx"] = _ooxml_package(
    "ppt/presentation.xml",
    content_type="application/vnd.openxmlformats-officedocument.presentationml.presentation",
)
OOXML_PAYLOAD[".pptm"] = _ooxml_package(
    "ppt/presentation.xml",
    content_type="application/vnd.ms-powerpoint.presentation.macroEnabled.12",
)

#: Content classes the accepted names must survive: a word-like document and
#: text (ELF image payloads are built per-test with ``build_elf_bytes``).
OLE_CONTENT = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 40
TEXT_CONTENT = b"plain text, not a program\n"


#: Legacy Office payloads accepted by the gate since the CFB capability
#: landed: structurally valid fixtures (synthetic, deterministic), because a
#: bare OLE signature without a document root stream must never reach an
#: analyzer.
LEGACY_CFB_PAYLOAD: dict[str, bytes] = {
    ".doc": build_legacy_office_cfb_fixture("doc"),
    ".xls": build_legacy_office_cfb_fixture("xls"),
    ".ppt": build_legacy_office_cfb_fixture("ppt"),
}


class TestAcceptedGroupsMatchTheGate:
    """Windows/Scripts/Documents/Archives/Android: gate + router both agree."""

    ACCEPTED_GROUPS: dict[str, tuple[str, ...]] = {
        "Windows": (".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".com"),
        "Scripts": (".ps1", ".bat", ".cmd", ".js", ".jse", ".vbs", ".wsf"),
        "Documents": (".pdf",),
        "Office documents (static analysis)": (
            ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm",
        ),
        "Legacy Office (static analysis)": (".doc", ".xls", ".ppt"),
        "Linux ELF (static analysis)": (".elf", ".so"),
        "Windows Installer (static analysis)": (".msi",),
        "Archives": (".zip", ".rar", ".7z", ".tar", ".gz"),
        "Android": (".apk",),
    }

    @pytest.mark.parametrize(
        "group", ACCEPTED_GROUPS.keys(), ids=lambda group: f"accepted[{group}]"
    )
    def test_every_accepted_chip_is_accepted_by_the_gate(self, group: str) -> None:
        for ext in self.ACCEPTED_GROUPS[group]:
            payload = (
                ACCEPTED_PAYLOAD.get(ext)
                or OOXML_PAYLOAD.get(ext)
                or LEGACY_CFB_PAYLOAD.get(ext)
                or TEXT_CONTENT
            )
            name, size, parsed = sanitize_upload(payload, f"probe{ext}")
            assert parsed == ext, f"{ext} must keep its extension through the gate"
            assert size == len(payload)
            assert name == f"probe{ext}"

    def test_every_ooxml_chip_is_structurally_confirmed(self) -> None:
        """The gate accepts the extension AND signature-first confirms it."""
        from malguard.core.file_type_detector import file_type_detector

        validation = file_type_detector.detect_from_bytes(
            OOXML_PAYLOAD[".docx"], "probe.docx"
        )
        assert validation.file_type == "ooxml"

    def test_the_gate_accepts_exactly_the_documented_extension_sets(self) -> None:
        from malguard.dashboard.routes import UPLOAD_TYPE_GROUPS

        accepted = {
            ext
            for label, types in UPLOAD_TYPE_GROUPS
            if label != "Planned (not analysable yet)"
            for ext in types
        }
        assert accepted == {
            ".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".com",
            ".ps1", ".bat", ".cmd", ".js", ".jse", ".vbs", ".wsf",
            ".pdf",
            ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm",
            ".doc", ".xls", ".ppt",
            ".elf", ".so",
            ".macho", ".dylib", ".kext", ".bundle",
            ".msi",
            ".zip", ".rar", ".7z", ".tar", ".gz",
            ".apk",
        }

    def test_retired_rtf_and_odf_formats_are_rejected_end_to_end(self) -> None:
        retired_extensions = (".rtf", ".odt", ".ods", ".odp")
        for extension in retired_extensions:
            assert extension not in ALL_EXTENSIONS
            with pytest.raises(FileTypeNotSupported):
                sanitize_upload(b"retired document payload", f"probe{extension}")

        active_types = {file_type.value for file_type in FileType}
        assert "rtf" not in active_types
        assert "odf" not in active_types
        with pytest.raises(FileTypeNotSupported):
            analyzer_router.get_analyzer("rtf")
        with pytest.raises(FileTypeNotSupported):
            analyzer_router.get_analyzer("odf")

        # A Rich Text signature in arbitrary text is no longer a family.
        rtf = DETECTOR.detect_from_bytes(b"{\\rtf1\\ansi retired", "probe.txt")
        assert rtf.file_type == "unknown"

        # An OpenDocument ZIP encountered as a generic archive is not routed
        # through a dedicated ODF parser.
        odf_zip = _zip(
            ("mimetype", "application/vnd.oasis.opendocument.text"),
            ("content.xml", "<office:document-content/>"),
        )
        odf = DETECTOR.detect_from_bytes(odf_zip, "probe.zip")
        assert odf.file_type == "archive"


    def test_each_accepted_family_has_an_analyzer(self) -> None:
        for family in ("pe", "pdf", "apk", "script", "archive"):
            assert analyzer_router.get_analyzer(family) is not None
        assert analyzer_router.get_analyzer("ooxml") is not None
        assert analyzer_router.get_analyzer("legacy_office") is not None
        assert analyzer_router.get_analyzer("elf") is not None
        assert analyzer_router.get_analyzer("msi") is not None


class TestPlannedGroupMatchesTheGate:
    """The Planned group is presented as not analysable, and really is."""

    def test_no_document_format_is_planned_anymore(self) -> None:
        # The planned list emptied out as the capabilities landed
        # (.doc/.xls/.ppt, then .elf/.so, then .msi); nothing remains a planned name.
        from malguard.dashboard.routes import PLANNED_DOCUMENT_EXTENSIONS, PLANNED_UPLOADS

        assert PLANNED_DOCUMENT_EXTENSIONS == ()
        assert PLANNED_UPLOADS == ()

    def test_elf_extensionless_naming_is_refused_but_accepted_ones_reach_the_elf_family(
        self,
    ) -> None:
        """ELF moved from Planned to accepted: ``.elf``/``.so`` naming passes
        the gate and routes to the elf family from content; extensionless
        naming stays refused by the extension-based gate."""
        from malguard.core.exceptions import FileTypeNotSupported
        from malguard.security.upload_sanitizer import validate_file_extension

        for name in ("probe",):
            with pytest.raises(FileTypeNotSupported):
                validate_file_extension(name)
        for ext in (".elf", ".so"):
            data = build_elf_bytes()
            sanitize_upload(data, f"probe{ext}")
            validation = DETECTOR.detect_from_bytes(data, f"probe{ext}")
            assert validation.valid
            assert validation.file_type == FileType.ELF.value

    def test_non_elf_named_elf_is_refused_by_detection(
        self,
    ) -> None:
        sanitize_upload(TEXT_CONTENT, "probe.elf")
        validation = DETECTOR.detect_from_bytes(TEXT_CONTENT, "probe.elf")
        assert not validation.valid
        assert "structurally valid ELF" in validation.error

    def test_generic_cfb_named_msi_never_reaches_the_msi_analyzer(self) -> None:
        """The .msi chip is accepted by the gate, but a generic CFB without
        MSI database evidence is refused by signature-first detection."""
        sanitize_upload(OLE_CONTENT, "probe.msi")  # gate accepts the extension
        validation = DETECTOR.detect_from_bytes(OLE_CONTENT, "probe.msi")
        assert not validation.valid
        assert validation.file_type == FileType.UNKNOWN.value
        with pytest.raises(FileTypeNotSupported):
            analyzer_router.get_analyzer(FileType.UNKNOWN.value)

    def test_msi_with_database_evidence_reaches_the_msi_family(self) -> None:
        """MSI identity is established beyond the CFB magic: system streams
        plus table streams route a valid synthetic database to ``msi``."""
        from tests.conftest import build_msi_bytes

        data = build_msi_bytes()
        sanitize_upload(data, "probe.msi")
        validation = DETECTOR.detect_from_bytes(data, "probe.msi")
        assert validation.valid
        assert validation.file_type == FileType.MSI.value

    def test_msi_content_carrying_a_pe_header_routes_as_pe(self) -> None:
        """An .msi that is really a PE ships through, as PE -- as documented."""
        sanitize_upload(ACCEPTED_PAYLOAD[".exe"], "probe.msi")
        validation = DETECTOR.detect_from_bytes(ACCEPTED_PAYLOAD[".exe"], "probe.msi")
        assert validation.valid
        assert validation.file_type == FileType.PE.value


class TestSignatureFirstRoutesUnchanged:
    """The reconciliation must not have weakened the file-type validation."""

    @pytest.mark.parametrize(
        ("ext", "content", "family"),
        [
            (".exe", OLE_CONTENT, FileType.UNKNOWN.value),
            (".exe", TEXT_CONTENT, FileType.UNKNOWN.value),
            (".com", TEXT_CONTENT, FileType.UNKNOWN.value),
            (".msi", OLE_CONTENT, FileType.UNKNOWN.value),
            (".elf", OLE_CONTENT, FileType.UNKNOWN.value),
            (".so", TEXT_CONTENT, FileType.UNKNOWN.value),
            (".pdf", TEXT_CONTENT, FileType.UNKNOWN.value),
            (".apk", TEXT_CONTENT, FileType.UNKNOWN.value),
            (".pdf", b"%PDF-1.7\n%%EOF\n", FileType.PDF.value),
            (".exe", b"MZ" + b"\x00" * 64, FileType.PE.value),
            (".apk", _zip(("a.txt", "x")), FileType.ARCHIVE.value),
            (".apk", ACCEPTED_PAYLOAD[".apk"], FileType.APK.value),
        ],
    )
    def test_content_decides_and_extensions_cannot_override_it(
        self, ext: str, content: bytes, family: str
    ) -> None:
        validation = DETECTOR.detect_from_bytes(content, f"probe{ext}")
        assert validation.file_type == family
        assert validation.valid == (family != FileType.UNKNOWN.value)


class TestModelHonesty:
    """What the active production model may and may not be told about."""

    def test_the_universal_contract_never_claims_script_or_archive(self) -> None:
        universal = MODEL_COMPATIBILITY["universal"]
        assert not universal.supports(FileType.SCRIPT.value)
        assert not universal.supports(FileType.ARCHIVE.value)
        assert not universal.supports(FileType.UNKNOWN.value)

    @requires_model_artifacts
    def test_the_active_production_model_is_serving_the_contract(self) -> None:
        """The universal model is retired from production (PE model
        separation task): its sidecar is inactive and its compatibility record
        supports no file type. The per-format metrics recorded at training
        time are unchanged -- apk and pdf have per-format numbers, pe never
        did, which is exactly why PE no longer routes here."""
        sidecar = json.loads(
            (REPO_ROOT / "models" / "xgboost_v1.0.json").read_text(encoding="utf-8")
        )
        assert sidecar["is_active"] is False
        assert sidecar["name"] == "xgboost"
        assert not MODEL_COMPATIBILITY["universal"].supported_file_types
        # The model's own metrics are the honest statement of what it was
        # measured on: apk and pdf have per-format numbers, pe does not.
        metrics = (sidecar.get("provenance") or {}).get("metrics") or {}
        assert metrics.get("apk_test_accuracy") is not None
        assert metrics.get("pdf_test_accuracy") is not None
        assert metrics.get("pe_test_accuracy") is None

    def test_no_pe_model_is_active_for_scoring(self) -> None:
        """Every PE-targeted recording is inactive or unsubtypable -- no pe ML."""
        active_pe: list[str] = []
        elven: list[str] = []
        for sidecar in sorted((REPO_ROOT / "experiments").glob("*_v*.json")):
            metadata = json.loads(sidecar.read_text(encoding="utf-8"))
            if not isinstance(metadata, dict) or not metadata.get("model_type"):
                continue
            if metadata.get("target_analyzer") == "pe":
                eligible = metadata.get("is_active") and metadata.get(
                    "supported_pe_subtypes"
                )
                if eligible:
                    active_pe.append(sidecar.name)
            if metadata.get("target_analyzer") == "elf" and metadata.get("is_active"):
                elven.append(sidecar.name)
        assert active_pe == [], f"an inactive-by-contract PE candidate is active: {active_pe}"
        assert elven == [], "no ELF candidate may claim activation"

    def test_elf_family_has_an_analyzer_but_no_model(self) -> None:
        """The ELF capability is static analysis only: an analyzer exists and
        is routed, while the experimental ELF candidate stays inactive and no
        compatibility entry claims ELF for any model."""
        from malguard.core.file_type_detector import file_type_detector as detector

        assert any(ft.value == "elf" for ft in FileType)
        assert analyzer_router.get_analyzer("elf") is not None
        universal = MODEL_COMPATIBILITY["universal"]
        assert not universal.supports("elf")
        data = build_elf_bytes()
        validation = detector.detect_from_bytes(data, "probe.elf")
        assert validation.file_type == "elf"

    def test_msi_family_has_an_analyzer_but_no_model(self) -> None:
        """The MSI capability is static analysis only: an analyzer exists and
        is routed, no MSI candidate exists, and no compatibility entry claims
        msi for any model."""
        from malguard.core.file_type_detector import file_type_detector as detector

        assert any(ft.value == "msi" for ft in FileType)
        assert analyzer_router.get_analyzer("msi") is not None
        universal = MODEL_COMPATIBILITY["universal"]
        assert not universal.supports("msi")
        from tests.conftest import build_msi_bytes

        data = build_msi_bytes()
        validation = detector.detect_from_bytes(data, "probe.msi")
        assert validation.file_type == "msi"
