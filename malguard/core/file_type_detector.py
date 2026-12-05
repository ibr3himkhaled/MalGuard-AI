"""The single authoritative file-type decision.

Content is the ground truth. A filename extension is a hint that may never
override a contradicting or absent content signature: routing a plain-text
``notreally.pdf`` or a zero-byte ``empty.pdf`` to the PDF malware model is the
defect this module exists to prevent.

The policy, in order:

1. A strong offset-0 signature decides the family, whatever the extension
   says. ``%PDF`` is PDF, ``MZ`` is PE and a ZIP/RAR/7z/gzip container is an
   archive.
2. A ZIP container proposed as an APK (``.apk``) is only an APK when the
   Android package structure is actually present. A generic ZIP renamed
   ``.apk`` stays an archive and never reaches the APK model.
3. When content carries no signature, an extension that *requires* one
   (``.pdf``/``.exe``/``.dll``/``.apk`` ...) is not enough to claim that
   family. The result is ``unknown``/``valid=False`` -- a rejection, never a
   mislabelled model route.
4. Scripts and archives have no offset-0 signature, so for those the
   extension remains the contract, exactly as it always was.

An empty upload is ``unknown`` unless its extension names a signatureless
family (a script); it is never a PDF, a PE or an APK.
"""

from __future__ import annotations

import io
import struct
import zipfile
from pathlib import Path

from malguard.common.constants import (
    APK_EXTENSIONS,
    ARCHIVE_EXTENSIONS,
    ELF_EXTENSIONS,
    LEGACY_OFFICE_EXTENSIONS,
    MACHO_EXTENSIONS,
    MSI_EXTENSIONS,
    ODF_EXTENSIONS,
    OOXML_EXTENSIONS,
    PDF_EXTENSIONS,
    PE_EXTENSIONS,
    RTF_EXTENSIONS,
    SCRIPT_EXTENSIONS,
    FileType,
)
from malguard.common.types import ValidationResult
from malguard.ml.document_features import ANALYSIS_WINDOW, _ole_directory_inventory
from malguard.ml.msi_streams import msi_identity_from_names


def validate_elf_header(header: bytes) -> bool:
    """Structural validation of an ELF file header beyond the four-byte magic.

    Returns ``True`` only when the identification area and the executable
    header are mutually consistent and inside the parser's supported space:
    ELF32/ELF64, little- or big-endian, ``EI_VERSION == 1``, a basic ``e_type``
    (ET_REL/ET_EXEC/ET_DYN/ET_CORE) and an ``e_ehsize`` at least as large as
    the class's ELF header and no larger than the input itself. Unsupported
    classes, endianness, types and inconsistent sizes all return ``False`` --
    a valid-looking magic alone never claims the ELF family.
    """
    if len(header) < 16 or header[:4] != b"\x7fELF":
        return False
    elf_class, endian, version = header[4], header[5], header[6]
    if elf_class not in (1, 2) or endian not in (1, 2) or version != 1:
        return False
    order = "<" if endian == 1 else ">"
    try:
        if elf_class == 2:
            if len(header) < 64:
                return False
            e_type, _machine, e_version = struct.unpack_from(order + "HHI", header, 16)
            (e_ehsize,) = struct.unpack_from(order + "H", header, 52)
            min_ehsize = 64
        else:
            if len(header) < 52:
                return False
            e_type, _machine, e_version = struct.unpack_from(order + "HHI", header, 16)
            (e_ehsize,) = struct.unpack_from(order + "H", header, 40)
            min_ehsize = 52
    except struct.error:
        return False
    if e_type not in (1, 2, 3, 4):
        return False
    return min_ehsize <= e_ehsize <= len(header)


#: Root entry that marks a ZIP container as an Android package. Read from the
#: central directory only -- the archive is never extracted and no DEX bytecode,
#: manifest component or embedded payload is executed.
ANDROID_MANIFEST_ENTRY = "AndroidManifest.xml"

#: Structural minima that mark a ZIP container as an Office Open XML package:
#: the OPC part must be present, and one of the three Office family roots.
#: A generic ZIP that carries neither is an archive, never an Office document.
OOXML_CONTENT_TYPES_ENTRY = "[Content_Types].xml"
OOXML_FAMILY_PREFIXES: tuple[str, ...] = ("word/", "xl/", "ppt/")

#: Directory-entry names (lower-cased) that prove a legacy Office subtype
#: inside a CFB container. Shared with the structural confirm below.
_WORD_STREAM_MARKERS: tuple[str, ...] = ("worddocument",)
_XLS_STREAM_MARKERS: tuple[str, ...] = ("workbook", "book")
_PPT_STREAM_MARKERS: tuple[str, ...] = ("powerpoint document", "current user")
_LEGACY_MARKER_NAMES: tuple[tuple[str, ...], ...] = (
    _WORD_STREAM_MARKERS,
    _XLS_STREAM_MARKERS,
    _PPT_STREAM_MARKERS,
)


class FileTypeDetector:
    #: Offset-0 signatures. Tuples because ``bytes.startswith`` accepts them and
    #: because RAR/7z/gzip must match a variable-length prefix, not a fixed slice.
    MAGIC_PDF = (b"%PDF",)
    MAGIC_RTF = (b"{\\rtf1",)
    MAGIC_PE = (b"MZ",)
    MAGIC_ZIP = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
    MAGIC_OLE = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",)
    MAGIC_ELF = b"\x7fELF"
    MAGIC_RAR = (b"Rar!\x1a\x07",)
    MAGIC_7Z = (b"7z\xbc\xaf\x27\x1c",)
    MAGIC_GZ = (b"\x1f\x8b",)
    #: Mach-O thin (32/64, both endiannesses) and fat/universal container.
    MAGIC_MACHO_THIN = (
        b"\xfe\xed\xfa\xce",  # MH_MAGIC    32-bit big-endian
        b"\xce\xfa\xed\xfe",  # MH_CIGAM    32-bit little-endian
        b"\xfe\xed\xfa\xcf",  # MH_MAGIC_64 64-bit big-endian
        b"\xcf\xfa\xed\xfe",  # MH_CIGAM_64 64-bit little-endian
    )
    MAGIC_MACHO_FAT = (
        b"\xca\xfe\xba\xbe",  # FAT_MAGIC    big-endian
        b"\xbe\xba\xfe\xca",  # FAT_CIGAM    little-endian
        b"\xca\xfe\xba\xbf",  # FAT_MAGIC_64 big-endian
        b"\xbf\xba\xfe\xca",  # FAT_CIGAM_64 little-endian
    )

    def detect(self, file_path: Path) -> ValidationResult:
        """Classify a file on disk. The APK check reads the ZIP directory only."""
        ext = file_path.suffix.lower()
        magic = self._read_magic(file_path)
        file_type = self._classify(ext, magic)
        if file_type is FileType.ARCHIVE and ext in APK_EXTENSIONS:
            file_type = self._confirm_apk(file_path)
        if file_type is FileType.ARCHIVE and ext in OOXML_EXTENSIONS:
            file_type = self._confirm_ooxml(file_path)
        if file_type is FileType.ARCHIVE and ext in ODF_EXTENSIONS:
            file_type = self._confirm_odf(file_path)
        if file_type is FileType.ARCHIVE and ext in LEGACY_OFFICE_EXTENSIONS:
            file_type = self._confirm_legacy_office(file_path)
        if file_type is FileType.UNKNOWN and (
            ext in MSI_EXTENSIONS or ext in LEGACY_OFFICE_EXTENSIONS
        ):
            # Legacy Office took its shot above (when the extension asked for
            # it) and refused; a genuine MSI named .doc falls through here
            # instead of being misrouted to the document analyzer.
            file_type = self._confirm_msi(file_path)
        if file_type is FileType.ELF:
            file_type = self._confirm_elf(file_path)
        if file_type is FileType.MACHO:
            file_type = self._confirm_macho(file_path)
        return self._result(file_type, ext, magic, len(magic))

    def detect_from_bytes(self, data: bytes, filename: str) -> ValidationResult:
        """Classify an uploaded body. Same policy as :meth:`detect`."""
        ext = Path(filename).suffix.lower()
        magic = data[:8]
        file_type = self._classify(ext, magic)
        if file_type is FileType.ARCHIVE and ext in APK_EXTENSIONS:
            file_type = self._confirm_apk(io.BytesIO(data))
        if file_type is FileType.ARCHIVE and ext in OOXML_EXTENSIONS:
            file_type = self._confirm_ooxml(io.BytesIO(data))
        if file_type is FileType.ARCHIVE and ext in ODF_EXTENSIONS:
            file_type = self._confirm_odf(io.BytesIO(data))
        if file_type is FileType.ARCHIVE and ext in LEGACY_OFFICE_EXTENSIONS:
            file_type = self._confirm_legacy_office(io.BytesIO(data))
        if file_type is FileType.UNKNOWN and (
            ext in MSI_EXTENSIONS or ext in LEGACY_OFFICE_EXTENSIONS
        ):
            file_type = self._confirm_msi(io.BytesIO(data))
        if file_type is FileType.ELF:
            file_type = self._confirm_elf(io.BytesIO(data))
        if file_type is FileType.MACHO:
            file_type = self._confirm_macho(io.BytesIO(data))
        return self._result(file_type, ext, magic, len(data))

    def _classify(self, ext: str, magic: bytes) -> FileType:
        """Content signature first; the extension is used only where the format
        has no signature to check."""
        if magic.startswith(self.MAGIC_ELF):
            # ELF magic is the strongest unambiguous signature in this code
            # path, and ELF content must never fall into the generic archive,
            # RTF or ODF families whatever its name says. The four magic bytes
            # alone are NOT the family claim: the header structure is
            # validated by the confirm step below before ``elf`` is final.
            return FileType.ELF
        if magic.startswith(self.MAGIC_MACHO_THIN + self.MAGIC_MACHO_FAT):
            # Mach-O/fat magic is content-first and unambiguous, but the header
            # structure must validate before claiming the family.
            return FileType.MACHO
        if magic.startswith(self.MAGIC_RTF):
            return FileType.RTF
        if magic.startswith(self.MAGIC_PDF):
            return FileType.PDF
        if magic.startswith(self.MAGIC_PE):
            return FileType.PE
        if magic.startswith(self.MAGIC_OLE):
            # A CFB container is *not* a legacy Office document by signature
            # alone: other applications ship CFB too (the MSI refusal relies
            # on this). Only the confirmed Office subtypes are accepted, and
            # only through the structural confirm below.
            if ext in LEGACY_OFFICE_EXTENSIONS:
                # Container form; the subtype is confirmed structurally.
                return FileType.ARCHIVE
            return FileType.UNKNOWN
        if magic.startswith(self.MAGIC_ZIP):
            # APK is ZIP-based; identity is confirmed structurally by the caller.
            return FileType.ARCHIVE
        if magic.startswith(self.MAGIC_RAR + self.MAGIC_7Z + self.MAGIC_GZ):
            return FileType.ARCHIVE
        if magic.startswith(self.MAGIC_MACHO_THIN + self.MAGIC_MACHO_FAT):
            # Confirmed structurally by caller; magic alone is not enough.
            return FileType.ARCHIVE if ext in ARCHIVE_EXTENSIONS else FileType.UNKNOWN
        # No content signature. An extension alone cannot claim a family that
        # must carry one -- refusing here is what keeps text-as-PDF and
        # binary-as-EXE out of a model they were never measured for.
        if (
            ext in PDF_EXTENSIONS
            or ext in PE_EXTENSIONS
            or ext in MSI_EXTENSIONS
            or ext in APK_EXTENSIONS
            or ext in ODF_EXTENSIONS
            or ext in RTF_EXTENSIONS
            or ext in OOXML_EXTENSIONS
            or ext in MACHO_EXTENSIONS
        ):
            return FileType.UNKNOWN
        # Signatureless families: the extension is the contract.
        if ext in SCRIPT_EXTENSIONS:
            return FileType.SCRIPT
        if ext in ARCHIVE_EXTENSIONS:
            return FileType.ARCHIVE
        return FileType.UNKNOWN

    def _confirm_apk(self, source) -> FileType:
        """APK if the container carries an ``AndroidManifest.xml``; else archive.

        ``source`` is a path or a seekable byte stream. Only the ZIP central
        directory is read; nothing is extracted or executed.
        """
        from malguard.security.limits import inspect_zip_metadata

        if inspect_zip_metadata(source).truncated:
            # The structure cannot be confirmed inside the metadata budget, so
            # it is not promoted to APK; it stays an archive.
            return FileType.ARCHIVE
        try:
            with zipfile.ZipFile(source) as archive:
                names = archive.namelist()
        except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError):
            return FileType.ARCHIVE
        if ANDROID_MANIFEST_ENTRY in names:
            return FileType.APK
        return FileType.ARCHIVE

    def _confirm_odf(self, source) -> FileType:
        """Confirm an OpenDocument ZIP from its declared or structural content.

        Inspection is bounded and static: no member is extracted or executed.
        A generic ZIP renamed to an ODF suffix remains an archive.
        """
        from malguard.analyzers.odf.package import inspect_odf_package

        try:
            summary = inspect_odf_package(source)
        except (OSError, RuntimeError, ValueError, zipfile.BadZipFile):
            return FileType.ARCHIVE
        if summary.package_readable and (
            summary.subtype != "undetermined" or summary.content_fallback_accepted
        ):
            return FileType.ODF
        return FileType.ARCHIVE

    def _confirm_ooxml(self, source) -> FileType:
        """Office Open XML if the package shows the OPC structure; else archive.

        ``source`` is a path or a seekable byte stream. As with the APK check,
        only the ZIP central directory is read: a DOCX is a package with
        ``[Content_Types].xml`` *and* an Office family root (``word/``, ``xl/``
        or ``ppt/`` members), so a generic or other-format ZIP renamed
        ``.docx`` stays an archive and never reaches the OOXML analyzer.
        """
        from malguard.security.limits import inspect_zip_metadata

        if inspect_zip_metadata(source).truncated:
            return FileType.ARCHIVE
        try:
            with zipfile.ZipFile(source) as archive:
                names = archive.namelist()
        except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError):
            return FileType.ARCHIVE
        # A list, not a generator: the content-types scan below consumes the
        # stream, and a generator would leave the root-part scan an exhausted
        # continuation -- so every package that stored ``[Content_Types].xml``
        # after its family parts (real XLSX files do) degraded into a plain
        # archive. Observed with a library-generated workbook, 2026-10-19.
        lowered = [name.lower() for name in names]
        has_content_types = any(n == OOXML_CONTENT_TYPES_ENTRY.lower() for n in lowered)
        if not has_content_types:
            return FileType.ARCHIVE
        if any(n.startswith(OOXML_FAMILY_PREFIXES) for n in lowered):
            return FileType.OOXML
        return FileType.ARCHIVE

    def _confirm_legacy_office(self, source) -> FileType:
        """Legacy Office if the CFB container carries a document's own root
        stream; anything else stays refused.

        ``source`` is a seekable byte stream or a path. The compound file
        directory is walked with the project's single bounded CFB parser
        (``malguard.ml.document_features._ole_directory_inventory``), inside
        the shared 16 MiB analysis window; only *directory entry names* are
        read, never stream contents.

        ``WordDocument`` / ``Workbook``/``Book`` / ``PowerPoint Document``
        (plus the PowerPoint-only ``Current User`` stream) decide DOC/XLS/PPT.
        A valid CFB without such a marker is deliberately NOT a legacy Office
        document: other applications ship CFB containers, and a subtype is
        never guessed from the extension.
        """
        if hasattr(source, "read"):
            window = source.read(ANALYSIS_WINDOW)
        else:
            with open(source, "rb") as handle:
                window = handle.read(ANALYSIS_WINDOW)
        inventory = _ole_directory_inventory(window)
        if inventory is None:
            # Malformed, truncated or non-CFB content: refused, never analyzed.
            return FileType.UNKNOWN
        streams = inventory[0]
        stream_set = set(streams)
        if any(
            marker in stream_set
            for markers in _LEGACY_MARKER_NAMES
            for marker in markers
        ):
            return FileType.LEGACY_OFFICE
        # A real CFB without a legacy Office subtype stays refused, too.
        return FileType.UNKNOWN

    def _confirm_msi(self, source) -> FileType:
        """MSI only when the CFB directory carries real database evidence.

        ``.msi`` is a CFB container, but so is every legacy Office document,
        so the CFB magic alone (or the extension alone) never claims the
        family. The project's single bounded CFB walker lists the directory's
        stream names; ``malguard.ml.msi_streams`` then requires *multiple*
        structural indicators -- the database system streams plus a known
        table stream, or the name-mangled layout, or two known tables backed
        by the SummaryInformation property set. Only *names* are read, never
        stream contents, and a Word/XLS/PPT document answers to none of the
        branches. The read window is the family's bounded inspection window
        (``MSI_INSPECTION_WINDOW``): real installer databases embed their
        cabinets first and place the directory beyond the shared 16 MiB
        analysis window, while remaining under the family's 50 MiB upload
        cap.
        """
        from malguard.ml.msi_streams import MSI_INSPECTION_WINDOW

        if hasattr(source, "read"):
            window = source.read(MSI_INSPECTION_WINDOW)
        else:
            with open(source, "rb") as handle:
                window = handle.read(MSI_INSPECTION_WINDOW)
        inventory = _ole_directory_inventory(window)
        if inventory is None:
            # Malformed, truncated or non-CFB content: never guessed into MSI.
            return FileType.UNKNOWN
        identity = msi_identity_from_names(inventory[0], inventory[1])
        return FileType.MSI if identity.confirmed else FileType.UNKNOWN

    def _confirm_elf(self, source) -> FileType:
        """ELF only when the header structure itself validates; else unknown.

        The four magic bytes (7F 45 4C 46) open the question; they are not the
        family claim. Validated here, from the identification area plus the
        executable-header fields only:

        * ``EI_CLASS`` is ELF32 or ELF64 (the parser supports both),
        * ``EI_DATA`` is little- or big-endian (both supported),
        * ``EI_VERSION`` is 1 (the ELF spec requires it),
        * ``e_type`` is a supported basic type
          (ET_REL/ET_EXEC/ET_DYN/ET_CORE; anything else -- ET_NONE, OS- or
          processor-specific ranges -- is refused as unsupported rather than
          guessed),
        * ``e_ehsize`` is at least the class's ELF-header size and no larger
          than the file itself.

        Anything failing these checks is refused with an honest reason rather
        than routed somewhere else. Only the first 64 bytes of the stream are
        read; the bytes are validated, never executed or decompiled.
        """
        try:
            if hasattr(source, "read"):
                header = source.read(64)
            else:
                with open(source, "rb") as handle:
                    header = handle.read(64)
        except OSError:
            return FileType.UNKNOWN
        return FileType.ELF if validate_elf_header(header) else FileType.UNKNOWN

    def _confirm_macho(self, source) -> FileType:
        """Mach-O/fat only when enough structure validates; else unknown.

        Magic bytes are not enough. A thin Mach-O must have a readable header
        with supported class/endian/filetype and ncmds/sizeofcmds within bounds.
        A fat container must have a valid arch table with bounded, in-range,
        non-overlapping slices whose headers also validate as thin Mach-O.
        Only bounded bytes are read.
        """
        from malguard.analyzers.macho.parser import classify_macho_source

        try:
            kind = classify_macho_source(source)
        except OSError:
            return FileType.UNKNOWN
        return FileType.MACHO if kind is not None else FileType.UNKNOWN

    def _result(
        self, file_type: FileType, ext: str, magic: bytes, size: int
    ) -> ValidationResult:
        valid = file_type is not FileType.UNKNOWN
        return ValidationResult(
            valid=valid,
            file_type=file_type.value,
            mime_type=self._detect_mime(ext, magic),
            extensions=[ext] if ext else [],
            error=None if valid else self._reason(file_type, ext, magic, size),
        )

    @staticmethod
    def _reason(file_type: FileType, ext: str, magic: bytes, size: int) -> str:
        """A machine-readable reason; the API surfaces it on the 422."""
        if size == 0:
            return "empty upload: no content to identify"
        if magic[:4] == b"\x7fELF":
            return (
                "ELF magic is present but the ELF header fails structural "
                "validation (unreadable/unsupported EI_CLASS, unsupported "
                "EI_DATA, EI_VERSION != 1, unsupported e_type, or an "
                "e_ehsize inconsistent with the declared class); a valid-looking "
                "magic alone does not claim the ELF family"
            )
        if ext in PDF_EXTENSIONS:
            return (
                "content does not begin with a PDF header (%PDF); refusing to "
                f"treat a {ext} file with no PDF signature as a PDF"
            )
        if ext in MSI_EXTENSIONS:
            return (
                "content is not a Windows Installer database (a CFB container "
                "whose directory must carry the MSI database system streams "
                "such as _Tables/_StringPool plus recognizable table streams, "
                "the name-mangled layout, or two known table streams backed by "
                "the SummaryInformation property set); refusing to treat an "
                f"{ext} file with no MSI database evidence as an MSI"
            )
        if ext in PE_EXTENSIONS:
            return (
                f"content does not carry a PE (MZ) header; refusing to treat a {ext} "
                "file with no PE signature as a PE"
            )
        if ext in APK_EXTENSIONS:
            return (
                f"content is not a ZIP container with an Android package structure; "
                f"refusing to treat a {ext} file as an APK"
            )
        if ext in ODF_EXTENSIONS:
            return (
                "content is not a ZIP package with a recognized OpenDocument structure; "
                "an OpenDocument mimetype or ODF content.xml plus manifest is required"
            )
        if ext in RTF_EXTENSIONS:
            return (
                "content does not begin with a Rich Text Format header ({\\rtf1); "
                "refusing to treat a non-RTF file as an RTF document"
            )
        if ext in OOXML_EXTENSIONS:
            return (
                f"content is not a ZIP package with an Office Open XML structure "
                f"([Content_Types].xml and a word/xl/ppt package root); refusing "
                f"to treat a {ext} file with no OOXML package structure as an "
                "Office document"
            )
        if ext in LEGACY_OFFICE_EXTENSIONS:
            return (
                f"content is not an OLE compound file carrying a legacy Office "
                f"document structure (CFB signature D0 CF 11 E0 and a "
                f"WordDocument/Workbook/PowerPoint Document root stream); "
                f"refusing to treat a {ext} file with no legacy Office package "
                "structure as an Office document"
            )
        if ext in ELF_EXTENSIONS:
            return (
                f"content is not a structurally valid ELF file (ELF magic "
                f"7F 45 4C 46 with a consistent EI_CLASS/EI_DATA/EI_VERSION "
                f"identification and a parseable ELF header); refusing to "
                f"treat a {ext} file whose body is not an ELF binary as one"
            )
        macho_magics = FileTypeDetector.MAGIC_MACHO_THIN + FileTypeDetector.MAGIC_MACHO_FAT
        if ext in MACHO_EXTENSIONS or magic.startswith(macho_magics):
            return (
                "content is not a structurally valid Mach-O or fat/universal "
                "binary (supported thin/fat magic, readable header/arch table, "
                "bounded load commands and slice offsets/sizes); refusing to "
                "treat it as Mach-O"
            )
        if ext in ARCHIVE_EXTENSIONS:
            return f"content carries no archive signature; refusing to treat as {ext} archive"
        if not magic:
            return f"unrecognised content for extension {ext or '<none>'}"
        return f"unrecognised content signature for extension {ext or '<none>'}"

    def _read_magic(self, file_path: Path) -> bytes:
        try:
            with open(file_path, "rb") as f:
                return f.read(8)
        except OSError:
            return b""

    def _detect_mime(self, ext: str, magic: bytes) -> str:
        if ext in PE_EXTENSIONS or ext in MSI_EXTENSIONS:
            return "application/x-msdownload" if ext in PE_EXTENSIONS else "application/x-msi"
        if ext in PDF_EXTENSIONS:
            return "application/pdf"
        if ext in RTF_EXTENSIONS:
            return "application/rtf"
        if ext in ODF_EXTENSIONS:
            return {
                ".odt": "application/vnd.oasis.opendocument.text",
                ".ott": "application/vnd.oasis.opendocument.text-template",
                ".odm": "application/vnd.oasis.opendocument.text-master",
                ".oth": "application/vnd.oasis.opendocument.text-web",
                ".ods": "application/vnd.oasis.opendocument.spreadsheet",
                ".ots": "application/vnd.oasis.opendocument.spreadsheet-template",
                ".odp": "application/vnd.oasis.opendocument.presentation",
                ".otp": "application/vnd.oasis.opendocument.presentation-template",
                ".odg": "application/vnd.oasis.opendocument.graphics",
                ".otg": "application/vnd.oasis.opendocument.graphics-template",
                ".odf": "application/vnd.oasis.opendocument.formula",
            }.get(ext, "application/octet-stream")
        if ext in LEGACY_OFFICE_EXTENSIONS:
            legacy_mime = {
                ".doc": "application/msword",
                ".xls": "application/vnd.ms-excel",
                ".ppt": "application/vnd.ms-powerpoint",
            }
            return legacy_mime.get(ext, "application/octet-stream")
        if ext in ELF_EXTENSIONS:
            return {
                ".elf": "application/x-executable",
                ".so": "application/x-sharedlib",
            }.get(ext, "application/octet-stream")
        if ext in ARCHIVE_EXTENSIONS:
            return {
                ".zip": "application/zip",
                ".rar": "application/vnd.rar",
                ".7z": "application/x-7z-compressed",
                ".tar": "application/x-tar",
                ".gz": "application/gzip",
            }.get(ext, "application/octet-stream")
        if ext in SCRIPT_EXTENSIONS:
            return {
                ".ps1": "text/x-powershell",
                ".bat": "text/x-bat",
                ".cmd": "text/x-bat",
                ".vbs": "text/x-vbs",
                ".js": "text/javascript",
                ".jse": "text/javascript",
                ".wsf": "text/x-wsf",
            }.get(ext, "text/plain")
        if ext in APK_EXTENSIONS:
            return "application/vnd.android.package-archive"
        if ext in MACHO_EXTENSIONS or magic.startswith(
            self.MAGIC_MACHO_THIN + self.MAGIC_MACHO_FAT
        ):
            return "application/x-mach-binary"
        if ext in OOXML_EXTENSIONS:
            ooxml_mime = {
                ".docx": (
                    "application/vnd.openxmlformats-officedocument"
                    ".wordprocessingml.document"
                ),
                ".docm": "application/vnd.ms-word.document.macroEnabled.12",
                ".xlsx": (
                    "application/vnd.openxmlformats-officedocument"
                    ".spreadsheetml.sheet"
                ),
                ".xlsm": "application/vnd.ms-excel.sheet.macroEnabled.12",
                ".pptx": (
                    "application/vnd.openxmlformats-officedocument"
                    ".presentationml.presentation"
                ),
                ".pptm": "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
            }
            return ooxml_mime.get(ext, "application/octet-stream")
        return "application/octet-stream"


file_type_detector = FileTypeDetector()
