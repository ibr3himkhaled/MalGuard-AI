from __future__ import annotations

from pathlib import Path

from malguard.common.constants import (
    APK_EXTENSIONS,
    ARCHIVE_EXTENSIONS,
    MSI_EXTENSIONS,
    PDF_EXTENSIONS,
    PE_EXTENSIONS,
    SCRIPT_EXTENSIONS,
    FileType,
)
from malguard.common.types import ValidationResult


class FileTypeDetector:
    MAGIC_PE = {b"MZ"}
    MAGIC_PDF = {b"%PDF"}
    MAGIC_ZIP = {b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"}
    MAGIC_RAR = {b"Rar!\x1a\x07"}
    MAGIC_7Z = {b"7z\xbc\xaf\x27\x1c"}
    MAGIC_GZ = {b"\x1f\x8b"}
    MAGIC_TAR = {b"ustar", b"ustar\x00"}
    MAGIC_APK_SIG = {b"PK\x03\x04"}

    def detect(self, file_path: Path) -> ValidationResult:
        ext = file_path.suffix.lower()
        magic = self._read_magic(file_path)
        mime_type = self._detect_mime(ext, magic)
        file_type = self._classify(ext, magic)

        return ValidationResult(
            valid=file_type != FileType.UNKNOWN,
            file_type=file_type.value,
            mime_type=mime_type,
            extensions=[ext] if ext else [],
        )

    def detect_from_bytes(self, data: bytes, filename: str) -> ValidationResult:
        ext = Path(filename).suffix.lower()
        magic = data[:8]
        mime_type = self._detect_mime(ext, magic)
        file_type = self._classify(ext, magic)

        return ValidationResult(
            valid=file_type != FileType.UNKNOWN,
            file_type=file_type.value,
            mime_type=mime_type,
            extensions=[ext] if ext else [],
        )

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
        return "application/octet-stream"

    def _classify(self, ext: str, magic: bytes) -> FileType:
        if ext in PE_EXTENSIONS or ext in MSI_EXTENSIONS:
            return FileType.PE
        if ext in SCRIPT_EXTENSIONS:
            return FileType.SCRIPT
        if ext in ARCHIVE_EXTENSIONS:
            return FileType.ARCHIVE
        if ext in PDF_EXTENSIONS:
            return FileType.PDF
        if ext in APK_EXTENSIONS:
            return FileType.APK
        return self._classify_by_magic(magic)

    def _classify_by_magic(self, magic: bytes) -> FileType:
        if magic[:2] in self.MAGIC_PE:
            return FileType.PE
        if magic[:4] == b"%PDF":
            return FileType.PDF
        if magic[:4] in self.MAGIC_ZIP:
            return FileType.ARCHIVE
        if magic[:7] in self.MAGIC_RAR:
            return FileType.ARCHIVE
        if magic[:6] in self.MAGIC_7Z:
            return FileType.ARCHIVE
        if magic[:2] in self.MAGIC_GZ:
            return FileType.ARCHIVE
        return FileType.UNKNOWN


file_type_detector = FileTypeDetector()
