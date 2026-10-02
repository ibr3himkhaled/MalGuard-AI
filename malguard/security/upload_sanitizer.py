from __future__ import annotations

import re
from pathlib import Path

from config.settings import settings
from malguard.common.constants import ALL_EXTENSIONS
from malguard.core.exceptions import FileTooLarge, PathTraversalDetected

_PATH_TRAVERSAL_PATTERN = re.compile(r"(\.\.[/\\])")


def validate_file_extension(filename: str) -> str | None:
    ext = Path(filename).suffix.lower()
    if ext not in ALL_EXTENSIONS:
        from malguard.core.exceptions import FileTypeNotSupported
        raise FileTypeNotSupported(ext)
    return ext


def validate_file_size(data: bytes | bytearray) -> int:
    size = len(data)
    if size > settings.max_upload_bytes:
        raise FileTooLarge(size, settings.max_upload_bytes)
    return size


def validate_filename_safe(filename: str) -> str:
    if _PATH_TRAVERSAL_PATTERN.search(filename):
        raise PathTraversalDetected(filename)
    safe_name = Path(filename).name
    if safe_name != filename:
        raise PathTraversalDetected(filename)
    return safe_name


def sanitize_upload(data: bytes, filename: str) -> tuple[str, int, str]:
    safe_name = validate_filename_safe(filename)
    ext = validate_file_extension(safe_name)
    if ext is None:
        ext = ""
    size = validate_file_size(data)
    return safe_name, size, ext
