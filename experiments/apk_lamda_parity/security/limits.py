"""Security limits for the LAMDA APK feature parity adapter.

All limits are defensive: malformed or adversarial APKs must not be able to
exhaust memory, CPU, or disk. These limits mirror the spirit of the existing
MalGuard ``malguard.security.limits`` module but are independent so the
experimental adapter stays isolated from production code.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ApkSecurityLimits:
    """Resource and safety limits for untrusted APK input."""

    # Maximum APK file size in bytes (50 MB).
    max_file_size: int = 50 * 1024 * 1024

    # Maximum number of ZIP entries in the APK archive.
    max_zip_entries: int = 10_000

    # Maximum total decompressed size of all ZIP entries (200 MB).
    max_decompressed_size: int = 200 * 1024 * 1024

    # Maximum size of any single decompressed entry (100 MB).
    max_single_entry_size: int = 100 * 1024 * 1024

    # Maximum number of smali/DALVIK instructions to scan per APK.
    max_instructions_scanned: int = 5_000_000

    # Parser timeout in seconds (androguard parsing + token extraction).
    parser_timeout_seconds: int = 300

    # Maximum number of unique tokens to extract per APK.
    max_tokens_per_apk: int = 100_000

    # Allowed APK file extensions.
    allowed_extensions: frozenset[str] = frozenset({".apk"})

    # Blocked path traversal patterns in ZIP entry names.
    blocked_path_patterns: frozenset[str] = frozenset({"..", "\\", "//"})


DEFAULT_LIMITS = ApkSecurityLimits()
