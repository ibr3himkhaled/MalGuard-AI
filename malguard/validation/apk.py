"""Structural validation for APK files and generic ZIP containers (M10 WS-C).

Two deliberately distinct levels:

* :func:`validate_zip_container` -- "is this a structurally sound, bounded
  ZIP container?" (central directory, entry-name safety, entry counts,
  declared sizes, compression ratios, bounded CRC verification).
* :func:`validate_apk` -- "is this a structurally sound Android *package*?"
  everything from the container level, plus the exact
  ``AndroidManifest.xml`` entry rules (presence, uniqueness, readable
  binary-XML container header).

Honesty rules:

* A manifest entry named ``AndroidManifest.xml`` alone proves nothing; its
  payload must be readable and carry the AXML chunk header. It is checked
  to **container level only** -- the XML inside is *not* parsed (the
  Android-specific XML parser is deliberately not used), and this
  limitation is stated in the check evidence rather than hidden.
* Parser-unavailable capability limits are explicit: if the ZIP machinery
  is not importable the level becomes ``UNSUPPORTED``, never ``INVALID``.
* Structural validity is not benignness. Traversal-style member names are
  recorded as evidence but do not turn a structurally valid ZIP into
  INVALID; they are a provenance note for downstream security consumers.
* Resource use is bounded *before* expensive traversal: entry counts and
  declared sizes come from the central directory; byte verification runs
  smallest-first within an explicit budget and never decompresses nested
  archives.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

from config.settings import settings
from malguard.security.limits import is_safe_archive_member_name
from malguard.validation.result import (
    CheckOutcome,
    StructuralStatus,
    StructuralValidationResult,
)

VALIDATOR_NAME = "apk_structural"
VALIDATOR_VERSION = "1"

#: The one Android-mandatory entry, with the exact case-sensitive name the
#: detector already requires. ZIP names are case-sensitive; "proving" an APK
#: from a case-variant name would be fabrication.
MANIFEST_NAME = "AndroidManifest.xml"

#: AXML manifest container header: ``ResChunk_header`` little-endian
#: ``type=0x0003 (RES_XML_TYPE), headerSize=0x0008``. We check the container
#: header only; we do not parse the XML payload.
AXML_HEADER = b"\x03\x00\x08\x00"

#: Bounded byte-verification budget: smallest entries first, each no larger
#: than ``_CRC_MAX_ENTRY`` bytes, at most ``_CRC_BUDGET_BYTES`` read in total.
_CRC_BUDGET_BYTES = 8 * 1024 * 1024
_CRC_MAX_ENTRY = 1024 * 1024

#: Bound for reading one manifest payload.
MANIFEST_READ_BOUND = 2 * 1024 * 1024

_ZIP_LOCAL_HEADER = b"PK\x03\x04"


def _failed_central_directory(path: Path, exc: Exception) -> StructuralValidationResult:
    evidence = "central directory could not be read"
    # Distinguish "no ZIP signature at all" from "signature, damaged directory".
    try:
        with open(path, "rb") as handle:
            head = handle.read(4)
    except OSError:
        head = b""
    if not head:
        evidence = "file is empty or unreadable"
    elif head == _ZIP_LOCAL_HEADER:
        evidence = (
            "ZIP local-file-header signature present, but the central "
            f"directory is damaged or absent ({type(exc).__name__})"
        )
    return StructuralValidationResult(
        file_type="zip",
        status=StructuralStatus.INVALID,
        validator=_validator_id("zip_container"),
        checks=(
            CheckOutcome("central_directory", False, evidence),
            CheckOutcome("entry_name_safety", False, "no readable central directory"),
            CheckOutcome("entry_count_within_bounds", False, "no readable central directory"),
        ),
    )


def _bounded_crc_checks(
    zf: zipfile.ZipFile,
    infos: list[zipfile.ZipInfo],
    checks: list[CheckOutcome],
) -> None:
    """Verify CRCs of small entries within an explicit read budget."""
    readable = [i for i in infos if i.file_size <= _CRC_MAX_ENTRY]
    verified = skipped = 0
    spent = 0
    encrypted = 0
    for info in sorted(readable, key=lambda i: (i.file_size, i.filename)):
        if spent + info.file_size > _CRC_BUDGET_BYTES:
            skipped = len(readable) - verified
            break
        try:
            with zf.open(info) as member:
                verified_size = 0
                remaining = info.file_size
                while remaining > 0:
                    chunk = member.read(min(remaining, 1024 * 1024))
                    if not chunk:
                        break
                    verified_size += len(chunk)
                    remaining -= len(chunk)
            _ = verified_size
            spent += info.file_size
            verified += 1
        except zipfile.BadZipFile:
            checks.append(
                CheckOutcome(
                    "entry_integrity",
                    False,
                    f"CRC mismatch in entry {info.filename!r}",
                )
            )
            return
        except RuntimeError:
            encrypted += 1
    if verified + skipped == len(readable) and skipped == 0 and encrypted == 0:
        checks.append(
            CheckOutcome(
                "entry_integrity",
                True,
                f"CRC verified for all {verified} verifiable entries",
            )
        )
    else:
        oversize = len(infos) - len(readable)
        checks.append(
            CheckOutcome(
                "entry_integrity",
                True,
                f"CRC verified for {verified} entries within the "
                f"{_CRC_BUDGET_BYTES // (1024 * 1024)} MiB budget; "
                f"{skipped} deferred past the budget, {oversize} over the "
                f"{_CRC_MAX_ENTRY // 1024} KiB per-entry bound, "
                f"{encrypted} encrypted",
            )
        )


def validate_zip_container(
    path: Path, file_type: str = "zip", *, max_entries: int | None = None
) -> StructuralValidationResult:
    """Zip-container-level checks (no Android semantics).

    ``max_entries`` defaults to the generic archive budget. The APK caller
    passes its own ceiling: a real package carries thousands of resource
    entries, and the generic budget would call a normal APK unreadable.
    """
    validator_id = _validator_id("zip_container")
    limit_entries = (
        settings.max_archive_entries if max_entries is None else max_entries
    )
    try:
        try:
            zf = zipfile.ZipFile(path)
        except zipfile.BadZipFile as exc:
            return _failed_central_directory(path, exc)
        except ImportError:
            return StructuralValidationResult(
                file_type=file_type,
                status=StructuralStatus.UNSUPPORTED,
                validator=validator_id,
                parser_available=False,
                reason="ZIP container machinery is unavailable in this environment",
            )
    except OSError as exc:
        return StructuralValidationResult(
            file_type=file_type,
            status=StructuralStatus.INDETERMINATE,
            validator=validator_id,
            complete=False,
            reason=f"file could not be opened: {type(exc).__name__}",
        )

    checks: list[CheckOutcome] = []
    try:
        with zf:
            infos = zf.infolist()
            names = [i.filename for i in infos]
            if not names:
                checks.append(
                    CheckOutcome(
                        "central_directory", False, "archive contains zero entries"
                    )
                )
                return StructuralValidationResult(
                    file_type=file_type,
                    status=StructuralStatus.INVALID,
                    validator=validator_id,
                    checks=tuple(checks),
                )
            checks.append(
                CheckOutcome(
                    "central_directory",
                    True,
                    f"{len(names)} entries listed by the central directory",
                )
            )

            # -- bounds, checked before any byte decompression ----------------
            if len(names) > limit_entries:
                checks.append(
                    CheckOutcome(
                        "entry_count_within_bounds",
                        False,
                        f"{len(names)} entries exceed the configured "
                        f"{limit_entries}-entry bound",
                    )
                )
            else:
                checks.append(
                    CheckOutcome(
                        "entry_count_within_bounds",
                        True,
                        f"{len(names)} entries within the "
                        f"{limit_entries}-entry bound",
                    )
                )

            declared_total = sum(max(i.file_size, 0) for i in infos)
            if declared_total > settings.max_total_extracted_bytes:
                checks.append(
                    CheckOutcome(
                        "declared_size_within_bounds",
                        False,
                        f"declared uncompressed total ({declared_total} bytes) "
                        "exceeds the configured extraction ceiling",
                    )
                )
            else:
                checks.append(
                    CheckOutcome(
                        "declared_size_within_bounds",
                        True,
                        f"declared uncompressed total is {declared_total} bytes",
                    )
                )

            try:
                raw_size = path.stat().st_size
            except OSError:
                raw_size = 0
            # Same policy constant as
            # malguard.security.limits.is_within_decompression_ratio, read
            # here so a running analysis pays no cross-module snapshot cost
            # and tests can bound it deterministically.
            if raw_size and declared_total / raw_size > settings.max_decompression_ratio:
                checks.append(
                    CheckOutcome(
                        "compression_ratio_within_bounds",
                        False,
                        f"declared decompression exceeds the configured "
                        f"{settings.max_decompression_ratio}x bound for the "
                        "archive size",
                    )
                )
            else:
                checks.append(
                    CheckOutcome(
                        "compression_ratio_within_bounds",
                        True,
                        "declared decompression stays within the configured bound",
                    )
                )

            # -- member-name safety (provenance, not validity) ------------------
            unsafe = [n for n in names if not is_safe_archive_member_name(n)]
            if unsafe:
                checks.append(
                    CheckOutcome(
                        "entry_name_safety",
                        True,
                        f"{len(unsafe)} member name(s) resolve outside the "
                        "extraction root; recorded as provenance, not validity",
                    )
                )
            else:
                checks.append(
                    CheckOutcome(
                        "entry_name_safety",
                        True,
                        "all member names resolve inside the extraction root",
                    )
                )

            # -- duplicates (provenance at zip level) ----------------------------
            duplicate_count = len(names) - len(set(names))
            if duplicate_count:
                checks.append(
                    CheckOutcome(
                        "duplicate_entries",
                        True,
                        f"{duplicate_count} duplicated member name(s); ZIP allows "
                        "duplicates, consumers must treat them as ambiguous",
                    )
                )
            else:
                checks.append(
                    CheckOutcome(
                        "duplicate_entries",
                        True,
                        "no duplicated member names",
                    )
                )

            # -- bounded byte verification ---------------------------------------
            _bounded_crc_checks(zf, infos, checks)

    except OSError as exc:
        return StructuralValidationResult(
            file_type=file_type,
            status=StructuralStatus.INDETERMINATE,
            validator=validator_id,
            complete=False,
            reason=f"container inspection interrupted: {type(exc).__name__}",
            checks=tuple(checks),
        )

    failed = [c for c in checks if not c.passed]
    return StructuralValidationResult(
        file_type=file_type,
        status=StructuralStatus.INVALID if failed else StructuralStatus.VALIDATED,
        validator=validator_id,
        checks=tuple(checks),
    )


def _manifest_checks(
    zf: zipfile.ZipFile,
    names: list[str],
    checks: list[CheckOutcome],
) -> None:
    """Android-package-level checks layered on a validated container."""
    exact = [n for n in names if n == MANIFEST_NAME]
    if not exact:
        case_variants = [n for n in names if n.lower() == MANIFEST_NAME.lower()]
        evidence = "no AndroidManifest.xml entry in the archive"
        if case_variants:
            evidence += (
                "; case-variant name(s) found, but ZIP names are "
                "case-sensitive and the exact name is required"
            )
        checks.append(CheckOutcome("manifest_present", False, evidence))
        return
    checks.append(
        CheckOutcome("manifest_present", True, f"exact entry {MANIFEST_NAME!r} present")
    )

    if len(exact) > 1:
        checks.append(
            CheckOutcome(
                "manifest_unique",
                False,
                f"{len(exact)} entries named {MANIFEST_NAME!r}; a duplicated "
                "manifest makes package identity ambiguous",
            )
        )
    else:
        checks.append(
            CheckOutcome(
                "manifest_unique",
                True,
                "manifest entry name occurs exactly once",
            )
        )

    try:
        manifest_info = zf.getinfo(MANIFEST_NAME)
        with zf.open(manifest_info) as member:
            payload = member.read(MANIFEST_READ_BOUND + 1)
    except RuntimeError:
        checks.append(
            CheckOutcome(
                "manifest_payload",
                False,
                f"{MANIFEST_NAME} entry is unreadable (encrypted or unsupported)",
            )
        )
    except (zipfile.BadZipFile, OSError) as exc:
        checks.append(
            CheckOutcome(
                "manifest_payload",
                False,
                f"{MANIFEST_NAME} entry could not be read: {type(exc).__name__}",
            )
        )
    else:
        if not payload:
            checks.append(
                CheckOutcome("manifest_payload", False, "manifest entry is empty")
            )
        elif len(payload) > MANIFEST_READ_BOUND:
            checks.append(
                CheckOutcome(
                    "manifest_payload",
                    False,
                    f"manifest entry exceeds the {MANIFEST_READ_BOUND}-byte "
                    "validation bound",
                )
            )
        elif not payload.startswith(AXML_HEADER):
            checks.append(
                CheckOutcome(
                    "manifest_payload",
                    False,
                    "manifest payload does not carry the AXML chunk header; "
                    "not a compiled Android binary XML container",
                )
            )
        else:
            checks.append(
                CheckOutcome(
                    "manifest_payload",
                    True,
                    "AXML container header valid (type 0x0003, header size 8); "
                    "XML content is deliberately not parsed at this level",
                )
            )


def validate_apk(path: Path) -> StructuralValidationResult:
    """Full Android-package structural validation (container + manifest)."""
    try:
        zf_probe = zipfile.ZipFile(path)
        zf_probe.close()
    except zipfile.BadZipFile as exc:
        return _failed_central_directory(path, exc)
    except ImportError:
        return StructuralValidationResult(
            file_type="apk",
            status=StructuralStatus.UNSUPPORTED,
            validator=_validator_id(),
            parser_available=False,
            reason="ZIP container machinery is unavailable in this environment",
        )
    except OSError as exc:
        return StructuralValidationResult(
            file_type="apk",
            status=StructuralStatus.INDETERMINATE,
            validator=_validator_id(),
            complete=False,
            reason=f"file could not be opened: {type(exc).__name__}",
        )

    container = validate_zip_container(
        path,
        max_entries=getattr(
            settings, "max_apk_archive_entries", settings.max_archive_entries
        ),
    )
    if container.status is not StructuralStatus.VALIDATED:
        # Container failure is package failure; carry the honest evidence.
        if container.status is StructuralStatus.INVALID:
            return StructuralValidationResult(
                file_type="apk",
                status=StructuralStatus.INVALID,
                validator=_validator_id(),
                checks=tuple(container.checks),
            )
        return StructuralValidationResult(
            file_type="apk",
            status=container.status,
            validator=_validator_id(),
            parser_available=container.parser_available,
            complete=container.complete,
            reason=container.reason,
            checks=tuple(container.checks),
        )

    checks: list[CheckOutcome] = list(container.checks)
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            _manifest_checks(zf, names, checks)
    except (OSError, zipfile.BadZipFile) as exc:
        return StructuralValidationResult(
            file_type="apk",
            status=StructuralStatus.INDETERMINATE,
            validator=_validator_id(),
            complete=False,
            reason=f"manifest stage interrupted: {type(exc).__name__}",
            checks=tuple(checks),
        )

    failed = [c for c in checks if not c.passed]
    return StructuralValidationResult(
        file_type="apk",
        status=StructuralStatus.INVALID if failed else StructuralStatus.VALIDATED,
        validator=_validator_id(),
        checks=tuple(checks),
    )


def _validator_id(level: str = "apk") -> str:
    return f"{VALIDATOR_NAME}_{level}_v{VALIDATOR_VERSION}"
