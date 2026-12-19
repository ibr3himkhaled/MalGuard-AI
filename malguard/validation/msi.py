"""Structural validation for Windows Installer packages (.msi).

An MSI is a compound file, but not every compound file is an installer: the
database must carry the three streams every MSI storage has plus at least one
table. Same shape as the PE and ELF validators - named checks, a demonstrated
failure that names the check, and INDETERMINATE when the container itself
cannot be read.
"""

from __future__ import annotations

from pathlib import Path

from malguard.validation.result import (
    CheckOutcome,
    StructuralStatus,
    StructuralValidationResult,
)

VALIDATOR_NAME = "msi_structural"
VALIDATOR_VERSION = "1"

CFB_SIGNATURE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"

#: Streams every MSI database carries. The directory reader lowercases names.
_REQUIRED_STREAMS = ("_tables", "_stringpool", "_stringdata")


def _validator_id() -> str:
    return f"{VALIDATOR_NAME}_v{VALIDATOR_VERSION}"


def _invalid(check: CheckOutcome, checks: list[CheckOutcome]) -> StructuralValidationResult:
    checks.append(check)
    return StructuralValidationResult(
        file_type="msi",
        status=StructuralStatus.INVALID,
        validator=_validator_id(),
        checks=tuple(checks),
    )


def _indeterminate(reason: str, checks: list[CheckOutcome]) -> StructuralValidationResult:
    return StructuralValidationResult(
        file_type="msi",
        status=StructuralStatus.INDETERMINATE,
        validator=_validator_id(),
        reason=reason,
        checks=tuple(checks),
    )


def validate_msi_structure(
    path: Path,
    *,
    data: bytes | None = None,
    context: object | None = None,
) -> StructuralValidationResult:
    """Validate the compound file and the tables an installer must carry."""
    from malguard.analyzers.legacy_office.package import inspect_cfb_file

    checks: list[CheckOutcome] = []
    try:
        summary = inspect_cfb_file(Path(path), data=data)
    except OSError as exc:
        return _indeterminate(
            f"the package could not be read: {type(exc).__name__}", checks
        )

    if not summary.signature_valid:
        return _invalid(
            CheckOutcome(
                "cfb_signature",
                False,
                "the upload does not start with the OLE compound-file signature",
            ),
            checks,
        )
    checks.append(
        CheckOutcome("cfb_signature", True, "OLE compound-file signature present")
    )

    if not summary.directory_readable:
        return _indeterminate(
            "the compound-file directory could not be walked; the stream "
            "inventory is unverified",
            checks,
        )
    streams = {str(name).lower() for name in summary.streams}
    checks.append(
        CheckOutcome(
            "cfb_directory",
            True,
            f"{len(summary.streams)} stream(s) and {len(summary.storages)} "
            "storage(s) read from the directory",
        )
    )

    missing = [name for name in _REQUIRED_STREAMS if name not in streams]
    if missing:
        return _invalid(
            CheckOutcome(
                "msi_database",
                False,
                "the database streams an installer must carry are missing: "
                + ", ".join(missing),
            ),
            checks,
        )
    checks.append(
        CheckOutcome(
            "msi_database",
            True,
            "the _Tables, _StringPool and _StringData streams are present",
        )
    )

    # The two \x05-prefixed streams are property sets, not database tables.
    _PROPERTY_SETS = {"\x05summaryinformation", "\x05documentinformation"}
    tables = sorted(
        name
        for name in streams
        if not name.startswith("_") and name not in _PROPERTY_SETS
    )
    if not tables:
        return _invalid(
            CheckOutcome(
                "msi_tables",
                False,
                "the database carries no table stream; an installer database "
                "with no tables describes no installation",
            ),
            checks,
        )
    checks.append(
        CheckOutcome(
            "msi_tables",
            True,
            f"{len(tables)} table stream(s) present: {', '.join(tables[:5])}"
            + ("..." if len(tables) > 5 else ""),
        )
    )

    return StructuralValidationResult(
        file_type="msi",
        status=StructuralStatus.VALIDATED,
        validator=_validator_id(),
        checks=tuple(checks),
    )
