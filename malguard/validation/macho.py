"""Bounded structural validation for Mach-O thin/fat binaries (Phase 9)."""

from __future__ import annotations

from pathlib import Path

from malguard.analyzers.macho.parser import (
    FAT_MAGICS,
    THIN_MAGICS,
    parse_macho,
)
from malguard.validation.result import (
    CheckOutcome,
    StructuralStatus,
    StructuralValidationResult,
)

VALIDATOR_NAME = "macho_structural"
VALIDATOR_VERSION = "1"


def _validator_id() -> str:
    return f"{VALIDATOR_NAME}@{VALIDATOR_VERSION}"


def validate_macho_structure(path: Path, *, data: bytes | None = None, **_: object) -> StructuralValidationResult:
    checks: list[CheckOutcome] = []
    try:
        buf = data if data is not None else path.read_bytes()
    except OSError as exc:
        return StructuralValidationResult(
            file_type="macho",
            status=StructuralStatus.INDETERMINATE,
            validator=_validator_id(),
            complete=False,
            reason=f"file could not be read: {type(exc).__name__}",
        )

    if len(buf) < 4:
        return StructuralValidationResult(
            file_type="macho",
            status=StructuralStatus.INVALID,
            validator=_validator_id(),
            checks=(CheckOutcome("file_size", False, "file smaller than Mach-O magic"),),
        )

    magic = int.from_bytes(buf[:4], "big")
    if magic not in THIN_MAGICS and magic not in FAT_MAGICS:
        return StructuralValidationResult(
            file_type="macho",
            status=StructuralStatus.INVALID,
            validator=_validator_id(),
            checks=(CheckOutcome("magic", False, "missing supported Mach-O/fat magic"),),
        )
    checks.append(CheckOutcome("magic", True, "supported Mach-O/fat magic present"))

    result = parse_macho(buf)
    if result.errors and not result.analyzed_slices and result.thin is None:
        checks.append(CheckOutcome("structure", False, "; ".join(result.errors[:2])))
        return StructuralValidationResult(
            file_type="macho",
            status=StructuralStatus.INVALID,
            validator=_validator_id(),
            checks=tuple(checks),
        )

    if result.kind == "thin":
        thin = result.thin
        if thin is None:
            checks.append(CheckOutcome("thin_header", False, "thin header missing"))
        else:
            checks.append(CheckOutcome("thin_header", True, f"{'64' if thin.is_64 else '32'}-bit header parsed"))
            checks.append(CheckOutcome("load_commands", True, f"{thin.ncmds} load commands within bounds"))
            if thin.errors:
                checks.append(CheckOutcome("load_command_integrity", False, "; ".join(thin.errors[:2])))
            else:
                checks.append(CheckOutcome("load_command_integrity", True, "load command walk completed"))
    elif result.kind == "fat":
        checks.append(CheckOutcome("fat_header", True, f"{len(result.slices)} fat arch entries parsed"))
        valid_slices = [s for s in result.slices if s.status == "supported" or any(a.offset == s.offset and a.size == s.size for a in result.analyzed_slices)]
        malformed = [s for s in result.slices if s.status == "invalid"]
        if malformed and not result.analyzed_slices:
            checks.append(CheckOutcome("fat_slices", False, f"{len(malformed)} malformed/unreadable slices"))
        else:
            checks.append(CheckOutcome("fat_slices", True, f"{len(result.analyzed_slices)} supported slice(s) analyzed"))
        if malformed:
            checks.append(CheckOutcome("fat_malformed_slices", True, f"{len(malformed)} malformed slice(s) reported"))
    else:
        checks.append(CheckOutcome("structure", False, "unknown Mach-O container kind"))

    failed = [c for c in checks if not c.passed]
    if failed:
        return StructuralValidationResult(
            file_type="macho",
            status=StructuralStatus.INVALID,
            validator=_validator_id(),
            checks=tuple(checks),
        )

    return StructuralValidationResult(
        file_type="macho",
        status=StructuralStatus.VALIDATED,
        validator=_validator_id(),
        checks=tuple(checks),
    )
