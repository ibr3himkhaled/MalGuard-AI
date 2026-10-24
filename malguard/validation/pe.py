"""Structural validation for PE files (M10 WS-D).

Two stages with distinct authority:

1. **Bounded byte prechecks** (no dependencies): DOS header, ``e_lfanew``
   in-file bounds, ``PE\\0\\0`` signature, COFF header presence, optional
   header magic/size consistency, section-table end within the file, and
   section raw pointers within the file. These are *pointer geometry* only
   -- no full PE spec is re-implemented, and nothing here rejects unusual
   but legitimate variants (truncated section tails stay legal, the way
   the Windows loader treats them; zero-based virtual-only sections are
   skipped).
2. **LIEF authoritative check** when the parser is available: a successful
   parse is the format-level interpretation of record; ``parse() -> None``
   is INVALID evidence; a parser *exception* is INDETERMINATE (the
   validation could not complete -- a parser bug is not proof of malformed
   input); LIEF missing is UNSUPPORTED with the bound prechecks carried as
   partial evidence.

Signature detection ("MZ" match) and PE structural validation stay
distinct: a file that is only an MZ prefix cannot be VALIDATED.
"""

from __future__ import annotations

import struct
from pathlib import Path

from malguard.analyzers.pe.context import PEExtractionContext
from malguard.validation.result import (
    CheckOutcome,
    StructuralStatus,
    StructuralValidationResult,
)

VALIDATOR_NAME = "pe_structural"
VALIDATOR_VERSION = "1"

_DOS_MIN_BYTES = 64
_E_LFANEW_OFFSET = 0x3C
_PE_SIGNATURE = b"PE\x00\x00"
_COFF_BYTES = 20
_OPT_HEADER_MAGICS = (0x10B, 0x20B)  # PE32 / PE32+
_SECTION_ENTRY_BYTES = 40
_MAX_SECTIONS_EXAMINED = 96

_PE_ALSO_READABLE = b"MZ"


def _prechecks(
    data: bytes,
    checks: list[CheckOutcome],
) -> None:
    """Run the bounded byte-level prechecks against the file image."""
    if len(data) < _DOS_MIN_BYTES:
        checks.append(
            CheckOutcome(
                "dos_header",
                False,
                f"{len(data)} bytes present; a DOS/PE header needs at least "
                f"{_DOS_MIN_BYTES}",
            )
        )
        return
    if not data.startswith(_PE_ALSO_READABLE):
        checks.append(
            CheckOutcome("dos_header", False, "no MZ signature at offset 0")
        )
        return
    checks.append(CheckOutcome("dos_header", True, "DOS header signature present"))

    (e_lfanew,) = struct.unpack_from("<I", data, _E_LFANEW_OFFSET)
    if not (_DOS_MIN_BYTES <= e_lfanew and e_lfanew + len(_PE_SIGNATURE) <= len(data)):
        checks.append(
            CheckOutcome(
                "e_lfanew_bounds",
                False,
                f"e_lfanew is {e_lfanew}, outside the file image "
                f"({len(data)} bytes)",
            )
        )
        return
    checks.append(
        CheckOutcome("e_lfanew_bounds", True, f"e_lfanew points into the file image ({e_lfanew})")
    )

    if data[e_lfanew : e_lfanew + 4] != _PE_SIGNATURE:
        checks.append(
            CheckOutcome(
                "pe_signature",
                False,
                f"no PE\\0\\0 signature at e_lfanew {e_lfanew}",
            )
        )
        return
    checks.append(CheckOutcome("pe_signature", True, "PE signature present at e_lfanew"))

    coff_end = e_lfanew + 4 + _COFF_BYTES
    if coff_end > len(data):
        checks.append(
            CheckOutcome(
                "coff_header",
                False,
                f"file ends before the COFF header (needs {coff_end} bytes, "
                f"file is {len(data)})",
            )
        )
        return
    machine, num_sections, _ts, _sp, _ns, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, e_lfanew + 4
    )
    checks.append(
        CheckOutcome("coff_header", True, f"COFF header present, machine 0x{machine:04X}")
    )

    if machine == 0:
        checks.append(
            CheckOutcome(
                "machine_declared",
                False,
                "COFF machine field is zero: no valid architecture declared",
            )
        )
        return

    if opt_size:
        opt_end = e_lfanew + 4 + _COFF_BYTES + opt_size
        if opt_end > len(data):
            checks.append(
                CheckOutcome(
                    "optional_header",
                    False,
                    f"declared optional-header size {opt_size} ends at {opt_end}, "
                    f"past EOF ({len(data)})",
                )
            )
            return
        (magic,) = struct.unpack_from("<H", data, e_lfanew + 4 + _COFF_BYTES)
        if magic not in _OPT_HEADER_MAGICS:
            checks.append(
                CheckOutcome(
                    "optional_header",
                    False,
                    f"optional-header magic 0x{magic:04X} is neither PE32 (0x10B) "
                    "nor PE32+ (0x20B)",
                )
            )
            return
        checks.append(
            CheckOutcome(
                "optional_header",
                True,
                "PE32+ magic" if magic == 0x20B else "PE32 magic",
            )
        )
    else:
        # Rare (object files / images with no optional header); not rejected,
        # only noted.
        checks.append(
            CheckOutcome("optional_header", True, "no optional header declared")
        )

    table_end = e_lfanew + 4 + _COFF_BYTES + opt_size + num_sections * _SECTION_ENTRY_BYTES
    if table_end > len(data):
        checks.append(
            CheckOutcome(
                "section_table_bounds",
                False,
                f"section table for {num_sections} entries ends at {table_end}, "
                f"past EOF ({len(data)})",
            )
        )
        return
    checks.append(
        CheckOutcome(
            "section_table_bounds",
            True,
            f"section table for {num_sections} entries ends at {table_end}, "
            f"within the {len(data)}-byte file",
        )
    )

    num_sections = min(num_sections, _MAX_SECTIONS_EXAMINED)
    invalid_section: str | None = None
    examined = 0
    for index in range(num_sections):
        base = e_lfanew + 4 + _COFF_BYTES + opt_size + index * _SECTION_ENTRY_BYTES
        raw_size, raw_pointer = struct.unpack_from("<II", data, base + 16)
        if raw_pointer == 0:
            continue  # virtual-only/BSS-like: no disk-backed extent to bound
        examined += 1
        if raw_pointer >= len(data):
            invalid_section = (
                f"section {index} raw pointer 0x{raw_pointer:X} is beyond EOF"
            )
            break
    if invalid_section:
        checks.append(CheckOutcome("section_bounds", False, invalid_section))
        return
    checks.append(
        CheckOutcome(
            "section_bounds",
            True,
            f"all {examined} disk-backed section pointers lie within the file "
            "(section-tail size truncation remains tolerated, as the loader allows)",
        )
    )


def validate_pe_structure(
    path: Path,
    *,
    data: bytes | None = None,
    context: PEExtractionContext | None = None,
) -> StructuralValidationResult:
    """Run bounded structural checks plus the LIEF authoritative check.

    M18: ``data`` (optional) is the analysis's immutable byte snapshot,
    already read from this exact file by the caller (the worker's shared
    ``PEExtractionContext``). When it is given, nothing here touches the
    filesystem -- the bounded prechecks and the authoritative LIEF check both
    run over the snapshot, so a validation verdict is always a statement about
    the same bytes the extraction stage consumed. The snapshot content is
    gated by the prechecks regardless of origin (MZ + ``PE\\0\\0`` signatures
    are required before LIEF is consulted, so ``lief.PE.parse``'s forced-PE
    interpretation cannot disagree with the historical auto-detecting
    ``lief.parse(str(path))`` for any input that reaches it). When ``data`` is
    absent the historical behaviour is preserved exactly: the file is read
    here (OSError classified as INDETERMINATE) and LIEF parses from the path.

    M19: ``context`` (optional, preferred by the worker over ``data``) makes
    the authoritative check consume the context's cached LIEF parse instead
    of parsing again. The outcome mapping is the established one, applied to
    the *cached* result: a parsed binary is VALIDATED evidence (``format`` /
    ``sections`` read off it), ``None`` is the INVALID ``authoritative_parse``
    refusal, and a cached parser exception raises back into the established
    INDETERMINATE classification ("LIEF raised ...; validation could not
    complete"). LIEF availability is still probed here first: without the
    parser the verdict is UNSUPPORTED whether or not a context was handed
    over.
    """
    checks: list[CheckOutcome] = []
    lief_error: str | None = None
    lief_missing = False
    lief_ok = False
    shared_snapshot = data is not None or context is not None

    if data is None and context is not None:
        data = context.data
    if data is None:
        try:
            data = path.read_bytes()
        except OSError as exc:
            return StructuralValidationResult(
                file_type="pe",
                status=StructuralStatus.INDETERMINATE,
                validator=_validator_id(),
                complete=False,
                reason=f"file could not be read: {type(exc).__name__}",
            )

    try:
        _prechecks(data, checks)
    except (struct.error, IndexError, OverflowError, ValueError) as exc:
        checks.append(
            CheckOutcome(
                "precheck_integrity",
                False,
                f"bounded prechecks could not complete: {type(exc).__name__}",
            )
        )

    failed = [c for c in checks if not c.passed]
    if failed:
        # A demonstrated defect is decisive regardless of parser availability.
        return StructuralValidationResult(
            file_type="pe",
            status=StructuralStatus.INVALID,
            validator=_validator_id(),
            parser_available=_lief_available(),
            checks=tuple(checks),
        )

    try:
        import lief  # noqa: PLC0415 - optional dependency, checked per call

        if context is not None:
            # M19: the context's cached outcome (one parse per analysis);
            # a call here is either a cache reuse or the analysis's first
            # -- and only -- parse.
            binary = context.parsed_binary()
        elif shared_snapshot:
            binary = lief.PE.parse(data)
        else:
            binary = lief.parse(str(path))
        if binary is None:
            checks.append(
                CheckOutcome(
                    "authoritative_parse",
                    False,
                    "LIEF reports the file is not a parseable executable image",
                )
            )
            failed.append(checks[-1])
        else:
            lief_ok = True
            fmt = getattr(binary, "format", None)
            sections = len(getattr(binary, "sections", []) or [])
            checks.append(
                CheckOutcome(
                    "authoritative_parse",
                    True,
                    f"LIEF parsed the image (format={fmt!s}, {sections} sections)",
                )
            )
    except ImportError:
        lief_missing = True
    except Exception as exc:  # noqa: BLE001 - parser failure is not a verdict
        lief_error = type(exc).__name__

    if lief_ok:
        return StructuralValidationResult(
            file_type="pe",
            status=StructuralStatus.VALIDATED,
            validator=_validator_id(),
            checks=tuple(checks),
        )
    if lief_missing:
        return StructuralValidationResult(
            file_type="pe",
            status=StructuralStatus.UNSUPPORTED,
            validator=_validator_id(),
            parser_available=False,
            complete=False,
            reason="LIEF is unavailable; only the bounded pointer-geometry "
            "prechecks ran. Full structural interpretation needs the parser",
            checks=tuple(checks),
        )
    if lief_error:
        return StructuralValidationResult(
            file_type="pe",
            status=StructuralStatus.INDETERMINATE,
            validator=_validator_id(),
            complete=False,
            reason=f"LIEF raised {lief_error}; validation could not complete",
            checks=tuple(checks),
        )
    return StructuralValidationResult(  # authoritative_parse failed
        file_type="pe",
        status=StructuralStatus.INVALID,
        validator=_validator_id(),
        checks=tuple(checks),
    )


def _lief_available() -> bool:
    try:
        import lief  # noqa: PLC0415, F401 - presence probe

        return True
    except ImportError:
        return False


def _validator_id() -> str:
    return f"{VALIDATOR_NAME}_v{VALIDATOR_VERSION}"
