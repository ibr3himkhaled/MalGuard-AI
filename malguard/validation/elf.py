"""Structural validation for ELF images (.elf, .so).

Same shape as the PE validator: named checks, a demonstrated failure with its
own reason string, and INDETERMINATE when the file is too damaged to tell.
Only what the ELF header and its tables declare is validated - nothing is
executed, loaded or trusted.
"""

from __future__ import annotations

import struct
from pathlib import Path

from malguard.validation.result import (
    CheckOutcome,
    StructuralStatus,
    StructuralValidationResult,
)

VALIDATOR_NAME = "elf_structural"
VALIDATOR_VERSION = "1"

#: The three bytes every ELF file starts with, after 0x7F.
ELF_MAGIC = b"\x7fELF"

#: e_type values an analysable object can carry.
_ELF_TYPES = {1: "relocatable", 2: "executable", 3: "shared object", 4: "core"}

#: EI_CLASS and EI_DATA.
_CLASSES = {1: ("32-bit", 52), 2: ("64-bit", 64)}
_ENCODINGS = {1: "<", 2: ">"}

#: Program header flags: PF_X marks an executable segment.
_PF_X = 0x1


def _validator_id() -> str:
    return f"{VALIDATOR_NAME}_v{VALIDATOR_VERSION}"


def _invalid(check: CheckOutcome, checks: list[CheckOutcome]) -> StructuralValidationResult:
    checks.append(check)
    return StructuralValidationResult(
        file_type="elf",
        status=StructuralStatus.INVALID,
        validator=_validator_id(),
        checks=tuple(checks),
    )


def _indeterminate(
    reason: str, checks: list[CheckOutcome], *, complete: bool = False
) -> StructuralValidationResult:
    return StructuralValidationResult(
        file_type="elf",
        status=StructuralStatus.INDETERMINATE,
        validator=_validator_id(),
        complete=complete,
        reason=reason,
        checks=tuple(checks),
    )


def validate_elf_structure(
    path: Path,
    *,
    data: bytes | None = None,
    context: object | None = None,
) -> StructuralValidationResult:
    """Validate an ELF header, its table extents and its entry point."""
    checks: list[CheckOutcome] = []
    try:
        window = data if data is not None else Path(path).read_bytes()
    except OSError as exc:
        return _indeterminate(
            f"the file could not be read: {type(exc).__name__}", checks
        )

    if not window.startswith(ELF_MAGIC):
        return _invalid(
            CheckOutcome(
                "elf_magic",
                False,
                "the upload does not start with the ELF signature (7F 45 4C 46)",
            ),
            checks,
        )
    checks.append(CheckOutcome("elf_magic", True, "ELF signature present"))

    if len(window) < 16:
        return _invalid(
            CheckOutcome("elf_ident", False, "the ELF identification is truncated"),
            checks,
        )
    elf_class = window[4]
    encoding = window[5]
    if elf_class not in _CLASSES:
        return _invalid(
            CheckOutcome(
                "elf_class",
                False,
                f"EI_CLASS {elf_class} is not 1 (32-bit) or 2 (64-bit)",
            ),
            checks,
        )
    if encoding not in _ENCODINGS:
        return _invalid(
            CheckOutcome(
                "elf_data",
                False,
                f"EI_DATA {encoding} is not 1 (little-endian) or 2 (big-endian)",
            ),
            checks,
        )
    if window[6] != 1:
        return _invalid(
            CheckOutcome(
                "elf_version", False, f"EI_VERSION {window[6]} is not 1"
            ),
            checks,
        )
    class_label, header_size = _CLASSES[elf_class]
    order = _ENCODINGS[encoding]
    checks.append(
        CheckOutcome(
            "elf_class",
            True,
            f"{class_label} image, {('little' if order == '<' else 'big')}-endian, "
            "version 1",
        )
    )

    if len(window) < header_size:
        return _invalid(
            CheckOutcome(
                "elf_header",
                False,
                f"the file is {len(window)} byte(s), shorter than the "
                f"{class_label} ELF header ({header_size} bytes)",
            ),
            checks,
        )

    if elf_class == 1:
        (e_type, _machine, _version, e_entry, e_phoff, e_shoff, _flags, _ehsize,
         e_phentsize, e_phnum, e_shentsize, e_shnum, _shstrndx) = struct.unpack_from(
            f"{order}HHIIIIIHHHHHH", window, 16
        )
    else:
        (e_type, _machine, _version, e_entry, e_phoff, e_shoff, _flags, _ehsize,
         e_phentsize, e_phnum, e_shentsize, e_shnum, _shstrndx) = struct.unpack_from(
            f"{order}HHIQQQIHHHHHH", window, 16
        )

    if e_type not in _ELF_TYPES:
        return _invalid(
            CheckOutcome("elf_type", False, f"e_type {e_type} is not a known ELF type"),
            checks,
        )
    checks.append(
        CheckOutcome("elf_type", True, f"e_type {e_type} ({_ELF_TYPES[e_type]})")
    )

    size = len(window)
    if e_phnum and (e_phoff + e_phnum * e_phentsize) > size:
        return _invalid(
            CheckOutcome(
                "program_headers",
                False,
                f"the program header table ends at "
                f"{e_phoff + e_phnum * e_phentsize} but the file is {size} byte(s)",
            ),
            checks,
        )
    if e_shnum and (e_shoff + e_shnum * e_shentsize) > size:
        return _invalid(
            CheckOutcome(
                "section_headers",
                False,
                f"the section header table ends at "
                f"{e_shoff + e_shnum * e_shentsize} but the file is {size} byte(s)",
            ),
            checks,
        )
    checks.append(
        CheckOutcome(
            "elf_tables",
            True,
            f"{e_phnum} program header(s) and {e_shnum} section header(s) lie "
            "inside the file",
        )
    )

    # The entry point must land in a segment the image marks executable. This is
    # a header claim, not a trust decision: an image whose entry point is outside
    # every executable PT_LOAD cannot be run as described, which means the file
    # and its own header disagree.
    #
    # A zero entry point is skipped rather than tested. ET_DYN covers both
    # position-independent executables, which do have an entry point, and shared
    # objects, which do not: their e_entry is 0 by definition. Limiting the check
    # to ET_EXEC instead would stop checking PIE executables, which are the
    # common case on Linux today, so the exemption follows the value that means
    # "no entry point" rather than the file type that usually carries it.
    if e_type in (2, 3) and e_phnum and e_entry:
        executable_ranges: list[tuple[int, int]] = []
        for index in range(e_phnum):
            offset = e_phoff + index * e_phentsize
            if elf_class == 1:
                p_type, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, p_flags = (
                    struct.unpack_from(f"{order}IIIIIII", window, offset)
                )
            else:
                p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz = (
                    struct.unpack_from(f"{order}IIQQQQQ", window, offset)
                )
            if p_type == 1 and p_flags & _PF_X:
                executable_ranges.append((p_vaddr, p_vaddr + max(p_filesz, 1)))
        if executable_ranges:
            inside = any(start <= e_entry < end for start, end in executable_ranges)
            if not inside:
                return _invalid(
                    CheckOutcome(
                        "elf_entry",
                        False,
                        f"e_entry {e_entry:#x} is outside every executable "
                        "PT_LOAD segment",
                    ),
                    checks,
                )
            checks.append(
                CheckOutcome(
                    "elf_entry",
                    True,
                    f"e_entry {e_entry:#x} lies in an executable PT_LOAD segment",
                )
            )

    return StructuralValidationResult(
        file_type="elf",
        status=StructuralStatus.VALIDATED,
        validator=_validator_id(),
        checks=tuple(checks),
    )
