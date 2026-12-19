"""ELF and MSI have structural validators instead of reading not_checked.

Each check names itself and its failure reason, and a container or header that
cannot be read yields INDETERMINATE rather than a guess.
"""

from __future__ import annotations

import struct
from pathlib import Path

from tests.conftest import build_msi_bytes
from malguard.validation.elf import validate_elf_structure
from malguard.validation.msi import validate_msi_structure
from malguard.validation.result import StructuralStatus


def _elf(
    *,
    elf_class: int = 2,
    encoding: int = 1,
    e_type: int = 2,
    entry: int = 0x400100,
    phoff: int = 64,
    phnum: int = 1,
    flags: int = 0x5,  # PF_R | PF_X
    truncate: int | None = None,
) -> bytes:
    order = "<" if encoding == 1 else ">"
    header_size = 64 if elf_class == 2 else 52
    header = bytearray(header_size)
    header[0:4] = b"\x7fELF"
    header[4] = elf_class
    header[5] = encoding
    header[6] = 1
    if elf_class == 2:
        struct.pack_into(
            f"{order}HHIQQQIHHHHHH", header, 16, e_type, 0x3E, 1, entry, phoff, 0,
            0, header_size, 56, phnum, 0, 0, 0,
        )
        ph = struct.pack(f"{order}IIQQQQQ", 1, flags, 0, 0x400000, 0x400000, 0x1000, 0x1000)
    else:
        struct.pack_into(
            f"{order}HHIIIIIHHHHHH", header, 16, e_type, 0x03, 1, entry, phoff, 0,
            0, header_size, 32, phnum, 0, 0, 0,
        )
        ph = struct.pack(f"{order}IIIIIII", 1, 0, 0x400000, 0x400000, 0x1000, 0x1000, flags)
    raw = bytes(header) + ph + b"\x00" * 64
    return raw if truncate is None else raw[:truncate]


def _write(tmp_path: Path, name: str, data: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def test_a_well_formed_elf_validates(tmp_path: Path) -> None:
    result = validate_elf_structure(_write(tmp_path, "a.elf", _elf()))

    assert result.status is StructuralStatus.VALIDATED
    assert [check.name for check in result.checks] == [
        "elf_magic", "elf_class", "elf_type", "elf_tables", "elf_entry",
    ]


def test_a_32bit_big_endian_elf_validates(tmp_path: Path) -> None:
    result = validate_elf_structure(
        _write(tmp_path, "a.so", _elf(elf_class=1, encoding=2, e_type=3))
    )

    assert result.status is StructuralStatus.VALIDATED


def test_a_missing_signature_is_invalid(tmp_path: Path) -> None:
    result = validate_elf_structure(_write(tmp_path, "a.elf", b"not an elf at all"))

    assert result.status is StructuralStatus.INVALID
    failed = [check for check in result.checks if not check.passed]
    assert [check.name for check in failed] == ["elf_magic"]
    assert "signature" in failed[0].evidence


def test_a_truncated_header_is_invalid_not_indeterminate(tmp_path: Path) -> None:
    result = validate_elf_structure(_write(tmp_path, "a.elf", _elf(truncate=40)))

    assert result.status is StructuralStatus.INVALID
    failed = [check for check in result.checks if not check.passed]
    assert [check.name for check in failed] == ["elf_header"]
    assert "shorter than" in failed[0].evidence


def test_program_headers_outside_the_file_are_invalid(tmp_path: Path) -> None:
    result = validate_elf_structure(
        _write(tmp_path, "a.elf", _elf(phoff=4096))
    )

    assert result.status is StructuralStatus.INVALID
    failed = [check for check in result.checks if not check.passed]
    assert [check.name for check in failed] == ["program_headers"]
    assert "but the file is" in failed[0].evidence


def test_an_entry_point_outside_an_executable_segment_is_invalid(tmp_path: Path) -> None:
    result = validate_elf_structure(
        _write(tmp_path, "a.elf", _elf(entry=0x900000))
    )

    assert result.status is StructuralStatus.INVALID
    failed = [check for check in result.checks if not check.passed]
    assert [check.name for check in failed] == ["elf_entry"]
    assert "outside every executable" in failed[0].evidence


def test_a_real_installer_database_validates(tmp_path: Path) -> None:
    result = validate_msi_structure(_write(tmp_path, "a.msi", build_msi_bytes()))

    assert result.status is StructuralStatus.VALIDATED
    assert [check.name for check in result.checks] == [
        "cfb_signature", "cfb_directory", "msi_database", "msi_tables",
    ]


def test_a_database_without_tables_is_invalid(tmp_path: Path) -> None:
    result = validate_msi_structure(
        _write(tmp_path, "a.msi", build_msi_bytes(table_streams=()))
    )

    assert result.status is StructuralStatus.INVALID
    failed = [check for check in result.checks if not check.passed]
    assert [check.name for check in failed] == ["msi_tables"]


def test_a_package_missing_a_database_stream_is_invalid(tmp_path: Path) -> None:
    result = validate_msi_structure(
        _write(
            tmp_path,
            "a.msi",
            build_msi_bytes(system_streams=("_Tables", "Property")),
        )
    )

    assert result.status is StructuralStatus.INVALID
    failed = [check for check in result.checks if not check.passed]
    assert [check.name for check in failed] == ["msi_database"]
    assert "_stringpool" in failed[0].evidence


def test_a_non_compound_file_is_invalid(tmp_path: Path) -> None:
    result = validate_msi_structure(_write(tmp_path, "a.msi", b"not a compound file"))

    assert result.status is StructuralStatus.INVALID
    assert [check.name for check in result.checks if not check.passed] == ["cfb_signature"]
