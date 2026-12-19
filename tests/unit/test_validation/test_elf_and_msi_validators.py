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


# --- The entry-point check applies to executables, not to shared objects -----


def test_a_shared_object_with_no_entry_point_validates(tmp_path: Path) -> None:
    """ET_DYN with e_entry 0 is a shared object, not a broken executable.

    Every .so in the world has a zero entry point. The validator used to require
    the entry point to fall inside an executable PT_LOAD for both ET_EXEC and
    ET_DYN, which judged every shared object invalid.
    """
    result = validate_elf_structure(
        _write(tmp_path, "lib.so", _elf(e_type=3, entry=0))
    )

    assert result.status is StructuralStatus.VALIDATED
    assert not [check for check in result.checks if check.name == "elf_entry"]


def test_a_position_independent_executable_still_has_its_entry_checked(
    tmp_path: Path,
) -> None:
    """ET_DYN with a real entry point is a PIE, and the check still applies."""
    result = validate_elf_structure(
        _write(tmp_path, "pie.elf", _elf(e_type=3, entry=0x400100))
    )

    assert result.status is StructuralStatus.VALIDATED
    assert any(check.name == "elf_entry" for check in result.checks)


def test_an_executable_whose_entry_point_is_outside_its_segments_is_invalid(
    tmp_path: Path,
) -> None:
    """The claim this check exists for: header and segments disagree."""
    result = validate_elf_structure(
        _write(tmp_path, "bad.elf", _elf(e_type=2, entry=0x900000))
    )

    assert result.status is StructuralStatus.INVALID
    entry = next(check for check in result.checks if check.name == "elf_entry")
    assert not entry.passed
    assert "outside every executable" in entry.evidence


def _compile(source: str, output: Path, *flags: str) -> Path | None:
    """Build a real binary when a compiler is present, so the check meets reality."""
    import shutil
    import subprocess

    cc = shutil.which("cc") or shutil.which("gcc")
    if cc is None:
        return None
    source_path = output.with_suffix(".c")
    source_path.write_text(source, encoding="utf-8")
    built = subprocess.run(  # noqa: S603 - fixed argv, no shell
        [cc, *flags, str(source_path), "-o", str(output)],
        capture_output=True,
        check=False,
    )
    return output if built.returncode == 0 else None


MAIN_C = "int main(void) { return 0; }\n"
LIB_C = "int mg_answer(void) { return 42; }\n"


def test_a_real_dynamically_linked_executable_validates(tmp_path: Path) -> None:
    binary = _compile(MAIN_C, tmp_path / "real-exe")
    if binary is None:
        import pytest

        pytest.skip("no C compiler in this environment")

    result = validate_elf_structure(binary)

    assert result.status is StructuralStatus.VALIDATED, [c.evidence for c in result.checks]


def test_a_real_shared_object_validates(tmp_path: Path) -> None:
    """The defect this test was written for: a genuine .so was judged invalid."""
    library = _compile(LIB_C, tmp_path / "libreal.so", "-shared", "-fPIC")
    if library is None:
        import pytest

        pytest.skip("no C compiler in this environment")

    result = validate_elf_structure(library)

    assert result.status is StructuralStatus.VALIDATED, [c.evidence for c in result.checks]
