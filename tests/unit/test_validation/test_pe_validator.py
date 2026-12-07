"""M10 WS-D: PE structural-validator tests.

The one valid PE is fully synthesized from header bytes (no real binaries,
no LIEF-built artifacts on disk). LIEF parses it authoritatively, so the
"validated" path is exercised against the real installed parser.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

from malguard.analyzers.pe.context import PEExtractionContext
from malguard.validation import pe as pe_module
from malguard.validation.pe import validate_pe_structure
from malguard.validation.result import StructuralStatus


def build_valid_pe(
    *,
    num_sections: int = 1,
    raw_pointer: int | None = None,
    raw_size: int = 0x200,
    virtual_only: bool = False,
    opt_size: int = 0xF0,
    magic: int = 0x20B,
    machine: int = 0x8664,
) -> bytes:
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    pe = bytearray()
    pe += b"PE\x00\x00"
    pe += struct.pack("<HHIIIHH", machine, num_sections, 0x60000, 0, 0, opt_size, 0x22)
    opt = bytearray(opt_size)
    if opt_size:
        struct.pack_into("<H", opt, 0x00, magic)
        struct.pack_into("<I", opt, 0x04, 0x200)  # SizeOfCode
        struct.pack_into("<I", opt, 0x08, 0x200)  # SizeOfInitializedData
        struct.pack_into("<I", opt, 0x10, 0x1000)  # AddressOfEntryPoint
        struct.pack_into("<I", opt, 0x14, 0x1000)  # BaseOfCode
        if magic == 0x10B:
            # PE32 has BaseOfData followed by a 32-bit ImageBase.
            struct.pack_into("<I", opt, 0x18, 0x2000)  # BaseOfData
            struct.pack_into("<I", opt, 0x1C, 0x400000)  # ImageBase
            number_of_directories_offset = 0x5C
        else:
            # PE32+ has a 64-bit ImageBase and no BaseOfData field.
            struct.pack_into("<Q", opt, 0x18, 0x140000000)  # ImageBase
            number_of_directories_offset = 0x6C
        struct.pack_into("<I", opt, 0x20, 0x1000)  # SectionAlignment
        struct.pack_into("<I", opt, 0x24, 0x200)  # FileAlignment
        struct.pack_into("<H", opt, 0x28, 6)  # MajorOperatingSystemVersion
        struct.pack_into("<H", opt, 0x2C, 6)  # MajorImageVersion
        struct.pack_into("<H", opt, 0x30, 6)  # MajorSubsystemVersion
        struct.pack_into("<I", opt, 0x38, 0x2000)  # SizeOfImage
        struct.pack_into("<I", opt, 0x3C, 0x200)  # SizeOfHeaders
        struct.pack_into("<H", opt, 0x44, 3)  # IMAGE_SUBSYSTEM_WINDOWS_CUI
        struct.pack_into("<H", opt, 0x46, 0x8140)  # DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE
        struct.pack_into("<I", opt, number_of_directories_offset, 16)
    data = bytearray(bytes(dos) + bytes(pe) + bytes(opt))
    for index in range(num_sections):
        section = bytearray(40)
        section[0:6] = f".tx{index:02d}\x00\x00".encode()[:8]
        struct.pack_into("<I", section, 8, 0x100)  # VirtualSize
        struct.pack_into("<I", section, 12, 0x1000)  # VirtualAddress
        struct.pack_into("<I", section, 36, 0x60000020)  # CODE | EXECUTE | READ
        if virtual_only:
            struct.pack_into("<II", section, 16, 0, 0)
        else:
            struct.pack_into(
                "<II",
                section,
                16,
                raw_size,
                0x200 if raw_pointer is None else raw_pointer,
            )
        data.extend(section)

    # Keep SizeOfHeaders and PointerToRawData aligned with the actual bytes.
    # The old fixture declared a 0x200-byte section at offset 0x200 but only
    # supplied 0x8F bytes, which made pefile report truncated section padding
    # and caused later PE extraction passes to observe incomplete metadata.
    data.extend(b"\x00" * max(0, 0x200 - len(data)))
    if not virtual_only and raw_pointer is None and 0 <= raw_size <= 0x10000:
        required_end = 0x200 + raw_size
        data.extend(b"\x00" * max(0, required_end - len(data)))
        payload = b"section-payload"
        data[0x200:required_end] = payload[:raw_size].ljust(raw_size, b"\x00")
    else:
        # Explicit out-of-range pointers stay out of range for malformed-PE
        # tests; virtual-only sections do not claim raw bytes.
        data.extend(b"section-payload" + b"\x00" * 0x80)
    return bytes(data)


@pytest.fixture()
def pe_file(tmp_path: Path):
    def _write(data: bytes, name: str = "sample.bin") -> Path:
        target = tmp_path / name
        target.write_bytes(data)
        return target

    return _write


class TestValidated:
    def test_minimal_valid_pe_is_validated_by_lief(self, pe_file) -> None:
        result = validate_pe_structure(pe_file(build_valid_pe()))
        assert result.status is StructuralStatus.VALIDATED
        assert result.downstream_eligible
        names = [c.name for c in result.checks]
        assert {
            "dos_header",
            "e_lfanew_bounds",
            "pe_signature",
            "coff_header",
            "optional_header",
            "section_table_bounds",
            "section_bounds",
            "authoritative_parse",
        } <= set(names)

    def test_virtual_only_sections_are_not_rejected(self, pe_file) -> None:
        result = validate_pe_structure(pe_file(build_valid_pe(virtual_only=True)))
        assert result.status is StructuralStatus.VALIDATED
        bounds = next(c for c in result.checks if c.name == "section_bounds")
        assert bounds.passed

    def test_precheck_only_has_no_lief_semantics(self, pe_file) -> None:
        """Checks are pointer geometry; no malware reasoning exists here."""
        result = validate_pe_structure(pe_file(build_valid_pe()))
        evidence = " ".join(c.evidence for c in result.checks)
        assert "malicious" not in evidence.lower()
        assert "benign" not in evidence.lower()

    def test_repeated_validation_is_deterministic(self, pe_file) -> None:
        target = pe_file(build_valid_pe())
        first, second = validate_pe_structure(target), validate_pe_structure(target)
        assert first.checks == second.checks
        assert first.status == second.status


class TestInvalid:
    def test_mz_only_garbage_is_invalid_not_validated(self, pe_file) -> None:
        payload = b"MZ" + b"\x87" * 500
        result = validate_pe_structure(pe_file(payload))
        assert result.status is StructuralStatus.INVALID
        assert "e_lfanew_bounds" in result.failed_checks
        assert not result.downstream_eligible

    def test_truncated_dos_header_is_invalid(self, pe_file) -> None:
        result = validate_pe_structure(pe_file(b"MZ\x03\x00\x04\x00"))
        assert result.status is StructuralStatus.INVALID
        assert "dos_header" in result.failed_checks

    def test_invalid_e_lfanew_is_invalid(self, pe_file) -> None:
        """A past-EOF e_lfanew with a stray PE signature deeper in the file
        must not become a validated image."""
        doc = bytearray(build_valid_pe())
        struct.pack_into("<I", doc, 0x3C, len(doc) + 0x100)
        result = validate_pe_structure(pe_file(bytes(doc)))
        assert result.status is StructuralStatus.INVALID
        assert "e_lfanew_bounds" in result.failed_checks

    def test_missing_pe_signature_is_invalid(self, pe_file) -> None:
        doc = bytearray(build_valid_pe())
        doc[0x40 : 0x44] = b"XXXX"
        result = validate_pe_structure(pe_file(bytes(doc)))
        assert result.status is StructuralStatus.INVALID
        assert "pe_signature" in result.failed_checks

    def test_truncated_optional_header_is_invalid(self, pe_file) -> None:
        doc = bytearray(build_valid_pe())
        # Optional header starts at 0x40 (sig) + 4 + 20; end it 8 bytes early.
        del doc[0x40 + 4 + 20 + 0xF0 - 8 :]
        result = validate_pe_structure(pe_file(bytes(doc)))
        assert result.status is StructuralStatus.INVALID
        assert "optional_header" in result.failed_checks

    def test_section_table_past_eof_is_invalid(self, pe_file) -> None:
        doc = bytearray(build_valid_pe())
        struct.pack_into("<H", doc, 0x40 + 4 + 2, 99)  # NumberOfSections
        result = validate_pe_structure(pe_file(bytes(doc)))
        assert result.status is StructuralStatus.INVALID
        assert "section_table_bounds" in result.failed_checks

    def test_section_pointer_past_eof_is_invalid(self, pe_file) -> None:
        doc = bytearray(build_valid_pe(raw_pointer=0x1000000))
        result = validate_pe_structure(pe_file(bytes(doc)))
        assert result.status is StructuralStatus.INVALID
        assert "section_bounds" in result.failed_checks

    def test_zero_machine_is_invalid(self, pe_file) -> None:
        result = validate_pe_structure(pe_file(build_valid_pe(machine=0)))
        assert result.status is StructuralStatus.INVALID
        assert "machine_declared" in result.failed_checks


class TestParserStates:
    def test_lief_unavailable_is_unsupported_with_partial_evidence(
        self, pe_file, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = pe_file(build_valid_pe())
        monkeypatch.setitem(sys.modules, "lief", None)
        result = validate_pe_structure(target)
        assert result.status is StructuralStatus.UNSUPPORTED
        assert result.parser_available is False
        assert not result.is_complete
        assert result.reason is not None
        assert result.checks, "precheck evidence must survive parser absence"

    def test_lief_parse_none_is_invalid(self, pe_file, monkeypatch: pytest.MonkeyPatch) -> None:
        target = pe_file(build_valid_pe())
        monkeypatch.setattr(
            "lief.parse", lambda *_a, **_k: None
        )
        result = validate_pe_structure(target)
        assert result.status is StructuralStatus.INVALID
        assert "authoritative_parse" in result.failed_checks

    def test_lief_exception_is_indeterminate_not_invalid(
        self, pe_file, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = pe_file(build_valid_pe())

        def _boom(*_a: object, **_k: object) -> object:
            raise RuntimeError("parser exploded")

        monkeypatch.setattr("lief.parse", _boom)
        result = validate_pe_structure(target)
        assert result.status is StructuralStatus.INDETERMINATE
        assert not result.is_complete
        assert "RuntimeError" in result.reason

    def test_unreadable_file_is_indeterminate(self, tmp_path: Path) -> None:
        result = validate_pe_structure(tmp_path / "ghost.bin")
        assert result.status is StructuralStatus.INDETERMINATE
        assert result.reason is not None


class TestBoundaries:
    def test_signature_detection_and_validation_are_distinct(self, pe_file) -> None:
        """The file carries an MZ prefix (what a signature detector keys on),
        yet validation explicitly refuses VALIDATED."""
        payload = b"MZ" + b"stub" * 200
        result = validate_pe_structure(pe_file(payload))
        assert result.status is StructuralStatus.INVALID
        assert pe_module._PE_ALSO_READABLE == b"MZ"  # the signature matched
        assert not result.downstream_eligible


class TestSharedSnapshotData:
    """M18: the worker hands the validator the analysis' shared byte snapshot.

    The bytes came from the same file moments earlier (the worker's shared
    ``PEExtractionContext``). The verdict must be identical to validating from
    the file directly, must be a statement about exactly those bytes (never
    about whatever sits at the path *now*), and must not touch the filesystem.
    """

    def test_shared_bytes_reach_the_identical_verdict(self, tmp_path: Path) -> None:
        data = build_valid_pe()
        target = tmp_path / "shared.bin"
        target.write_bytes(data)
        legacy = validate_pe_structure(target)
        shared = validate_pe_structure(target, data=data)
        assert shared.as_dict() == legacy.as_dict()
        assert shared.status is StructuralStatus.VALIDATED

    def test_shared_bytes_never_touch_the_filesystem(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import builtins

        data = build_valid_pe()
        target = tmp_path / "shared.bin"
        target.write_bytes(data)
        counts = {"read_bytes": 0, "binary_open": 0, "lief_path_parse": 0}
        real_read = Path.read_bytes
        real_open = builtins.open
        import lief

        real_path_parse = lief.parse

        def counting_read(self, *args, **kwargs):
            counts["read_bytes"] += 1
            return real_read(self, *args, **kwargs)

        def counting_open(file, mode="r", *args, **kwargs):
            if "b" in mode and Path(str(file)).resolve() == target.resolve():
                counts["binary_open"] += 1
            return real_open(file, mode, *args, **kwargs)

        def counting_path_parse(obj, *args, **kwargs):
            if isinstance(obj, (str, Path)):
                counts["lief_path_parse"] += 1
            return real_path_parse(obj, *args, **kwargs)

        monkeypatch.setattr(Path, "read_bytes", counting_read)
        monkeypatch.setattr(builtins, "open", counting_open)
        monkeypatch.setattr("lief.parse", counting_path_parse)

        result = validate_pe_structure(target, data=data)

        assert counts == {"read_bytes": 0, "binary_open": 0, "lief_path_parse": 0}
        assert result.status is StructuralStatus.VALIDATED

    def test_the_snapshot_is_the_verdicts_subject_not_the_path(
        self, tmp_path: Path
    ) -> None:
        """Same verdict must hold when the bytes came from elsewhere."""
        result = validate_pe_structure(tmp_path / "never-existed.bin", data=build_valid_pe())
        assert result.status is StructuralStatus.VALIDATED

    def test_invalid_shared_bytes_are_invalid(self, tmp_path: Path) -> None:
        data = b"MZ" + b"\x87" * 500  # MZ prefix only -- the classic refusal
        result = validate_pe_structure(tmp_path / "gone.bin", data=data)
        assert result.status is StructuralStatus.INVALID
        assert "e_lfanew_bounds" in result.failed_checks

    def test_a_failed_shared_validation_cannot_be_bypassed(
        self, tmp_path: Path
    ) -> None:
        """A HALF-file that is still structurally stub-prone: the verdict for
        the *snapshot bytes* is what the pipeline gets -- nothing downstream
        can re-run "validation" against the disk image and get VALIDATED."""
        data = build_valid_pe()
        doc = bytearray(data)
        doc[0x40 : 0x44] = b"XXXX"  # destroy the PE signature in the snapshot
        result = validate_pe_structure(tmp_path / "gone.bin", data=bytes(doc))
        assert result.status is StructuralStatus.INVALID
        assert "pe_signature" in result.failed_checks
        assert not result.downstream_eligible

    def test_parser_states_are_preserved_for_shared_bytes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _boom(*_a: object, **_k: object) -> object:
            raise RuntimeError("parser exploded")

        monkeypatch.setattr("lief.PE.parse", _boom)
        result = validate_pe_structure(tmp_path / "shared.bin", data=build_valid_pe())
        assert result.status is StructuralStatus.INDETERMINATE
        assert "RuntimeError" in result.reason

    def test_legacy_call_is_unchanged(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without ``data`` the validator reads the file itself (M10 legacy)."""
        import builtins

        data = build_valid_pe()
        target = tmp_path / "legacy.bin"
        target.write_bytes(data)
        counts = {"read_bytes": 0, "binary_open": 0}
        real_read = Path.read_bytes
        real_open = builtins.open

        def counting_read(self, *args, **kwargs):
            counts["read_bytes"] += 1
            return real_read(self, *args, **kwargs)

        def counting_open(file, mode="r", *args, **kwargs):
            if "b" in mode and Path(str(file)).resolve() == target.resolve():
                counts["binary_open"] += 1
            return real_open(file, mode, *args, **kwargs)

        monkeypatch.setattr(Path, "read_bytes", counting_read)
        monkeypatch.setattr(builtins, "open", counting_open)
        legacy = validate_pe_structure(target)
        monkeypatch.setattr(Path, "read_bytes", real_read)
        monkeypatch.setattr(builtins, "open", real_open)

        assert counts["read_bytes"] == 1, "the legacy call reads the file itself"
        assert counts["binary_open"] == 0
        shared = validate_pe_structure(target, data=data)
        assert legacy.as_dict() == shared.as_dict()
        assert legacy.status is StructuralStatus.VALIDATED


class TestSharedContextParse:
    """M19: the validator consumes the context's cached LIEF parse.

    The context performs at most one ``lief.PE.parse`` per analysis; when the
    validator is handed ``context=`` it receives the identical parsed object
    (or the identical cached failure) that extraction received, instead of
    re-parsing the snapshot. The outcome mapping is unchanged: VALIDATED off
    a binary, INVALID off ``None``, INDETERMINATE off an exception,
    UNSUPPORTED without LIEF -- and the bounded prechecks still gate the
    parser, cached or not.
    """

    def test_context_call_matches_data_only_call(self, tmp_path: Path) -> None:
        """A valid PE: ``context=`` verdict == established ``data=`` verdict."""
        data = build_valid_pe()
        target = tmp_path / "shared.bin"
        target.write_bytes(data)
        context = PEExtractionContext(data=data, file_path=target)
        via_context = validate_pe_structure(target, context=context)
        via_data = validate_pe_structure(target, data=data)
        assert via_context.as_dict() == via_data.as_dict()
        assert via_context.status is StructuralStatus.VALIDATED

    def test_precheck_failure_never_reads_the_cached_parse(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """MZ-garbage snapshot: INVALID by prechecks; the cached parse is
        never even consulted (the context seam raises if it is)."""

        def _unused(*_a: object, **_k: object) -> object:
            raise AssertionError("cached parse must not be consulted")

        data = b"MZ" + b"\x87" * 500
        context = PEExtractionContext(data=data, file_path=tmp_path / "gone.bin")
        monkeypatch.setattr(PEExtractionContext, "parsed_binary", _unused)
        result = validate_pe_structure(tmp_path / "gone.bin", context=context)
        assert result.status is StructuralStatus.INVALID
        assert "e_lfanew_bounds" in result.failed_checks

    def test_cached_exception_is_indeterminate_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A parse that exploded: the cached exception reaches the validator
        verbatim on every call -- INDETERMINATE -- and the parse itself runs
        exactly once across repeated consumption."""
        data = build_valid_pe()
        target = tmp_path / "shared.bin"
        target.write_bytes(data)
        context = PEExtractionContext(data=data, file_path=target)
        parse_calls: list[object] = []

        def exploding_parse(obj, *args, **kwargs):
            parse_calls.append(obj)
            raise RuntimeError("parser exploded")

        monkeypatch.setattr("lief.PE.parse", exploding_parse)

        first = validate_pe_structure(target, context=context)
        second = validate_pe_structure(target, context=context)

        assert len(parse_calls) == 1  # one parse; the failure is cached
        assert first.status is StructuralStatus.INDETERMINATE
        assert "RuntimeError" in first.reason
        assert second.as_dict() == first.as_dict()

    def test_cached_none_is_invalid_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A parse that produced ``None``: the authoritative refusal INVALID,
        and repeated consumption re-checks the cached result, never re-parses."""
        data = build_valid_pe()
        target = tmp_path / "shared.bin"
        target.write_bytes(data)
        context = PEExtractionContext(data=data, file_path=target)
        parse_calls: list[object] = []

        def rejecting_parse(obj, *args, **kwargs):
            parse_calls.append(obj)
            return None

        monkeypatch.setattr("lief.PE.parse", rejecting_parse)

        first = validate_pe_structure(target, context=context)
        second = validate_pe_structure(target, context=context)

        assert len(parse_calls) == 1
        assert first.status is StructuralStatus.INVALID
        assert "authoritative_parse" in first.failed_checks
        assert second.as_dict() == first.as_dict()

    def test_lief_missing_with_context_stays_unsupported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without LIEF the verdict is UNSUPPORTED whether or not a context
        was handed over (identical to the ``data=`` reference)."""
        data = build_valid_pe()
        target = tmp_path / "shared.bin"
        target.write_bytes(data)
        context = PEExtractionContext(data=data, file_path=target)
        monkeypatch.setitem(sys.modules, "lief", None)

        shared = validate_pe_structure(target, context=context)
        data_only = validate_pe_structure(target, data=data)

        assert shared.as_dict() == data_only.as_dict()
        assert shared.status is StructuralStatus.UNSUPPORTED
