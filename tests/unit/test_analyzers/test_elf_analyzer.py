"""Unit tests for the ELF static analyzer: bounded, never executed.

Fixtures are synthetic, deterministic, harmless bytes from
``build_elf_bytes``; nothing here runs, loads or links an ELF image. The
detection contract, header validation, structural-bounds behaviour, indicator
honesty and the risk-engine mapping are all exercised on bytes alone.
"""

from __future__ import annotations

import struct

import pytest

from malguard.analyzers.elf.features import extract_elf_features
from malguard.analyzers.elf.package import inspect_elf_bytes, inspect_elf_file
from malguard.common.constants import FileType
from malguard.core.file_type_detector import file_type_detector, validate_elf_header
from tests.conftest import (
    ELFDATA2MSB,
    ET_CORE,
    ET_DYN,
    ET_EXEC,
    ET_REL,
    build_elf_bytes,
)

# ---- byte-patching helpers (offsets are class-specific ElfN_Ehdr layouts) ---


def _write(data: bytearray, offset: int, raw: bytes) -> bytes:
    data[offset : offset + len(raw)] = raw
    return bytes(data)


def _set_e_phoff(data: bytes, value: int) -> bytes:
    buf = bytearray(data)
    if buf[4] == 2:  # ELF64
        struct.pack_into("<Q", buf, 32, value)
    else:  # ELF32
        struct.pack_into("<I", buf, 28, value)
    return bytes(buf)


def _set_e_shoff(data: bytes, value: int) -> bytes:
    buf = bytearray(data)
    if buf[4] == 2:  # ELF64
        struct.pack_into("<Q", buf, 40, value)
    else:  # ELF32
        struct.pack_into("<I", buf, 32, value)
    return bytes(buf)


def _phoff(data: bytes) -> int:
    return struct.unpack_from("<Q" if data[4] == 2 else "<I", data, 32 if data[4] == 2 else 28)[0]


class TestDetectionAndIdentification:
    def test_valid_minimal_elf64_exec(self, tmp_path) -> None:
        path = tmp_path / "probe.elf"
        path.write_bytes(build_elf_bytes())
        validation = file_type_detector.detect(path)
        assert validation.valid
        assert validation.file_type == FileType.ELF.value

    def test_valid_minimal_elf32(self, tmp_path) -> None:
        path = tmp_path / "probe.elf"
        path.write_bytes(build_elf_bytes(elf_class=1))
        validation = file_type_detector.detect(path)
        assert validation.valid
        assert validation.file_type == FileType.ELF.value

    def test_big_endian_input_is_supported(self, tmp_path) -> None:
        path = tmp_path / "probe.elf"
        path.write_bytes(build_elf_bytes(endian=ELFDATA2MSB))
        validation = file_type_detector.detect(path)
        assert validation.valid
        assert validation.file_type == FileType.ELF.value
        summary = inspect_elf_file(path)
        assert summary.byte_order == "big"

    def test_et_exec_rel_dyn_core_identified_honestly(self, tmp_path) -> None:
        expected = {ET_EXEC: "exec", ET_REL: "rel", ET_DYN: "dyn", ET_CORE: "core"}
        for e_type, label in expected.items():
            path = tmp_path / f"probe{e_type}.elf"
            path.write_bytes(build_elf_bytes(e_type=e_type))
            summary = inspect_elf_file(path)
            assert summary.e_type == label
            assert summary.e_type_raw == e_type

    def test_et_dyn_is_never_labelled_a_shared_object(self, tmp_path) -> None:
        """A PIC executable is indistinguishable from a shared object by
        ``ET_DYN`` alone: the label stays the honest ``dyn``."""
        path = tmp_path / "probe.elf"
        path.write_bytes(build_elf_bytes(e_type=ET_DYN))
        features = extract_elf_features(path)
        assert features["elf_type"] == "dyn"
        assert "shared" not in str(features["elf_type"])

    def test_elf_extension_set_is_content_confirmed(self, tmp_path) -> None:
        for ext in (".elf", ".so"):
            path = tmp_path / f"probe{ext}"
            path.write_bytes(build_elf_bytes())
            validation = file_type_detector.detect(path)
            assert validation.valid
            assert validation.file_type == FileType.ELF.value

    def test_non_elf_named_elf_is_refused(self, tmp_path) -> None:
        path = tmp_path / "probe.elf"
        path.write_bytes(b"plain text, not a program\n")
        validation = file_type_detector.detect(path)
        assert not validation.valid
        assert validation.file_type == FileType.UNKNOWN.value
        assert "structurally valid ELF" in validation.error

    def test_other_supported_format_renamed_elf_routes_from_content(self, tmp_path) -> None:
        """Content decides, extensions do not: a PDF body named .elf routes as
        PDF exactly as a PE body named .elf routes as PE. ELF detection adds
        no family override to content that is not ELF."""
        path = tmp_path / "probe.elf"
        path.write_bytes(b"%PDF-1.7\n%%EOF\n")
        validation = file_type_detector.detect(path)
        assert validation.valid
        assert validation.file_type == FileType.PDF.value

    def test_pe_content_named_elf_is_not_routed_to_the_pe_analyzer(self, tmp_path) -> None:
        """A PE body named .elf still carries MZ, so PE routing wins before any
        ELF branch could fire -- ELF content and PE content cannot collide."""
        path = tmp_path / "probe.elf"
        path.write_bytes(b"MZ" + b"\x00" * 64)
        validation = file_type_detector.detect(path)
        assert validation.valid
        assert validation.file_type == FileType.PE.value

    def test_elf_content_named_pdf_routes_as_elf_from_content(self, tmp_path) -> None:
        """Content-first: ELF magic outranks the misleading extension."""
        path = tmp_path / "probe.pdf"
        path.write_bytes(build_elf_bytes())
        validation = file_type_detector.detect(path)
        assert validation.valid
        assert validation.file_type == FileType.ELF.value

    def test_elf_like_string_inside_a_body_is_not_elf(self, tmp_path) -> None:
        """ELF magic must be at offset 0; embedded references do not count."""
        path = tmp_path / "probe.elf"
        path.write_bytes(b"report claims \\x7fELF magic" + b"\x00" * 32)
        validation = file_type_detector.detect(path)
        assert not validation.valid

    def test_extensionless_elf_naming_stays_refused_by_upload_gate(self) -> None:
        """The gate is extension-based by contract; extensionless naming is
        refused before content is ever seen -- a documented limitation."""
        from malguard.core.exceptions import FileTypeNotSupported
        from malguard.security.upload_sanitizer import validate_file_extension

        with pytest.raises(FileTypeNotSupported):
            validate_file_extension("probe")

    def test_zip_content_named_elf_is_an_archive_not_elf(self, tmp_path) -> None:
        import zipfile
        from io import BytesIO

        buf = BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a.txt", "x")
        path = tmp_path / "probe.elf"
        path.write_bytes(buf.getvalue())
        validation = file_type_detector.detect(path)
        assert validation.valid
        assert validation.file_type == FileType.ARCHIVE.value


class TestHeaderValidation:
    def test_magic_only_truncated_header_is_refused(self, tmp_path) -> None:
        path = tmp_path / "probe.elf"
        path.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8)
        validation = file_type_detector.detect(path)
        assert not validation.valid
        assert "ELF magic is present" in validation.error

    def test_invalid_ei_class_is_refused(self) -> None:
        header = bytearray(build_elf_bytes())
        header[4] = 7
        assert not validate_elf_header(bytes(header))

    def test_invalid_ei_data_is_refused(self) -> None:
        header = bytearray(build_elf_bytes())
        header[5] = 9
        assert not validate_elf_header(bytes(header))

    def test_ei_version_not_one_is_refused(self) -> None:
        header = bytearray(build_elf_bytes())
        header[6] = 0
        assert not validate_elf_header(bytes(header))

    def test_unsupported_e_type_is_refused(self, tmp_path) -> None:
        """ET_NONE (0) is not in the supported basic set: safe rejection."""
        path = tmp_path / "probe.elf"
        path.write_bytes(_write(bytearray(build_elf_bytes()), 16, struct.pack("<H", 0)))
        validation = file_type_detector.detect(path)
        assert not validation.valid
        assert "ELF magic is present" in validation.error

    def test_ehsize_below_class_minimum_is_refused(self) -> None:
        data = bytearray(build_elf_bytes())  # ELF64: e_ehsize @52
        struct.pack_into("<H", data, 52, 10)
        assert not validate_elf_header(bytes(data))

    def test_ehsize_above_the_file_is_refused(self) -> None:
        data = bytearray(build_elf_bytes())  # ELF64: e_ehsize @52
        struct.pack_into("<H", data, 52, 1 << 14)
        assert not validate_elf_header(bytes(data))


class TestMalformedInputSafety:
    def test_program_header_table_offset_outside_the_file(self, tmp_path) -> None:
        path = tmp_path / "probe.elf"
        path.write_bytes(_set_e_phoff(build_elf_bytes(interp="/lib/ld-mock.so"), 1 << 20))
        summary = inspect_elf_file(path)
        assert summary.header_valid
        assert "truncated_program_header_table" in summary.structural_warnings
        assert summary.program_header_count == 0

    def test_excessive_program_header_count_is_capped(self, tmp_path) -> None:
        """PN_XNUM-style extended numbering is detected, not guessed."""
        data = bytearray(build_elf_bytes(interp="/lib/ld-mock.so"))
        struct.pack_into("<H", data, 56, 0xFFFF)  # ELF64: e_phnum @56
        path = tmp_path / "probe.elf"
        path.write_bytes(bytes(data))
        summary = inspect_elf_file(path)
        assert summary.program_header_count_declared == -1
        assert "extended_program_numbering_not_parsed" in summary.structural_warnings
        assert summary.program_header_count == 0

    def test_section_header_table_offset_outside_the_file(self, tmp_path) -> None:
        path = tmp_path / "probe.elf"
        path.write_bytes(_set_e_shoff(build_elf_bytes(section_names=[".note"]), 1 << 20))
        summary = inspect_elf_file(path)
        assert "truncated_section_header_table" in summary.structural_warnings

    def test_segment_declared_range_beyond_the_file_is_recorded_not_crashing(
        self, tmp_path
    ) -> None:
        data = bytearray(build_elf_bytes())
        # PT_LOAD entry 0: p_offset @ (e_phoff + 8), p_filesz @ +32 (ELF64)
        phoff = struct.unpack_from("<Q", data, 32)[0]
        struct.pack_into("<Q", data, phoff + 32, 1 << 40)
        path = tmp_path / "probe.elf"
        path.write_bytes(bytes(data))
        summary = inspect_elf_file(path)
        assert summary.header_valid  # parsed, bounded, no crash
        assert summary.program_header_count == 2

    def test_oversized_window_is_read_bounded_and_honest(self, tmp_path) -> None:
        """When the file is bigger than the analysis window, a header table
        that lives past the window is reported as *beyond the window* (the
        real bytes exist), never as corruption."""
        from malguard.ml.document_features import ANALYSIS_WINDOW

        data = build_elf_bytes()
        shoff = struct.unpack_from("<Q", data, 40)[0]
        shnum = struct.unpack_from("<H", data, 60)[0]
        table = data[shoff : shoff + shnum * 64]
        assert len(table) == shnum * 64
        # The real table moves just past the analysis window of a bigger file.
        new_shoff = ANALYSIS_WINDOW + 64
        filler = b"\x00" * (new_shoff - shoff)
        buf = bytearray(data[:shoff])  # header + phdr table + content bodies
        buf[40:48] = struct.pack("<Q", new_shoff)
        buf += filler
        buf += table
        path = tmp_path / "probe.elf"
        path.write_bytes(bytes(buf))
        with open(path, "rb") as handle:
            window = handle.read(ANALYSIS_WINDOW)
        summary = inspect_elf_bytes(window, file_size=path.stat().st_size)
        assert summary.window_truncated
        assert (
            "section_header_table_beyond_analysis_window"
            in summary.structural_warnings
        )
        assert "truncated_section_header_table" not in summary.structural_warnings
        assert summary.evidence_beyond_window

    def test_empty_input_is_refused(self, tmp_path) -> None:
        path = tmp_path / "probe.elf"
        path.write_bytes(b"")
        validation = file_type_detector.detect(path)
        assert not validation.valid
        assert "empty upload" in validation.error

    def test_sections_can_be_stripped_without_being_malformed(self, tmp_path) -> None:
        """A table-less image is a valid stripped ELF, honestly reported."""
        data = build_elf_bytes()
        buf = bytearray(_set_e_shoff(data, 0))
        # ELF64: e_shnum @60, e_shstrndx @62; declare the table absent.
        struct.pack_into("<HH", buf, 60, 0, 0)
        path = tmp_path / "probe.elf"
        path.write_bytes(bytes(buf))
        summary = inspect_elf_file(path)
        assert summary.section_table_absent
        assert summary.section_header_count == 0
        assert not summary.section_table_truncated


class TestIndicators:
    def test_ordinary_valid_metadata_never_scores(self, tmp_path) -> None:
        path = tmp_path / "probe.elf"
        path.write_bytes(build_elf_bytes())
        features = extract_elf_features(path)
        assert features["network_indicators"] == 0
        assert "num_embedded_files" not in features  # no honest ELF counterpart
        assert features["analysis_mode"] == "static_heuristic"

    def test_interpreter_path_recorded(self, tmp_path) -> None:
        path = tmp_path / "probe.elf"
        path.write_bytes(build_elf_bytes(interp="/lib/ld-mock.so"))
        features = extract_elf_features(path)
        assert features["has_program_interpreter"]
        assert features["interpreter_path"] == "/lib/ld-mock.so"

    def test_missing_interpreter_is_not_falsely_negative(self, tmp_path) -> None:
        """Statically linked executables have no PT_INTERP; absence is
        recorded as absent, never as evidence of anything."""
        path = tmp_path / "probe.elf"
        path.write_bytes(build_elf_bytes())
        features = extract_elf_features(path)
        assert features["has_program_interpreter"] is False
        assert features["interpreter_path"] == ""

    def test_gnu_stack_states_distinguished(self, tmp_path) -> None:
        disabled = tmp_path / "nx.elf"
        disabled.write_bytes(build_elf_bytes(gnu_stack_flags=0x6))
        features = extract_elf_features(disabled)
        assert features["gnu_stack_present"]
        assert features["stack_executable_state"] == "disabled"

        enabled = tmp_path / "x.elf"
        enabled.write_bytes(build_elf_bytes(gnu_stack_flags=0x7))
        features = extract_elf_features(enabled)
        assert features["stack_executable_state"] == "enabled"

    def test_gnu_stack_absent_reports_undetermined(self, tmp_path) -> None:
        path = tmp_path / "probe.elf"
        path.write_bytes(build_elf_bytes())
        features = extract_elf_features(path)
        assert features["gnu_stack_present"] is False
        assert features["stack_executable_state"] == "undetermined"

    def test_writable_executable_load_segment_counted(self, tmp_path) -> None:
        path = tmp_path / "probe.elf"
        path.write_bytes(build_elf_bytes(wx_load=True))
        features = extract_elf_features(path)
        assert features["writable_executable_load_segments"] == 1

    def test_dynamic_dependencies_recorded(self, tmp_path) -> None:
        path = tmp_path / "probe.elf"
        path.write_bytes(build_elf_bytes(needed=["libm.so.6", "libc.so.6"]))
        features = extract_elf_features(path)
        assert features["shared_library_dependencies"] == 2
        assert features["dependency_names"] == ["libm.so.6", "libc.so.6"]

    def test_runpath_presence_recorded_as_observation(self, tmp_path) -> None:
        path = tmp_path / "probe.elf"
        path.write_bytes(
            build_elf_bytes(needed=["libc.so.6"], first_needed_tag=29)  # DT_RUNPATH
        )
        features = extract_elf_features(path)
        assert features["has_runpath"]

    def test_url_like_and_shell_references_are_bounded_observations(
        self, tmp_path
    ) -> None:
        path = tmp_path / "probe.elf"
        payload = build_elf_bytes()
        overlay = b"curl http://c2.invalid/x and /bin/sh -c ls\x00" + b"\x00" * 16
        path.write_bytes(payload + overlay)
        features = extract_elf_features(path)
        assert features["url_like_reference_count"] >= 1
        assert features["shell_reference_count"] >= 1
        assert features["network_indicators"] == (
            features["url_like_reference_count"]
            + (1 if features["has_ipv4_like_reference"] else 0)
        )

    def test_ipv4_like_reference_counts_one_indicator(self, tmp_path) -> None:
        path = tmp_path / "probe.elf"
        path.write_bytes(
            build_elf_bytes() + b"\x00" + b"10.0.14.253" + b"\x00" * 8
        )
        features = extract_elf_features(path)
        assert features["has_ipv4_like_reference"]
        assert features["network_indicators"] >= 1


class TestRiskEngineMapping:
    def test_network_indicators_rule_applies(self) -> None:
        from malguard.risk.engine import RiskEngine

        result = RiskEngine().compute(
            {"network_indicators": 2, "num_embedded_files": 0}, None
        )
        names = {f.factor_name for f in result.breakdown}
        assert "Network Indicators" in names
        assert result.score > 0

    def test_observations_without_rules_do_not_score(self, tmp_path) -> None:
        """W+X, executable stack, entry point, dynamic linking and stripped
        sections carry no rule in this sprint: the risk score stays untouched
        by them."""
        from malguard.risk.engine import RiskEngine

        path = tmp_path / "probe.elf"
        path.write_bytes(
            build_elf_bytes(
                wx_load=True, gnu_stack_flags=0x7, e_type=ET_CORE,
                needed=["libc.so.6"],
            )
        )
        features = extract_elf_features(path)
        assert features["writable_executable_load_segments"] == 1
        assert features["stack_executable_state"] == "enabled"
        result = RiskEngine().compute(features, None)
        names = {f.factor_name for f in result.breakdown}
        assert names <= {"Network Indicators"}
