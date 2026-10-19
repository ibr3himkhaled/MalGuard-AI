"""Bounded structural inspection of one ELF binary: static analysis only.

Nothing here executes, loads, links, emulates or decompiles an upload -- the
bytes are walked as a buffer with the shared, spec-written ``struct``-based
parser from :mod:`malguard.ml.elf_features` (the same reuse precedent as the
detector's ``_ole_directory_inventory``). The buffer passed to every helper is
the shared analysis window, so an attacker-inflated header cannot inflate the
work: table counts are capped, offsets are bounds-checked against the buffer,
and malformed tables terminate deterministically.

The summary is a set of *observations*. ELF format presence, an entry point,
dynamic linking, an executable stack or URL-like strings are never, alone or
together, a malware verdict; several of them are normal in benign software.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path

from malguard.ml.document_features import ANALYSIS_WINDOW
from malguard.ml.elf_features import (
    ELFCLASS64,
    ET_CORE,
    ET_DYN,
    ET_EXEC,
    ET_REL,
    MAX_DYN_ENTRIES,
    MAX_PHDRS,
    MAX_SECTIONS,
    PT_GNU_STACK,
    PT_INTERP,
    PT_LOAD,
    SCAN_LIMIT,
    SHT_DYNAMIC,
    SHT_DYNSYM,
    SHT_STRTAB,
    SHT_SYMTAB,
    _ipv4_present,
    _parse_dynamic,
    _parse_header,
    _parse_program_headers,
    _parse_section_headers,
    _scan_strings,
    _section_names,
)

#: Section names recorded in the vector, capped so a crafted table cannot
#: inflate the output.
MAX_RECORDED_SECTION_NAMES = 24
#: Longest single section/dependency/interpreter string recorded.
MAX_RECORDED_STRING = 64
#: Interpreter paths longer than this are recorded as undetermined.
MAX_INTERP_PATH = 512

PF_X = 0x1
PF_W = 0x2

#: Well-known ``e_machine`` names. Anything else stays ``other`` -- recorded
#: raw, never guessed.
_MACHINE_NAMES = {
    3: "i386",
    8: "mips",
    20: "ppc",
    21: "ppc64",
    40: "arm",
    50: "ia64",
    62: "x86_64",
    183: "aarch64",
    243: "riscv",
}

_TYPE_NAMES = {
    ET_REL: "rel",
    ET_EXEC: "exec",
    ET_DYN: "dyn",
    ET_CORE: "core",
}

_URL_PATTERN = re.compile(rb"(?:https?|ftp)://", re.IGNORECASE)
_SHELL_TERMS = (b"/bin/sh", b"/bin/bash", b"sh -c", b"/bin/ksh", b"/bin/zsh")

#: Extended program/section numbering (PN_XNUM / SN_XNUM) is deterministic to
#: *detect* but the real counts live outside the ELF header; recorded as an
#: unsupported limitation rather than guessed.
_EXTENDED_PHNUM = 0xFFFF


@dataclass
class ElfSummary:
    """One bounded, honest structural read of an ELF binary."""

    header_valid: bool
    file_size: int
    in_window_bytes: int
    window_truncated: bool
    elf_class: str
    byte_order: str
    osabi: int
    e_type: str
    e_type_raw: int | None
    e_machine: str
    e_machine_raw: int | None
    e_version: int | None
    entry_point_address: int | None
    program_header_count_declared: int | None
    program_header_count: int
    program_header_table_truncated: bool
    section_header_count_declared: int | None
    section_header_count: int
    section_table_absent: bool
    section_table_undetermined: bool
    section_table_truncated: bool
    section_names: list[str] = field(default_factory=list)
    has_symtab: bool = False
    has_dynsym: bool = False
    has_strtab: bool = False
    has_dynamic_section: bool = False
    stripped_no_symbol_table: bool = False
    interpreter_path: str = ""
    has_program_interpreter: bool = False
    dynamic_entry_count: int = 0
    shared_library_dependencies: int = 0
    dependency_names: list[str] = field(default_factory=list)
    has_rpath: bool = False
    has_runpath: bool = False
    has_soname: bool = False
    has_textrel: bool = False
    has_bind_now: bool = False
    dynamic_symbol_count: int = 0
    gnu_stack_present: bool = False
    stack_executable: bool | None = None
    load_segment_count: int = 0
    writable_executable_load_segments: int = 0
    url_like_reference_count: int = 0
    has_ipv4_like_reference: bool = False
    shell_reference_count: int = 0
    string_run_count: int = 0
    max_string_run_length: int = 0
    structural_warnings: list[str] = field(default_factory=list)
    evidence_beyond_window: bool = False


def inspect_elf_file(file_path: Path) -> ElfSummary:
    """Structurally inspect, never execute, one ELF file."""
    file_size = file_path.stat().st_size
    with open(file_path, "rb") as handle:
        window = handle.read(ANALYSIS_WINDOW)
    return inspect_elf_bytes(window, file_size)


def inspect_elf_bytes(window: bytes, file_size: int | None = None) -> ElfSummary:
    """Inspect an in-memory analysis window of one ELF image."""
    size = file_size if file_size is not None else len(window)
    window_truncated = size > len(window)

    hdr = _parse_header(window)
    if hdr is None:
        return _unparsable(window, size, window_truncated)

    warnings: list[str] = []
    evidence_beyond_window = False
    class_name = "64" if hdr["class"] == ELFCLASS64 else "32"
    order_name = "little" if hdr["order"] == "<" else "big"
    try:
        # _parse_header discards e_version; the analyzer records it honestly.
        (e_version,) = struct.unpack_from(hdr["order"] + "I", window, 20)
    except struct.error:
        e_version = None
    e_entry = hdr["e_entry"]
    e_phnum_declared: int | None = hdr["e_phnum"]
    e_shnum_declared: int | None = hdr["e_shnum"]
    section_table_undetermined = False

    # -- header-field consistency --------------------------------------------
    min_ehsize = 64 if hdr["class"] == ELFCLASS64 else 52
    if hdr["e_ehsize"] and hdr["e_ehsize"] < min_ehsize:
        warnings.append("e_ehsize_below_class_minimum")
    if hdr["phdr_size"] and hdr["e_phentsize"] and hdr["e_phentsize"] != hdr["phdr_size"]:
        warnings.append("program_header_entry_size_invalid")
    if hdr["shdr_size"] and hdr["e_shentsize"] and hdr["e_shentsize"] != hdr["shdr_size"]:
        warnings.append("section_header_entry_size_invalid")

    # -- extended numbering: detect deterministically, record the limitation --
    if e_phnum_declared == _EXTENDED_PHNUM:
        warnings.append("extended_program_numbering_not_parsed")
        hdr = {**hdr, "e_phnum": 0}
        e_phnum_declared = -1  # -1: undetermined, not zero
    if hdr["e_shoff"] and e_shnum_declared == 0:
        warnings.append("extended_section_numbering_not_parsed")
        e_shnum_declared = -1
        section_table_undetermined = True

    # -- program headers ------------------------------------------------------
    phdrs = _parse_program_headers(window, hdr)
    # The helper silently clamps a table that runs past the buffer; a truncated
    # parse must be recorded honestly, distinguishing *corrupt* from
    # *beyond-the-analysis-window*.
    phdr_table_truncated = False
    raw_trunc = _table_truncated(
        hdr["e_phoff"],
        hdr["e_phnum"],
        hdr["phdr_size"],
        MAX_PHDRS,
        len(window),
        size,
        window_truncated,
    )
    if raw_trunc is None:
        phdr_table_truncated = len(phdrs) < min(hdr["e_phnum"], MAX_PHDRS)
        if phdr_table_truncated:
            evidence_beyond_window = True
            warnings.append("program_header_table_beyond_analysis_window")
    elif raw_trunc:
        phdr_table_truncated = True
        warnings.append("truncated_program_header_table")

    interp_path = ""
    gnu_stack_present = False
    stack_executable: bool | None = None
    load_count = 0
    wx_load_count = 0
    for p_type, p_flags, p_offset, p_filesz, _align in phdrs:
        if p_type == PT_INTERP:
            declared = window[p_offset : p_offset + min(p_filesz, MAX_INTERP_PATH)]
            text = declared.split(b"\x00", 1)[0]
            if 0 < len(text) < MAX_INTERP_PATH:
                interp_path = text.decode("utf-8", "replace")[:MAX_RECORDED_STRING]
        elif p_type == PT_GNU_STACK:
            gnu_stack_present = True
            stack_executable = bool(p_flags & PF_X)
        elif p_type == PT_LOAD:
            load_count += 1
            if (p_flags & PF_X) and (p_flags & PF_W):
                wx_load_count += 1

    # -- section headers ------------------------------------------------------
    shdrs = _parse_section_headers(window, hdr)
    shdr_table_truncated = False
    if not section_table_undetermined:
        raw_trunc = _table_truncated(
            hdr["e_shoff"],
            hdr["e_shnum"],
            hdr["shdr_size"],
            MAX_SECTIONS,
            len(window),
            size,
            window_truncated,
        )
        if raw_trunc is None:
            truncated = len(shdrs) < min(hdr["e_shnum"], MAX_SECTIONS)
            if truncated:
                evidence_beyond_window = True
                warnings.append("section_header_table_beyond_analysis_window")
        elif raw_trunc:
            shdr_table_truncated = True
            warnings.append("truncated_section_header_table")

    names = _section_names(window, hdr)
    if not names and hdr["e_shnum"] and hdr["e_shstrndx"] < min(hdr["e_shnum"], MAX_SECTIONS):
        # _section_names returns [] for several distinct reasons; record a
        # warning only when the name string table itself is not readable
        # *inside the window* (out of file, or past the analysis window).
        strndx_off = hdr["e_shoff"] + hdr["e_shstrndx"] * hdr["shdr_size"]
        entry = window[strndx_off : strndx_off + hdr["shdr_size"]]
        if len(entry) == hdr["shdr_size"]:
            try:
                (_n, sh_type, _f, _a, sh_offset, sh_size, _l, _i, _al, _es) = (
                    struct.unpack_from(hdr["shdr_fmt"], entry, 0)
                )
            except struct.error:
                sh_type, sh_offset, sh_size = -1, -1, -1
            if sh_type == SHT_STRTAB and (sh_offset + sh_size > len(window)):
                if window_truncated and sh_offset < size:
                    evidence_beyond_window = True
                    warnings.append("section_name_string_table_beyond_analysis_window")
                else:
                    warnings.append("section_name_string_table_out_of_range")

    sh_types = [t for (t, _f, _o, _s) in shdrs]
    has_symtab = SHT_SYMTAB in sh_types
    has_dynsym = SHT_DYNSYM in sh_types
    has_strtab = SHT_STRTAB in sh_types
    has_dynamic_section = SHT_DYNAMIC in sh_types
    recorded_names = [
        name[:MAX_RECORDED_STRING] for name in names[:MAX_RECORDED_SECTION_NAMES]
    ]

    # -- dynamic linking metadata ---------------------------------------------
    dyn = _parse_dynamic(window, hdr)
    if dyn["strtab"] is not None and not dyn["needed_names"] and dyn["needed"] > 0:
        warnings.append("dynamic_string_table_unresolved")

    # -- bounded string observations over the window --------------------------
    scan = window[:SCAN_LIMIT]
    url_count = len(_URL_PATTERN.findall(scan))
    lowered = scan.lower()
    shell_count = sum(lowered.count(term) for term in _SHELL_TERMS)
    has_ipv4 = _ipv4_present(lowered)
    string_runs, max_run = _scan_strings(scan)

    return ElfSummary(
        header_valid=True,
        file_size=size,
        in_window_bytes=len(window),
        window_truncated=window_truncated,
        elf_class=class_name,
        byte_order=order_name,
        osabi=hdr["osabi"],
        e_type=_TYPE_NAMES.get(hdr["e_type"], "other"),
        e_type_raw=hdr["e_type"],
        e_machine=_MACHINE_NAMES.get(hdr["e_machine"], "other"),
        e_machine_raw=hdr["e_machine"],
        e_version=e_version,
        entry_point_address=e_entry,
        program_header_count_declared=e_phnum_declared,
        program_header_count=len(phdrs),
        program_header_table_truncated=bool(phdr_table_truncated),
        section_header_count_declared=e_shnum_declared,
        section_header_count=len(shdrs),
        section_table_absent=not hdr["e_shoff"] and not hdr["e_shnum"],
        section_table_undetermined=section_table_undetermined,
        section_table_truncated=shdr_table_truncated,
        section_names=recorded_names,
        has_symtab=has_symtab,
        has_dynsym=has_dynsym,
        has_strtab=has_strtab,
        has_dynamic_section=has_dynamic_section,
        stripped_no_symbol_table=hdr["e_shoff"] > 0 and not (has_symtab or has_dynsym),
        interpreter_path=interp_path,
        has_program_interpreter=interp_path != "",
        dynamic_entry_count=dyn["entries"],
        shared_library_dependencies=dyn["needed"],
        dependency_names=[
            name[:MAX_RECORDED_STRING]
            for name in dyn["needed_names"][:MAX_RECORDED_SECTION_NAMES]
        ],
        has_rpath=bool(dyn["rpath"]),
        has_runpath=bool(dyn["runpath"]),
        has_soname=bool(dyn["soname"]),
        has_textrel=bool(dyn["textrel"]),
        has_bind_now=bool(dyn["bind_now"]),
        dynamic_symbol_count=dyn["dynsym"] if dyn["dynsym"] < MAX_DYN_ENTRIES else dyn["dynsym"],
        gnu_stack_present=gnu_stack_present,
        stack_executable=stack_executable,
        load_segment_count=load_count,
        writable_executable_load_segments=wx_load_count,
        url_like_reference_count=url_count,
        has_ipv4_like_reference=has_ipv4,
        shell_reference_count=shell_count,
        string_run_count=string_runs,
        max_string_run_length=max_run,
        structural_warnings=warnings,
        evidence_beyond_window=evidence_beyond_window,
    )


def _table_truncated(
    base: int,
    count: int,
    entry_size: int,
    max_count: int,
    window_size: int,
    file_size: int,
    window_truncated: bool,
) -> bool | None:
    """Distinguish *corrupt* from *beyond-window* from *declared absent*.

    ``None`` lets the caller compare against actually-parsed entries (the
    helper clamps silently, so the declared-vs-parsed delta is the honest
    corrupt signal only once the window question is settled).
    """
    effective = min(count, max_count) if count > 0 else 0
    if effective == 0:
        return False
    if base <= 0:
        return False
    if base + effective * entry_size <= window_size:
        return False
    if window_truncated and base < file_size:
        return None  # may simply live past the analysis window
    return True


def _unparsable(window: bytes, size: int, window_truncated: bool) -> ElfSummary:
    """Summary for content the parser cannot read honestly: nothing is guessed."""
    return ElfSummary(
        header_valid=False,
        file_size=size,
        in_window_bytes=len(window),
        window_truncated=window_truncated,
        elf_class="undetermined",
        byte_order="undetermined",
        osabi=0,
        e_type="undetermined",
        e_type_raw=None,
        e_machine="undetermined",
        e_machine_raw=None,
        e_version=None,
        entry_point_address=None,
        program_header_count_declared=None,
        program_header_count=0,
        program_header_table_truncated=False,
        section_header_count_declared=None,
        section_header_count=0,
        section_table_absent=True,
        section_table_undetermined=True,
        section_table_truncated=False,
        structural_warnings=["elf_header_unparsable"],
    )
