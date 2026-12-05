"""Feature vector for one ELF binary: bounded, honest structural observations.

Same ``static_heuristic`` convention as the OOXML, legacy-Office, RTF and ODF
paths. The only risk-engine-facing keys are the exact ones the engine already
knows, and only where their semantics genuinely transfer:

* ``network_indicators`` -- URL-like and IPv4-like references observed in the
  bounded string scan; the pre-existing Network Indicators rule applies the
  same way it does for OOXML external relationships.

There is deliberately NO ``num_embedded_files`` key: an ELF image has no
embedded-file specifier whose meaning matches the Embedded Objects rule, and
a W+X segment, an executable stack, an entry point, dynamic linking or a
suspicious-looking section name have no honest counterpart among the existing
rules, so they are reported as unscored observations only. Nothing here turns
an observation into a malware verdict.
"""

from __future__ import annotations

from pathlib import Path

from malguard.analyzers.elf.package import inspect_elf_file
from malguard.common.types import FeatureVector

ELF_ANALYSIS_MODE = "static_heuristic"


def extract_elf_features(file_path: Path) -> FeatureVector:
    summary = inspect_elf_file(file_path)
    url_indicator_count = summary.url_like_reference_count + (
        1 if summary.has_ipv4_like_reference else 0
    )
    stack_state = "undetermined"
    if summary.gnu_stack_present and summary.stack_executable is not None:
        stack_state = "enabled" if summary.stack_executable else "disabled"
    return {
        "analysis_mode": ELF_ANALYSIS_MODE,
        "elf_header_structurally_valid": summary.header_valid,
        "elf_class": summary.elf_class,
        "elf_byte_order": summary.byte_order,
        "elf_osabi": summary.osabi,
        "elf_type": summary.e_type,
        "elf_type_raw": summary.e_type_raw,
        "elf_machine": summary.e_machine,
        "elf_machine_raw": summary.e_machine_raw,
        "elf_e_version": summary.e_version,  # type: ignore[dict-item]
        "entry_point_address": summary.entry_point_address,  # type: ignore[dict-item]
        # ---- program headers: counts and segment facts, never a verdict ----
        "program_header_count_declared": summary.program_header_count_declared,  # type: ignore[dict-item]
        "program_header_count": summary.program_header_count,  # type: ignore[dict-item]
        "program_header_table_truncated": summary.program_header_table_truncated,  # type: ignore[dict-item]
        "load_segment_count": summary.load_segment_count,  # type: ignore[dict-item]
        "writable_executable_load_segments": summary.writable_executable_load_segments,  # type: ignore[dict-item]
        # ---- interpreter and stack flags: "unable to determine" is honest ----
        "has_program_interpreter": summary.has_program_interpreter,
        "interpreter_path": summary.interpreter_path,  # type: ignore[dict-item]
        "gnu_stack_present": summary.gnu_stack_present,
        "stack_executable_state": stack_state,
        # ---- section metadata: absence is not malformity ----
        "section_header_count_declared": summary.section_header_count_declared,  # type: ignore[dict-item]
        "section_header_count": summary.section_header_count,  # type: ignore[dict-item]
        "section_table_absent": summary.section_table_absent,
        "section_table_undetermined": summary.section_table_undetermined,
        "section_table_truncated": summary.section_table_truncated,
        "has_symtab": summary.has_symtab,
        "has_dynsym": summary.has_dynsym,
        "has_strtab": summary.has_strtab,
        "has_dynamic_section": summary.has_dynamic_section,
        "section_names": summary.section_names,  # type: ignore[dict-item]
        "stripped_no_symbol_table": summary.stripped_no_symbol_table,
        # ---- dynamic linking metadata ----
        "dynamic_entry_count": summary.dynamic_entry_count,
        "shared_library_dependencies": summary.shared_library_dependencies,  # type: ignore[dict-item]
        "dependency_names": summary.dependency_names,  # type: ignore[dict-item]
        "has_rpath": summary.has_rpath,
        "has_runpath": summary.has_runpath,
        "has_soname": summary.has_soname,
        "has_textrel": summary.has_textrel,
        "has_bind_now": summary.has_bind_now,
        "dynamic_symbol_count": summary.dynamic_symbol_count,
        # ---- bounded string observations ----
        "url_like_reference_count": summary.url_like_reference_count,
        "has_ipv4_like_reference": summary.has_ipv4_like_reference,
        "shell_reference_count": summary.shell_reference_count,
        "string_run_count": summary.string_run_count,
        "max_string_run_length": summary.max_string_run_length,
        # ---- structural validation and window honesty ----
        "structural_warnings": summary.structural_warnings,  # type: ignore[dict-item]
        "evidence_beyond_analysis_window": summary.evidence_beyond_window,
        "file_size": summary.file_size,
        "in_window_bytes": summary.in_window_bytes,
        "window_truncated": summary.window_truncated,
        # ---- risk-engine-facing keys (exact existing conventions) ----
        "network_indicators": url_indicator_count,
    }  # type: ignore[return-value]
