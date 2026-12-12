"""Human-readable definitions for specialist model features.

The explanation explorer shows the exact input value beside every per-prediction
contribution. A value without a definition is hard to audit, so the contracts
whose definitions are recorded here get one sentence each, derived from the
extractor that computes them (:mod:`malguard.ml.powerpoint_features`).

A feature absent from this map has no recorded definition. The UI must say so
rather than invent one -- the same rule the evidence explorer applies to every
other missing observation.
"""

from __future__ import annotations

from collections.abc import Iterable

__all__ = [
    "FEATURE_DEFINITIONS",
    "PPT_FEATURE_DEFINITIONS",
    "definitions_for",
]

#: Legacy ``.ppt`` contract (``PPT_SCHEMA``, 45 features). Each sentence states
#: what the extractor measures; none of them is a malware judgement.
PPT_FEATURE_DEFINITIONS: dict[str, str] = {
    # container / directory shape
    "ppt_cfb_valid": "1.0 when the OLE/CFB directory was walkable, otherwise 0.0.",
    "ppt_stream_count": "log1p of the number of streams in the CFB directory.",
    "ppt_storage_count": "log1p of the number of storages in the CFB directory.",
    "ppt_file_size_log1p": "log1p of the file size in bytes.",
    # PowerPoint-specific stream markers
    "ppt_has_powerpoint_document_stream": (
        "1.0 when a stream named 'PowerPoint Document' exists in the directory."
    ),
    "ppt_has_current_user_stream": (
        "1.0 when a 'Current User' stream exists in the directory."
    ),
    "ppt_pictures_stream_count": "log1p of streams whose name contains 'picture'.",
    "ppt_font_stream_count": "log1p of streams whose name contains 'font'.",
    "ppt_table_stream_count": "log1p of streams whose name contains 'table'.",
    "ppt_persist_directory_present": (
        "1.0 when a stream or storage name contains 'persist'."
    ),
    # macro / VBA related storages and streams (names only, nothing is parsed)
    "ppt_vba_storage_count": (
        "log1p of storages whose name contains 'vba' or 'macros'."
    ),
    "ppt_vba_stream_markers": (
        "log1p of streams whose name matches a VBA project marker "
        "(vba, _vba_project, project, macros)."
    ),
    "ppt_macros_storage_present": (
        "1.0 when a stream or storage name contains 'macros'."
    ),
    "ppt_project_stream_markers": "log1p of streams whose name contains 'project'.",
    # embedded objects / OLE embeddings
    "ppt_object_storage_count": (
        "log1p of storages named like embedded objects ('object' prefix or 'object')."
    ),
    "ppt_ole_stream_count": "log1p of streams whose name contains 'ole'.",
    "ppt_package_stream_markers": "log1p of streams whose name contains 'package'.",
    "ppt_embedding_storage_count": (
        "log1p of storages matching embedding markers "
        "(embeddings, ole, package)."
    ),
    "ppt_link_marker_count": (
        "log1p of streams whose name contains 'link' or 'xlink'."
    ),
    # metadata streams
    "ppt_summary_info_stream_count": (
        "log1p of streams whose name contains 'summaryinformation'."
    ),
    "ppt_compobj_present": "1.0 when a 'compobj' stream or storage exists.",
    "ppt_preview_marker_count": (
        "log1p of streams and storages matching preview/picture/thumbnail markers."
    ),
    # bounded-window content indicators (token counts, never interpretations)
    "ppt_entropy_mean": (
        "Mean Shannon entropy (bits/byte) of the analysis window, measured in "
        "64 KiB chunks over at most the first 4 MiB."
    ),
    "ppt_entropy_max": (
        "Maximum Shannon entropy (bits/byte) of those 64 KiB chunks."
    ),
    "ppt_high_entropy_block_ratio": (
        "Fraction of 4 KiB blocks whose entropy is at least 7.5 bits/byte."
    ),
    "ppt_printable_ratio": (
        "Fraction of window bytes that are printable ASCII or tab/CR/LF."
    ),
    "ppt_mz_marker_count": "Count of 'MZ' byte sequences (capped at 64).",
    "ppt_pe_string_markers": (
        "Count of DOS-stub and PE-signature marker strings."
    ),
    "ppt_url_marker_count": "Count of http://, https:// and ftp:// URL marker strings.",
    "ppt_url_suspicious_count": (
        "Count of suspicious URL markers (shorteners, paste sites, tunnel services)."
    ),
    "ppt_powershell_marker_count": "Count of PowerShell command marker strings.",
    "ppt_cmd_marker_count": (
        "Count of cmd.exe / rundll32 / regsvr32 / mshta marker strings."
    ),
    "ppt_vbscript_marker_count": (
        "Count of VBScript and Scripting object marker strings."
    ),
    "ppt_base64_blob_count": "Count of Base64-like runs of 80 or more characters.",
    "ppt_ip_literal_count": "Count of IPv4 literals (capped at 64).",
    "ppt_long_numeric_count": (
        "Count of digit runs of eight or more characters (capped at 64)."
    ),
    "ppt_shell_object_markers": (
        "Count of ShellExecute / shell: / RunProgram marker strings."
    ),
    "ppt_registry_markers": (
        "Count of registry path marker strings (HKEY_, HKCU, HKLM, Run keys)."
    ),
    "ppt_download_markers": (
        "Count of download API marker strings (URLDownloadToFile, XMLHTTP, …)."
    ),
    "ppt_xor_hexblob_ratio": (
        "min(number of hex runs of 48+ bytes, 64) / 64."
    ),
    "ppt_dde_marker_count": "Count of DDE marker strings.",
    # PowerPoint Document stream deep pass (bounded)
    "ppt_stream_window_entropy": (
        "Shannon entropy (bits/byte) of the first 1 MiB of the PowerPoint "
        "Document stream."
    ),
    "ppt_record_walk_count": (
        "log1p of PowerPoint record headers walked in the Document stream "
        "(at most 200,000 records)."
    ),
    "ppt_record_len_anomaly_count": (
        "Record headers whose declared length is implausible (capped at 1024)."
    ),
    "ppt_record_suspicious_type_count": (
        "Records with security-interest types: embedded OLE storage, ActiveX, "
        "external/control object references, persist edits (capped at 1024)."
    ),
}

FEATURE_DEFINITIONS: dict[str, str] = {
    **PPT_FEATURE_DEFINITIONS,
}


def definitions_for(names: Iterable[str]) -> dict[str, str]:
    """Definitions for the named features only; unknown names stay absent."""
    return {
        name: FEATURE_DEFINITIONS[name]
        for name in names
        if name in FEATURE_DEFINITIONS
    }
