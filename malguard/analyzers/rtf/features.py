"""Feature vector for one RTF document: bounded, honest measurements.

Every key is an observed property of the document's structure, in the same
``static_heuristic`` convention as the OOXML and legacy Office paths. The
only risk-engine-facing keys are the exact ones the engine already knows:
``num_embedded_files`` (\\object groups declare embedded objects; they are
counted by the pre-existing Embedded Objects rule) and ``network_indicators``
(URL-like references into the live text region; the pre-existing Network
Indicators rule applies, exactly as it does for OOXML external
relationships). Nothing here turns an observation into a malware verdict.
"""

from __future__ import annotations

from pathlib import Path

from malguard.analyzers.rtf.package import inspect_rtf_file
from malguard.common.types import FeatureVector

LEGACY_ANALYSIS_MODE = "static_heuristic"


def extract_rtf_features(file_path: Path) -> FeatureVector:
    summary = inspect_rtf_file(file_path)
    return {
        "analysis_mode": "static_heuristic",
        "rtf_header_valid": summary.header_valid,
        "rtf_structure_complete": summary.structure_complete,
        "window_truncated": summary.window_truncated,
        "in_window_bytes": summary.in_window_bytes,
        "file_size": summary.file_size,
        "group_count": summary.group_count,
        "max_group_depth": summary.max_group_depth,
        "distinct_control_word_count": summary.distinct_control_word_count,
        # ---- objects: declarations only, never opened ----
        "has_object_group": summary.object_group_total > 0,
        "object_control_total": summary.object_control_total,
        "embedded_object_count": summary.object_group_total,
        # ---- fields and their instructions ----
        "has_field_group": summary.field_control_total > 0,
        "field_control_total": summary.field_control_total,
        # ---- pictures ----
        "has_pict_group": summary.pict_control_total > 0,
        "pict_control_total": summary.pict_control_total,
        # ---- binary declarations ----
        "binary_declaration_total": summary.binary_declaration_total,
        "binary_declared_bytes_total": summary.binary_declared_bytes_total,
        # ---- URL-like references into the live text region ----
        "url_reference_total": summary.url_reference_total,
        # ---- risk-engine-facing keys (exact existing conventions) ----
        "num_embedded_files": summary.object_group_total,
        "network_indicators": summary.url_reference_total,
    }
