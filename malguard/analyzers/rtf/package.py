"""Bounded static inspection of Rich Text Format documents.

RTF is a plain-text format, so the parser is a small structural scanner over
the file's bytes inside the shared analysis window (the same 16 MiB prefix
convention the document feature path uses). It recognises control words and
group nesting, skips binary regions declared by ``\\binN`` without
interpreting them, and records truncation instead of guessing beyond the
window. Nothing here executes, decodes or renders content; no URL is ever
resolved or fetched; no embedded payload is written anywhere. All
measurements are bounded and recorded honestly when the input ends early or
exceeds the window.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from malguard.ml.document_features import ANALYSIS_WINDOW

#: The RTF document header. Content decides: a document that does not *begin*
#: with this header is not an RTF document, whatever its extension says ---
#: and a body that merely contains the marker is arbitrary text, not structure.
RTF_HEADER = b"{\\rtf1"

#: Group-nesting bound: nesting deeper than this is still *counted* (depth is
#: clamped when reporting), so pathological inputs cost linear time.
MAX_TRACKED_DEPTH = 64

#: Distinct control-word inventory cap, keeping memory bounded on inputs
#: crafted with hundreds of unique words.
MAX_DISTINCT_WORDS = 256

_BIN_PATTERN = re.compile(rb"\\bin(-?\d+)")
_CTRL_PATTERN = re.compile(rb"\\([a-zA-Z]{1,32})(-?\d+)?")
_URL_PATTERN = re.compile(rb"(?:https?|ftp|mailto)://[^\s\\}{]+")

#: Control words marking embedded objects (never opened, only counted).
_OBJECT_CONTROLS: frozenset[bytes] = frozenset(
    {b"object", b"objdata", b"objclass", b"objemb", b"objlink", b"objupdate"}
)
#: Control words marking field groups and their instructions.
_FIELD_CONTROLS: frozenset[bytes] = frozenset(
    {b"field", b"fldinst", b"fldrslt", b"fldedit"}
)
#: Control words marking picture groups.
_PICT_CONTROLS: frozenset[bytes] = frozenset({b"pict", b"picw", b"picg"})


@dataclass(frozen=True)
class RtfSummary:
    """Measured, bounded observations of one RTF document. Nothing invented."""

    header_valid: bool
    structure_complete: bool
    in_window_bytes: int
    file_size: int
    window_truncated: bool
    group_count: int
    max_group_depth: int
    distinct_control_word_count: int
    object_control_total: int
    object_group_total: int
    field_control_total: int
    pict_control_total: int
    binary_declaration_total: int
    binary_declared_bytes_total: int
    url_reference_total: int


def _window(path: Path) -> bytes:
    with path.open("rb") as handle:
        return handle.read(ANALYSIS_WINDOW)


def _empty_summary(header_valid: bool, in_window_bytes: int, file_size: int) -> RtfSummary:
    return RtfSummary(
        header_valid=header_valid,
        structure_complete=False,
        in_window_bytes=in_window_bytes,
        file_size=file_size,
        window_truncated=file_size > in_window_bytes,
        group_count=0,
        max_group_depth=0,
        distinct_control_word_count=0,
        object_control_total=0,
        object_group_total=0,
        field_control_total=0,
        pict_control_total=0,
        binary_declaration_total=0,
        binary_declared_bytes_total=0,
        url_reference_total=0,
    )


def inspect_rtf_file(file_path: Path) -> RtfSummary:
    """Token-scan one RTF document inside the shared analysis window.

    The scanner walks structure with a depth counter, skips ``\\binN``
    payloads without interpreting them (payload bytes are binary data, not
    RTF structure), and never descends into group content recursively.
    """
    window = _window(file_path)
    file_size = file_path.stat().st_size
    if not window.startswith(RTF_HEADER):
        return _empty_summary(False, len(window), file_size)

    distinct: list[bytes] = []
    distinct_set: set[bytes] = set()
    object_total = field_total = pict_total = 0
    object_group_total = 0
    binary_total = 0
    declared_bytes = 0
    group_count = 0
    max_depth = 0
    depth = 0
    url_total = 0

    position = len(RTF_HEADER)
    size = len(window)
    while position < size:
        binary = _BIN_PATTERN.match(window, position)
        if binary is not None:
            declared = max(int(binary.group(1) or 0), 0)
            binary_total += 1
            declared_bytes += declared
            # Skip the declared payload without reading meaning into it. The
            # skip starts after the declaration itself and is bounded by the
            # (already bounded) window.
            position = binary.end()
            position += min(declared, size - position)
            continue
        char = window[position : position + 1]
        if char == b"{":
            depth += 1
            group_count += 1
            max_depth = max(max_depth, min(depth, MAX_TRACKED_DEPTH))
            position += 1
            continue
        if char == b"}":
            depth = max(depth - 1, 0)
            position += 1
            continue
        if char == b"\\":
            control = _CTRL_PATTERN.match(window, position)
            if control is not None:
                name = control.group(1)
                if name == b"object":
                    object_total += 1
                    object_group_total += 1  # one \object group = one embedded object
                elif name in _OBJECT_CONTROLS:
                    object_total += 1
                elif name in _FIELD_CONTROLS:
                    field_total += 1
                elif name in _PICT_CONTROLS:
                    pict_total += 1
                if len(distinct_set) < MAX_DISTINCT_WORDS and name not in distinct_set:
                    distinct_set.add(name)
                    distinct.append(name)
                position = control.end()
                continue
            position += 1  # escaped character (\{, \\, \') - not a control word
            continue
        if char in (b"h", b"f", b"m"):
            url = _URL_PATTERN.match(window, position)
            if url is not None:
                url_total += 1
                position = url.end()
                continue
        position += 1

    return RtfSummary(
        header_valid=True,
        structure_complete=depth == 0,
        in_window_bytes=size,
        file_size=file_size,
        window_truncated=file_size > size,
        group_count=group_count,
        max_group_depth=max_depth,
        distinct_control_word_count=len(distinct),
        object_control_total=object_total,
        object_group_total=object_group_total,
        field_control_total=field_total,
        pict_control_total=pict_total,
        binary_declaration_total=binary_total,
        binary_declared_bytes_total=declared_bytes,
        url_reference_total=url_total,
    )
