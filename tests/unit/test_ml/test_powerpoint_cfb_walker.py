"""Regression tests for the legacy PowerPoint CFB walkers.

The feature extractor's private walker used to mis-read the directory: it
took the entry type as a little-endian u16 (folding the red-black colour flag
into the type and dropping entries), dropped the final UTF-16 code unit of
every name, and misaligned parallel arrays when a storage preceded a stream.
A real ``.ppt`` then scored a degenerate vector: zero streams, no Document
stream, no records. These tests pin the corrected walker against the shared
document-feature walker, which was always correct.
"""

from __future__ import annotations

import math
import struct

from malguard.ml.document_features import _ole_directory_inventory
from malguard.ml.powerpoint_features import (
    _cfb_directory,
    _ppt_record_walk,
    _read_cfb_stream,
    extract_ppt_features,
)
from tests.conftest import build_legacy_office_cfb

_PPT_STREAM = "PowerPoint Document"


def _fixture() -> bytes:
    """A labelled synthetic CFB: storage first, then several streams."""
    return build_legacy_office_cfb(
        (
            ("Current User", 1),  # storage *before* the streams
            (_PPT_STREAM, 2),
            ("Pictures", 2),
            ("_VBA_PROJECT_CUR", 1),
            ("VBA", 1),
            ("\x05SummaryInformation", 2),
        )
    )


def test_private_walker_reads_every_directory_entry() -> None:
    raw = _fixture()

    directory = _cfb_directory(raw)
    assert directory is not None
    streams, storages, _starts, _sizes, _types = directory

    assert set(streams) == {
        "powerpoint document",
        "pictures",
        "\x05summaryinformation",
    }
    assert set(storages) == {"current user", "_vba_project_cur", "vba"}

    inventory = _ole_directory_inventory(raw)
    assert inventory is not None
    assert set(inventory[0]) == set(streams)
    assert set(inventory[1]) == set(storages)


def test_private_walker_reads_the_stream_body_behind_a_storage() -> None:
    """The old parallel-array zip lost this stream when a storage came first."""
    sector_size = 512
    base = bytearray(_fixture())
    entry = _stream_entry_offset(bytes(base))
    stream_id = len(base) // sector_size - 1
    fat_sector = int.from_bytes(base[76:80], "little")
    struct.pack_into(
        "<I", base, (fat_sector + 1) * sector_size + 4 * stream_id, 0xFFFFFFFE
    )
    body = struct.pack("<HHI", 0, 0x0FF0, 8) + b"\x00" * 8
    struct.pack_into("<I", base, entry + 116, stream_id)
    struct.pack_into("<I", base, entry + 120, len(body))
    raw = bytes(base) + body.ljust(sector_size, b"\x00")

    directory = _cfb_directory(raw)
    assert directory is not None
    assert _read_cfb_stream(raw, directory, _PPT_STREAM.lower()) == body
    assert _ppt_record_walk(body) == (1, 0, 0)

    features = extract_ppt_features(raw)
    assert features["ppt_has_powerpoint_document_stream"] == 1.0
    assert features["ppt_record_walk_count"] == math.log1p(1)


def _stream_entry_offset(raw: bytes) -> int:
    sector_size = 1 << int.from_bytes(raw[30:32], "little")
    directory_start = int.from_bytes(raw[48:52], "little")
    base = (directory_start + 1) * sector_size
    # The synthetic builder lays the chained directory sectors contiguously.
    for slot in range(2 * (sector_size // 128)):
        offset = base + slot * 128
        if offset + 128 > len(raw):
            break
        name_len = int.from_bytes(raw[offset + 64 : offset + 66], "little")
        if name_len > 2 and raw[offset : offset + name_len - 2].decode(
            "utf-16-le"
        ) == _PPT_STREAM:
            return offset
    raise AssertionError("no PowerPoint Document entry")
