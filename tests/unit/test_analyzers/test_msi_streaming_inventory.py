"""Regression tests for the dataset-only streaming CFB verifier.

The verifier exists because the production analyzer's single 50 MiB window can
fail on a large installer whose FAT sectors sit past the window even though its
directory is near the front. These tests keep the streaming walk bounded and
show it agrees with the production identity rule on in-window fixtures.
"""
from __future__ import annotations

import struct

import pytest

from experiments.msi_candidate.real_world_dataset.verify_large_msi import (
    StreamingCfbError,
    StreamingCfbReader,
    verify_large_msi,
)
from malguard.analyzers.msi.package import inspect_msi_file
from malguard.ml.msi_streams import MSI_INSPECTION_WINDOW
from tests.conftest import build_msi_bytes


def _write(path, data: bytes):
    path.write_bytes(data)
    return path


def _spec_compliant_fixture(data: bytes) -> bytes:
    """The synthetic writer leaves version fields at fixture-only values."""
    header = bytearray(data)
    struct.pack_into("<H", header, 24, 0x003E)  # minor version
    struct.pack_into("<H", header, 26, 3)  # major version, 512-byte sectors
    struct.pack_into("<H", header, 28, 0xFFFE)  # little-endian byte order
    return bytes(header)


def test_streaming_verifier_matches_production_on_confirmed_fixture(tmp_path):
    path = _write(
        tmp_path / "confirmed.msi", _spec_compliant_fixture(build_msi_bytes())
    )
    production = inspect_msi_file(path)
    streaming = verify_large_msi(path)

    assert production.confirmed is True
    assert streaming["confirmed"] is True
    assert streaming["inventory_readable"] is True
    assert streaming["summary_information_stream"] is True
    assert streaming["metadata_bytes_read"] <= path.stat().st_size


def test_streaming_verifier_matches_production_on_negative_fixture(tmp_path):
    fixture = _spec_compliant_fixture(
        build_msi_bytes(system_streams=("_Tables",), table_streams=("Property",))
    )
    path = _write(tmp_path / "not_msi.msi", fixture)
    production = inspect_msi_file(path)
    streaming = verify_large_msi(path)

    assert production.confirmed is False
    assert streaming["confirmed"] is False
    assert streaming["inventory_readable"] is True


def test_streaming_verifier_rejects_non_cfb(tmp_path):
    path = _write(tmp_path / "plain.msi", b"not a compound file")
    streaming = verify_large_msi(path)

    assert streaming["confirmed"] is False
    assert streaming["inventory_readable"] is False
    assert streaming["structural_warnings"]


def test_streaming_verifier_reads_fat_beyond_the_production_window(tmp_path):
    """A directory at the front stays readable when its FAT is past 50 MiB.

    The fixture is a valid 512-byte-sector CFB whose FAT sector is placed at
    exactly the production window boundary. ``inspect_msi_file`` cannot reach
    it and reports ``cfb_directory_unreadable``; the streaming walker reads
    only the metadata sectors and confirms the same MSI identity.
    """
    fixture = _spec_compliant_fixture(build_msi_bytes())
    assert fixture[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    sector_size = 1 << struct.unpack_from("<H", fixture, 30)[0]
    assert sector_size == 512
    first_dir = struct.unpack_from("<I", fixture, 48)[0]
    fat_sector = struct.unpack_from("<I", fixture, 76)[0]
    assert first_dir == 1 and fat_sector == 0

    directory = fixture[(first_dir + 1) * sector_size :][:sector_size]
    fat = fixture[(fat_sector + 1) * sector_size :][:sector_size]
    # Follow the fixture's own FAT so every directory sector is copied; the
    # metadata content stays byte-identical while only its location changes.
    directory_chain = []
    sector_id = first_dir
    while sector_id not in (0xFFFFFFFE, 0xFFFFFFFF) and len(directory_chain) < 16:
        directory_chain.append(sector_id)
        sector_id = struct.unpack_from("<I", fat, 4 * sector_id)[0]
    assert directory_chain
    directory_sectors = {
        sid: fixture[(sid + 1) * sector_size :][:sector_size]
        for sid in directory_chain
    }
    far_fat_sector = MSI_INSPECTION_WINDOW // sector_size

    header = bytearray(fixture[:sector_size])
    struct.pack_into("<I", header, 44, 1)  # one FAT sector
    struct.pack_into("<I", header, 48, first_dir)
    struct.pack_into("<I", header, 76, far_fat_sector)
    for index in range(1, 109):
        struct.pack_into("<I", header, 76 + 4 * index, 0xFFFFFFFF)

    path = tmp_path / "large.msi"
    with open(path, "wb") as handle:
        handle.write(header)
        for sid, sector in directory_sectors.items():
            handle.seek((sid + 1) * sector_size)
            handle.write(sector)
        handle.seek((far_fat_sector + 1) * sector_size)
        handle.write(fat)

    assert path.stat().st_size > MSI_INSPECTION_WINDOW
    production = inspect_msi_file(path)
    assert production.confirmed is False
    assert production.window_truncated is True

    streaming = verify_large_msi(path)
    assert streaming["confirmed"] is True
    assert streaming["inventory_readable"] is True
    assert streaming["directory_chain"] == directory_chain
    assert streaming["fat_sectors_read"] == 1
    assert streaming["metadata_bytes_read"] < 20_000

    reader = StreamingCfbReader(path)
    assert reader.fat_sector_ids == [far_fat_sector]
    with pytest.raises(StreamingCfbError):
        reader._read_sector(far_fat_sector + 10_000)
