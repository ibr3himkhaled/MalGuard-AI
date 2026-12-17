"""Structurally representative synthetic Inno Setup installer fixture.

The bytes imitate the layout understood by ``SetupLdr`` (see
``Projects/SetupLdr.dpr`` and ``Shared.Struct.pas`` in the Inno Setup source):

* a PE32 image with a ``.rsrc`` section containing the RCDATA resource
  ``11111`` (``TSetupLdrOffsetTable``) whose table CRC is valid;
* appended ``setup-1.bin`` compressed chunk data starting with Inno's
  ``ZLIBID`` (``zlb\\x1a``);
* an embedded ``setup-0.bin`` header starting with a 64-byte NUL-padded
  ``SetupID`` (``Inno Setup Setup Data (<version>)``);
* a compressed ``setup.e32`` block header (CRC32 + stored-size + compressed
  flag) inside the declared bounds.

Nothing here is executable or derived from a real installer payload. Every
section body is inert synthetic data.
"""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from tests.support.minimal_pe import build_minimal_pe

INNO_OFFSET_TABLE_MAGIC = b"rDlPtS\xcd\xe6\xd7{\x0b*"
INNO_ZLIB_ID = b"zlb\x1a"
TABLE_RESOURCE_TYPE = 10  # RT_RCDATA
TABLE_RESOURCE_ID = 11111
TABLE_LANGUAGE_ID = 1033
TABLE_RESOURCE_OFFSET = 0x80

_HEADERS_SIZE = 0x200
_TEXT_RAW_SIZE = 0x200
_RSRC_RAW_POINTER = 0x400
_RSRC_RAW_SIZE = 0x200
_RSRC_VIRTUAL_ADDRESS = 0x2000
_PE_FILE_SIZE = _RSRC_RAW_POINTER + _RSRC_RAW_SIZE


def _setup_id(setup_version: str) -> bytes:
    raw = f"Inno Setup Setup Data ({setup_version})".encode("ascii")
    assert len(raw) <= 64
    return raw.ljust(64, b"\x00")


def _resource_section(table: bytes) -> bytes:
    section = bytearray(_RSRC_RAW_SIZE)
    # Root directory: one type entry (RT_RCDATA = 10) -> subdirectory at 0x18.
    struct.pack_into("<IIHHHH", section, 0x00, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", section, 0x10, TABLE_RESOURCE_TYPE, 0x80000000 | 0x18)
    # Name directory: one entry (resource ID 11111) -> subdirectory at 0x30.
    struct.pack_into("<IIHHHH", section, 0x18, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", section, 0x28, TABLE_RESOURCE_ID, 0x80000000 | 0x30)
    # Language directory: one entry (1033) -> data entry at 0x48.
    struct.pack_into("<IIHHHH", section, 0x30, 0, 0, 0, 0, 0, 1)
    struct.pack_into("<II", section, 0x40, TABLE_LANGUAGE_ID, 0x48)
    # Data entry points at the table RVA inside this section.
    table_rva = _RSRC_VIRTUAL_ADDRESS + TABLE_RESOURCE_OFFSET
    struct.pack_into("<IIII", section, 0x48, table_rva, len(table), 0, 0)
    section[TABLE_RESOURCE_OFFSET : TABLE_RESOURCE_OFFSET + len(table)] = table
    return bytes(section)


def _build_inno_table(
    *,
    table_version: int,
    total_size: int,
    offset_exe: int,
    uncompressed_exe_size: int,
    crc_exe: int,
    offset0: int,
    offset1: int,
) -> bytes:
    if table_version == 1:
        prefix = struct.pack(
            "<12sIIIIIII",
            INNO_OFFSET_TABLE_MAGIC,
            1,
            total_size,
            offset_exe,
            uncompressed_exe_size,
            crc_exe,
            offset0,
            offset1,
        )
        crc = zlib.crc32(prefix) & 0xFFFFFFFF
        return prefix + struct.pack("<I", crc)
    if table_version == 2:
        prefix = struct.pack(
            "<12sIqqIIqqI",
            INNO_OFFSET_TABLE_MAGIC,
            2,
            total_size,
            offset_exe,
            uncompressed_exe_size,
            crc_exe,
            offset0,
            offset1,
            0,
        )
        crc = zlib.crc32(prefix) & 0xFFFFFFFF
        return prefix + struct.pack("<I", crc)
    raise ValueError(f"unsupported synthetic Inno table version: {table_version}")


def _pe_with_resource_stub(table: bytes) -> bytes:
    data = bytearray(build_minimal_pe())
    if len(data) != _PE_FILE_SIZE - _RSRC_RAW_SIZE:
        raise AssertionError("minimal PE fixture changed size unexpectedly")
    # Add a second section header for the .rsrc section.
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    coff = e_lfanew + 4
    struct.pack_into("<H", data, coff + 2, 2)  # NumberOfSections
    opt_off = coff + 20
    # SizeOfInitializedData += resource raw size.
    size_init = struct.unpack_from("<I", data, opt_off + 8)[0]
    struct.pack_into("<I", data, opt_off + 8, size_init + _RSRC_RAW_SIZE)
    # SizeOfImage should cover the new section.
    struct.pack_into("<I", data, opt_off + 56, 0x3000)
    # Resource data directory entry (index 2) in the PE32 optional header.
    data_dir_off = opt_off + 96
    struct.pack_into(
        "<II",
        data,
        data_dir_off + 2 * 8,
        _RSRC_VIRTUAL_ADDRESS,
        _RSRC_RAW_SIZE,
    )
    section_header = opt_off + 0xE0 + 40  # second section header
    data[section_header : section_header + 8] = b".rsrc\x00\x00\x00"
    struct.pack_into("<I", data, section_header + 8, _RSRC_RAW_SIZE)  # VirtualSize
    struct.pack_into(
        "<I", data, section_header + 12, _RSRC_VIRTUAL_ADDRESS
    )  # VirtualAddress
    struct.pack_into(
        "<I", data, section_header + 16, _RSRC_RAW_SIZE
    )  # SizeOfRawData
    struct.pack_into(
        "<I", data, section_header + 20, _RSRC_RAW_POINTER
    )  # PointerToRawData
    struct.pack_into("<I", data, section_header + 36, 0x40000040)  # DATA | READ
    data.extend(_resource_section(table))
    return bytes(data)


def build_inno_setup_pe(
    *,
    table_version: int = 2,
    setup_version: str = "6.7.0",
    exe_header_layout: str = "int64",
) -> bytes:
    """Build a synthetic Inno Setup-like PE with the declared structural chain."""

    overlay_start = _PE_FILE_SIZE
    compressed_payload = bytes((i * 73 + 19) % 256 for i in range(2048))
    overlay_payload = INNO_ZLIB_ID + compressed_payload
    setup0 = _setup_id(setup_version) + bytes((i * 29 + 7) % 256 for i in range(64))
    exe_payload = bytes((i * 41 + 3) % 256 for i in range(512))
    if exe_header_layout == "int64":
        exe_header = struct.pack("<qB", len(exe_payload), 1)
    elif exe_header_layout == "uint32":
        exe_header = struct.pack("<IB", len(exe_payload), 1)
    else:
        raise ValueError(f"unsupported synthetic header layout: {exe_header_layout}")
    exe_block = (
        struct.pack("<I", zlib.crc32(exe_header) & 0xFFFFFFFF) + exe_header + exe_payload
    )

    offset1 = overlay_start
    offset0 = overlay_start + len(overlay_payload)
    offset_exe = offset0 + len(setup0)
    total_size = offset_exe + len(exe_block)

    table = _build_inno_table(
        table_version=table_version,
        total_size=total_size,
        offset_exe=offset_exe,
        uncompressed_exe_size=len(exe_payload),
        crc_exe=zlib.crc32(exe_payload) & 0xFFFFFFFF,
        offset0=offset0,
        offset1=offset1,
    )
    stub = _pe_with_resource_stub(table)
    return stub + overlay_payload + setup0 + exe_block


def write_inno_setup_pe(
    directory: Path,
    *,
    name: str = "synthetic-inno-setup.exe",
    table_version: int = 2,
    setup_version: str = "6.7.0",
) -> Path:
    target = directory / name
    target.write_bytes(
        build_inno_setup_pe(
            table_version=table_version,
            setup_version=setup_version,
        )
    )
    return target
