from __future__ import annotations

import struct


def build_minimal_pe() -> bytes:
    """Build a structurally valid PE32 image (DOS + COFF + optional + 1 section).

    ``pefile`` parses it and ``thrember`` emits a real header/section block for
    it, so feature extraction and inference are exercised on a genuine PE
    rather than on an ``MZ`` placeholder.
    """
    e_lfanew = 0x80
    opt_off = e_lfanew + 4 + 20
    opt_size = 0xE0
    headers_size = 0x200
    sect_align = 0x1000
    file_align = 0x200
    sect_raw_ptr = 0x200
    sect_raw_size = 0x200

    buf = bytearray(sect_raw_ptr + sect_raw_size)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\0\0"

    coff = e_lfanew + 4
    struct.pack_into(
        "<HHIIIHH",
        buf,
        coff,
        0x014C,  # IMAGE_FILE_MACHINE_I386
        1,  # NumberOfSections
        0x60000000,  # TimeDateStamp
        0,
        0,
        opt_size,
        0x0102,  # EXECUTABLE_IMAGE | 32BIT_MACHINE
    )

    def _w(fmt: str, off: int, *vals: int) -> None:
        struct.pack_into(fmt, buf, off, *vals)

    o = opt_off
    _w("<H", o + 0, 0x10B)  # PE32 magic
    buf[o + 2] = 14
    buf[o + 3] = 0
    _w("<I", o + 4, 0x200)  # SizeOfCode
    _w("<I", o + 8, 0x200)  # SizeOfInitializedData
    _w("<I", o + 12, 0)
    _w("<I", o + 16, 0x1000)  # AddressOfEntryPoint
    _w("<I", o + 20, 0x1000)  # BaseOfCode
    _w("<I", o + 24, 0x2000)  # BaseOfData
    _w("<I", o + 28, 0x400000)  # ImageBase
    _w("<I", o + 32, sect_align)
    _w("<I", o + 36, file_align)
    _w("<H", o + 40, 6)  # MajorOperatingSystemVersion
    _w("<H", o + 42, 0)
    _w("<H", o + 44, 0)
    _w("<H", o + 46, 0)
    _w("<H", o + 48, 6)  # MajorSubsystemVersion
    _w("<H", o + 50, 0)
    _w("<I", o + 52, 0)  # Win32VersionValue
    _w("<I", o + 56, sect_align * 2)  # SizeOfImage
    _w("<I", o + 60, headers_size)  # SizeOfHeaders
    _w("<I", o + 64, 0)  # CheckSum
    _w("<H", o + 68, 3)  # IMAGE_SUBSYSTEM_WINDOWS_CUI
    _w("<H", o + 70, 0x8140)  # DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE
    _w("<I", o + 72, 0x100000)
    _w("<I", o + 76, 0x1000)
    _w("<I", o + 80, 0x100000)
    _w("<I", o + 84, 0x1000)
    _w("<I", o + 88, 0)  # LoaderFlags
    _w("<I", o + 92, 16)  # NumberOfRvaAndSizes

    sect = opt_off + opt_size
    buf[sect : sect + 8] = b".text\0\0\0"
    _w("<I", sect + 8, 0x100)
    _w("<I", sect + 12, sect_align)
    _w("<I", sect + 16, sect_raw_size)
    _w("<I", sect + 20, sect_raw_ptr)
    _w("<I", sect + 36, 0x60000020)
    for i in range(sect_raw_ptr, sect_raw_ptr + sect_raw_size, 4):
        buf[i : i + 4] = b"\x90\x90\xc3\x00"
    return bytes(buf)

