"""Synthetic, safe PE64 (AMD64) fixture shared by Win64 integration tests.

The bytes describe a structurally valid PE32+ image with machine type AMD64 and
no CLR runtime header, so the real subtype detector routes it to the Win64
analyzer. The only section body is retired ``NOP; NOP; RET`` padding; nothing is
ever executed. Keeping the builder here means a test that needs a Win64 upload
does not have to import another test module.
"""

from __future__ import annotations

import struct

MACHINE_AMD64 = 0x8664  # IMAGE_FILE_MACHINE_AMD64 = 34404
CLR_HEADER_FEATURE = "dd_15_size"


def build_win64_pe() -> bytes:
    """Build a structurally valid PE64 (AMD64) image with no CLR header.

    This is a minimal valid PE64 that:

    * has machine type AMD64 (34404);
    * has ``dd_15_size = 0`` (no CLR runtime header);
    * is classified as ``PESubtype.WIN64`` by ``detect_pe_subtype()``;
    * is safe/synthetic (no executable code that does anything meaningful).
    """
    # PE64 layout constants
    e_lfanew = 0x80
    opt_off = e_lfanew + 4 + 20  # PE sig (4) + COFF header (20)
    opt_size = 0xF0  # PE64 optional header is 240 bytes (0xF0)
    headers_size = 0x200
    sect_align = 0x1000
    file_align = 0x200
    sect_raw_ptr = 0x200
    sect_raw_size = 0x200

    buf = bytearray(sect_raw_ptr + sect_raw_size)

    # DOS header
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)

    # PE signature
    buf[e_lfanew : e_lfanew + 4] = b"PE\0\0"

    # COFF header (20 bytes)
    coff = e_lfanew + 4
    struct.pack_into(
        "<HHIIIHH",
        buf,
        coff,
        MACHINE_AMD64,  # Machine: AMD64
        1,  # NumberOfSections
        0x60000000,  # TimeDateStamp
        0,  # PointerToSymbolTable
        0,  # NumberOfSymbols
        opt_size,  # SizeOfOptionalHeader
        0x0102,  # Characteristics: EXECUTABLE_IMAGE | 32BIT_MACHINE
    )

    def _w(fmt: str, off: int, *vals: int) -> None:
        struct.pack_into(fmt, buf, off, *vals)

    # PE64 Optional Header (0xF0 = 240 bytes)
    o = opt_off
    _w("<H", o + 0, 0x20B)  # Magic: PE32+ (64-bit)
    buf[o + 2] = 14  # MajorLinkerVersion
    buf[o + 3] = 0  # MinorLinkerVersion
    _w("<I", o + 4, 0x200)  # SizeOfCode
    _w("<I", o + 8, 0x200)  # SizeOfInitializedData
    _w("<I", o + 12, 0)  # SizeOfUninitializedData
    _w("<I", o + 16, 0x1000)  # AddressOfEntryPoint
    _w("<I", o + 20, 0x1000)  # BaseOfCode
    # PE64 has no BaseOfData field
    _w("<Q", o + 24, 0x140000000)  # ImageBase (64-bit)
    _w("<I", o + 32, sect_align)  # SectionAlignment
    _w("<I", o + 36, file_align)  # FileAlignment
    _w("<H", o + 40, 6)  # MajorOperatingSystemVersion
    _w("<H", o + 42, 0)  # MinorOperatingSystemVersion
    _w("<H", o + 44, 0)  # MajorImageVersion
    _w("<H", o + 46, 0)  # MinorImageVersion
    _w("<H", o + 48, 6)  # MajorSubsystemVersion
    _w("<H", o + 50, 0)  # MinorSubsystemVersion
    _w("<I", o + 52, 0)  # Win32VersionValue
    _w("<I", o + 56, sect_align * 2)  # SizeOfImage
    _w("<I", o + 60, headers_size)  # SizeOfHeaders
    _w("<I", o + 64, 0)  # CheckSum
    _w("<H", o + 68, 3)  # Subsystem: WINDOWS_CUI
    _w("<H", o + 70, 0x8140)  # DllCharacteristics
    _w("<Q", o + 72, 0x100000)  # SizeOfStackReserve
    _w("<Q", o + 80, 0x1000)  # SizeOfStackCommit
    _w("<Q", o + 88, 0x100000)  # SizeOfHeapReserve
    _w("<Q", o + 96, 0x1000)  # SizeOfHeapCommit
    _w("<I", o + 104, 0)  # LoaderFlags
    _w("<I", o + 108, 16)  # NumberOfRvaAndSizes

    # Data directories (16 entries * 8 bytes = 128 bytes for PE64).
    # Entry 14 (index 14) = CLR Runtime Header (COM_DESCRIPTOR). It stays
    # zeroed, so dd_15_size = 0 and the image is native, not .NET.

    # Section header
    sect = opt_off + opt_size
    buf[sect : sect + 8] = b".text\0\0\0"
    _w("<I", sect + 8, 0x100)  # VirtualSize
    _w("<I", sect + 12, sect_align)  # VirtualAddress
    _w("<I", sect + 16, sect_raw_size)  # SizeOfRawData
    _w("<I", sect + 20, sect_raw_ptr)  # PointerToRawData
    _w("<I", sect + 24, 0)  # PointerToRelocations
    _w("<I", sect + 28, 0)  # PointerToLinenumbers
    _w("<H", sect + 32, 0)  # NumberOfRelocations
    _w("<H", sect + 34, 0)  # NumberOfLinenumbers
    _w("<I", sect + 36, 0x60000020)  # Characteristics: CODE | EXECUTE | READ

    # Section data (retired NOP bytes, never executed)
    for i in range(sect_raw_ptr, sect_raw_ptr + sect_raw_size, 4):
        buf[i : i + 4] = b"\x90\x90\xc3\x00"  # NOP; NOP; RET (x64)

    return bytes(buf)
