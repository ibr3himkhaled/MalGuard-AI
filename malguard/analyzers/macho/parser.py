"""Bounded Mach-O structural parsing for static analysis only.

This module reads thin and fat/universal Mach-O containers without executing,
linking, loading, or emulating bytes. All offsets/sizes are validated against
the file size and bounded inspection windows. Parsing is intentionally
conservative: malformed or unsupported structures produce explicit reasons.
"""

from __future__ import annotations

import io
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

ANALYSIS_WINDOW = 16 * 1024 * 1024
MAX_LOAD_COMMANDS = 4096
MAX_SECTIONS = 4096
MAX_SYMBOLS = 20000
MAX_FAT_ARCHES = 64
MAX_FAT_INSPECTED_SLICES = 8
MAX_FAT_TOTAL_INSPECTED_BYTES = 32 * 1024 * 1024
MAX_STRING_BYTES = 4096

MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

THIN_MAGICS = {MH_MAGIC, MH_CIGAM, MH_MAGIC_64, MH_CIGAM_64}
FAT_MAGICS = {FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64}

FILETYPE_NAMES = {
    1: "MH_OBJECT",
    2: "MH_EXECUTE",
    3: "MH_FVMLIB",
    4: "MH_CORE",
    5: "MH_PRELOAD",
    6: "MH_DYLIB",
    7: "MH_DYLINKER",
    8: "MH_BUNDLE",
    9: "MH_DYLIB_STUB",
    10: "MH_DSYM",
    11: "MH_KEXT_BUNDLE",
}

CPU_TYPE_NAMES = {
    0x00000001: "VAX",
    0x00000006: "MC680x0",
    0x00000007: "X86",
    0x01000007: "X86_64",
    0x0000000A: "MC98000",
    0x0000000B: "HPPA",
    0x0000000C: "ARM",
    0x0100000C: "ARM64",
    0x0200000C: "ARM64_32",
    0x0000000D: "MC88000",
    0x0000000E: "SPARC",
    0x00000012: "POWERPC",
    0x01000012: "POWERPC64",
}

LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_WEAK_DYLIB = 0x18 | 0x80000000
LC_REEXPORT_DYLIB = 0x1F | 0x80000000
LC_LAZY_LOAD_DYLIB = 0x20
LC_LOAD_UPWARD_DYLIB = 0x23 | 0x80000000
LC_MAIN = 0x28 | 0x80000000
LC_CODE_SIGNATURE = 0x1D
LC_SEGMENT_64 = 0x19
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
LC_RPATH = 0x1C | 0x80000000
LC_BUILD_VERSION = 0x32
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_VERSION_MIN_TVOS = 0x2F
LC_VERSION_MIN_WATCHOS = 0x30
LC_UUID = 0x1B

PLATFORM_NAMES = {
    1: "MACOS",
    2: "IOS",
    3: "TVOS",
    4: "WATCHOS",
    5: "BRIDGEOS",
    6: "MACCATALYST",
    7: "IOSSIMULATOR",
    8: "TVOSSIMULATOR",
    9: "WATCHOSSIMULATOR",
    10: "DRIVERKIT",
}


class MachOParseError(ValueError):
    pass


@dataclass
class MachOSliceRef:
    index: int
    cputype: int
    cpusubtype: int
    offset: int
    size: int
    align: int | None = None
    status: str = "supported"
    reason: str | None = None


@dataclass
class MachOSection:
    name: str
    segment: str
    addr: int
    size: int
    offset: int
    align: int
    flags: int
    type_name: str = ""
    entropy: float | None = None


@dataclass
class MachOSegment:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    maxprot: int
    initprot: int
    nsects: int
    flags: int
    sections: list[MachOSection] = field(default_factory=list)


@dataclass
class MachOThin:
    offset: int
    size: int
    magic: int
    is_64: bool
    endian: str
    cputype: int
    cpusubtype: int
    filetype: int
    ncmds: int
    sizeofcmds: int
    flags: int
    segments: list[MachOSegment] = field(default_factory=list)
    dylibs: list[str] = field(default_factory=list)
    rpaths: list[str] = field(default_factory=list)
    entrypoint: int | None = None
    entrypoint_type: str | None = None
    uuid: str | None = None
    build_platform: str | None = None
    min_version: str | None = None
    code_signature: dict | None = None
    encryption: dict | None = None
    symbols: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    truncated: bool = False

    @property
    def cpu_name(self) -> str:
        return CPU_TYPE_NAMES.get(self.cputype, f"0x{self.cputype:08x}")

    @property
    def filetype_name(self) -> str:
        return FILETYPE_NAMES.get(self.filetype, str(self.filetype))


@dataclass
class MachOParseResult:
    kind: str  # thin|fat
    file_size: int
    thin: MachOThin | None = None
    slices: list[MachOSliceRef] = field(default_factory=list)
    analyzed_slices: list[MachOThin] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _read_source(source: Path | bytes | bytearray | BinaryIO, limit: int | None = None) -> bytes:
    if isinstance(source, (bytes, bytearray)):
        data = bytes(source)
        return data if limit is None else data[:limit]
    if isinstance(source, (str, Path)):
        with open(Path(source), "rb") as fh:
            return fh.read(limit if limit is not None else -1)
    if hasattr(source, "read"):
        pos = None
        try:
            pos = source.tell()
        except Exception:
            pos = None
        try:
            if pos is not None:
                source.seek(0)
            data = source.read(limit if limit is not None else -1)
        finally:
            if pos is not None:
                try:
                    source.seek(pos)
                except Exception:
                    pass
        return data if isinstance(data, (bytes, bytearray)) else bytes(data)
    raise TypeError("unsupported Mach-O source")


def _u32(buf: bytes, off: int, endian: str) -> int:
    return struct.unpack_from(endian + "I", buf, off)[0]


def _u64(buf: bytes, off: int, endian: str) -> int:
    return struct.unpack_from(endian + "Q", buf, off)[0]


def _i32(buf: bytes, off: int, endian: str) -> int:
    return struct.unpack_from(endian + "i", buf, off)[0]


def _safe_range(offset: int, size: int, limit: int) -> bool:
    if offset < 0 or size < 0:
        return False
    end = offset + size
    if end < offset:
        return False
    return end <= limit


def _magic_info(magic: int) -> tuple[str, bool] | None:
    if magic == MH_MAGIC:
        return ">", False
    if magic == MH_CIGAM:
        return "<", False
    if magic == MH_MAGIC_64:
        return ">", True
    if magic == MH_CIGAM_64:
        return "<", True
    return None


def _cstr(buf: bytes, start: int, max_len: int = MAX_STRING_BYTES) -> str:
    end = min(len(buf), start + max_len)
    chunk = buf[start:end]
    nul = chunk.find(b"\x00")
    if nul >= 0:
        chunk = chunk[:nul]
    return chunk.decode("utf-8", errors="replace")


def classify_macho_source(source: Path | bytes | bytearray | BinaryIO) -> str | None:
    data = _read_source(source, 4096)
    if len(data) < 4:
        return None
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic in THIN_MAGICS:
        try:
            parse_thin_header(data, file_size=len(_read_source(source, ANALYSIS_WINDOW)))
            return "thin"
        except Exception:
            return None
    if magic in FAT_MAGICS:
        try:
            parse_fat_header(_read_source(source, ANALYSIS_WINDOW), file_size=_source_size(source))
            return "fat"
        except Exception:
            return None
    return None


def _source_size(source: Path | bytes | bytearray | BinaryIO) -> int:
    if isinstance(source, (bytes, bytearray)):
        return len(source)
    if isinstance(source, (str, Path)):
        return Path(source).stat().st_size
    if hasattr(source, "seek") and hasattr(source, "tell"):
        pos = source.tell()
        try:
            source.seek(0, io.SEEK_END)
            return int(source.tell())
        finally:
            source.seek(pos)
    data = _read_source(source)
    return len(data)


def parse_thin_header(buf: bytes, *, file_size: int | None = None) -> MachOThin:
    if len(buf) < 28:
        raise MachOParseError("mach-o header truncated")
    magic = struct.unpack_from(">I", buf, 0)[0]
    info = _magic_info(magic)
    if info is None:
        raise MachOParseError(f"not a thin Mach-O magic: 0x{magic:08x}")
    endian, is_64 = info
    header_size = 32 if is_64 else 28
    if len(buf) < header_size:
        raise MachOParseError("mach-o header truncated")
    cputype = _i32(buf, 4, endian)
    cpusubtype = _i32(buf, 8, endian)
    filetype = _u32(buf, 12, endian)
    ncmds = _u32(buf, 16, endian)
    sizeofcmds = _u32(buf, 20, endian)
    flags = _u32(buf, 24, endian)
    if ncmds > MAX_LOAD_COMMANDS:
        raise MachOParseError(f"ncmds {ncmds} exceeds limit {MAX_LOAD_COMMANDS}")
    if sizeofcmds < 0 or sizeofcmds > 16 * 1024 * 1024:
        raise MachOParseError("sizeofcmds out of bounds")
    effective_size = file_size if file_size is not None else len(buf)
    if header_size + sizeofcmds > effective_size:
        raise MachOParseError("load commands extend beyond file")
    return MachOThin(
        offset=0,
        size=effective_size,
        magic=magic,
        is_64=is_64,
        endian=endian,
        cputype=cputype,
        cpusubtype=cpusubtype,
        filetype=filetype,
        ncmds=ncmds,
        sizeofcmds=sizeofcmds,
        flags=flags,
    )


def _lc_name(cmd: bytes, cmdsize: int, name_off: int, endian: str) -> str | None:
    if name_off < 8 or name_off >= cmdsize or name_off >= len(cmd):
        return None
    return _cstr(cmd, name_off, min(MAX_STRING_BYTES, cmdsize - name_off))


def _parse_lc_str(cmd: bytes, offset: int, endian: str) -> str | None:
    if offset + 4 > len(cmd):
        return None
    str_off = _u32(cmd, offset, endian)
    return _lc_name(cmd, len(cmd), str_off, endian)


def parse_thin(buf: bytes, *, file_size: int | None = None, slice_offset: int = 0, slice_size: int | None = None) -> MachOThin:
    real_size = file_size if file_size is not None else len(buf)
    thin = parse_thin_header(buf, file_size=real_size)
    thin.offset = slice_offset
    thin.size = slice_size if slice_size is not None else real_size
    cmd_off = 32 if thin.is_64 else 28
    cmd_end = cmd_off + thin.sizeofcmds
    if cmd_end > len(buf):
        thin.errors.append("load command region truncated")
        thin.truncated = True
        return thin
    for _ in range(thin.ncmds):
        if cmd_off + 8 > cmd_end:
            thin.errors.append("load command header truncated")
            thin.truncated = True
            break
        cmd = _u32(buf, cmd_off, thin.endian)
        cmdsize = _u32(buf, cmd_off + 4, thin.endian)
        if cmdsize < 8 or cmd_off + cmdsize > cmd_end:
            thin.errors.append(f"invalid load command size at offset {cmd_off}")
            thin.truncated = True
            break
        data = buf[cmd_off:cmd_off + cmdsize]
        try:
            _parse_load_command(thin, cmd, cmdsize, data, file_size=real_size)
            if sum(len(s.sections) for s in thin.segments) > MAX_SECTIONS:
                thin.warnings.append("section limit reached")
                break
        except Exception as exc:
            thin.warnings.append(f"load command 0x{cmd:x} parse warning: {type(exc).__name__}")
        cmd_off += cmdsize
    thin.symbols = _parse_symbols(buf, thin, file_size=real_size)
    return thin


def _parse_load_command(thin: MachOThin, cmd: int, cmdsize: int, data: bytes, *, file_size: int) -> None:
    e = thin.endian
    if cmd in (LC_SEGMENT, LC_SEGMENT_64):
        is64 = cmd == LC_SEGMENT_64
        if is64:
            if cmdsize < 72:
                return
            segname = _cstr(data, 8, 16)
            vmaddr = _u64(data, 24, e)
            vmsize = _u64(data, 32, e)
            fileoff = _u64(data, 40, e)
            filesize = _u64(data, 48, e)
            maxprot = _u32(data, 56, e)
            initprot = _u32(data, 60, e)
            nsects = _u32(data, 64, e)
            flags = _u32(data, 68, e)
            sect_off = 72
            sect_size = 80
        else:
            if cmdsize < 56:
                return
            segname = _cstr(data, 8, 16)
            vmaddr = _u32(data, 24, e)
            vmsize = _u32(data, 28, e)
            fileoff = _u32(data, 32, e)
            filesize = _u32(data, 36, e)
            maxprot = _u32(data, 40, e)
            initprot = _u32(data, 44, e)
            nsects = _u32(data, 48, e)
            flags = _u32(data, 52, e)
            sect_off = 56
            sect_size = 68
        nsects = min(nsects, MAX_SECTIONS)
        seg = MachOSegment(segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, flags)
        if filesize and not _safe_range(fileoff, filesize, file_size):
            thin.warnings.append(f"segment {segname} file range out of bounds")
        for i in range(nsects):
            off = sect_off + i * sect_size
            if off + sect_size > cmdsize:
                thin.warnings.append(f"segment {segname} section table truncated")
                break
            secname = _cstr(data, off, 16)
            secseg = _cstr(data, off + 16, 16)
            if is64:
                addr = _u64(data, off + 32, e)
                size = _u64(data, off + 40, e)
                foff = _u32(data, off + 48, e)
                align = _u32(data, off + 52, e)
                flags_ = _u32(data, off + 64, e)
            else:
                addr = _u32(data, off + 32, e)
                size = _u32(data, off + 36, e)
                foff = _u32(data, off + 40, e)
                align = _u32(data, off + 44, e)
                flags_ = _u32(data, off + 56, e)
            if foff and size and not _safe_range(foff, size, file_size):
                thin.warnings.append(f"section {secseg}.{secname} out of bounds")
            seg.sections.append(MachOSection(secname, secseg or segname, addr, size, foff, align, flags_))
        thin.segments.append(seg)
        return
    if cmd in (LC_LOAD_DYLIB, LC_ID_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB):
        name = _parse_lc_str(data, 8, e)
        if name:
            thin.dylibs.append(name)
        return
    if cmd == LC_RPATH:
        name = _parse_lc_str(data, 8, e)
        if name:
            thin.rpaths.append(name)
        return
    if cmd == LC_MAIN and cmdsize >= 24:
        thin.entrypoint = _u64(data, 8, e)
        thin.entrypoint_type = "LC_MAIN"
        return
    if cmd == LC_UUID and cmdsize >= 24:
        thin.uuid = bytes(data[8:24]).hex()
        return
    if cmd == LC_BUILD_VERSION and cmdsize >= 24:
        platform = _u32(data, 8, e)
        thin.build_platform = PLATFORM_NAMES.get(platform, str(platform))
        thin.min_version = _decode_version(_u32(data, 12, e))
        return
    if cmd in (LC_VERSION_MIN_MACOSX, LC_VERSION_MIN_IPHONEOS, LC_VERSION_MIN_TVOS, LC_VERSION_MIN_WATCHOS) and cmdsize >= 16:
        platform = {LC_VERSION_MIN_MACOSX: "MACOS", LC_VERSION_MIN_IPHONEOS: "IOS", LC_VERSION_MIN_TVOS: "TVOS", LC_VERSION_MIN_WATCHOS: "WATCHOS"}[cmd]
        thin.build_platform = thin.build_platform or platform
        thin.min_version = thin.min_version or _decode_version(_u32(data, 8, e))
        return
    if cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
        thin.code_signature = {"dataoff": _u32(data, 8, e), "datasize": _u32(data, 12, e), "present": True}
        return
    if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and cmdsize >= 20:
        thin.encryption = {"cryptoff": _u32(data, 8, e), "cryptsize": _u32(data, 12, e), "cryptid": _u32(data, 16, e)}


def _decode_version(v: int) -> str:
    return f"{(v >> 16) & 0xffff}.{(v >> 8) & 0xff}.{v & 0xff}"


def _parse_symbols(buf: bytes, thin: MachOThin, *, file_size: int) -> dict:
    symoff = nsyms = stroff = strsize = None
    cmd_off = 32 if thin.is_64 else 28
    cmd_end = min(len(buf), cmd_off + thin.sizeofcmds)
    for _ in range(thin.ncmds):
        if cmd_off + 8 > cmd_end:
            break
        cmd = _u32(buf, cmd_off, thin.endian)
        cmdsize = _u32(buf, cmd_off + 4, thin.endian)
        if cmdsize < 8 or cmd_off + cmdsize > cmd_end:
            break
        if cmd == LC_SYMTAB and cmdsize >= 24:
            symoff = _u32(buf, cmd_off + 8, thin.endian)
            nsyms = _u32(buf, cmd_off + 12, thin.endian)
            stroff = _u32(buf, cmd_off + 16, thin.endian)
            strsize = _u32(buf, cmd_off + 20, thin.endian)
            break
        cmd_off += cmdsize
    if symoff is None or nsyms is None:
        return {"present": False, "count": 0}
    nsyms_capped = min(nsyms, MAX_SYMBOLS)
    entry = 16 if thin.is_64 else 12
    valid_range = _safe_range(symoff, nsyms_capped * entry, file_size) and (stroff is None or _safe_range(stroff, strsize or 0, file_size))
    return {
        "present": True,
        "count": int(nsyms),
        "count_capped": int(nsyms_capped),
        "symoff": symoff,
        "stroff": stroff,
        "strsize": strsize,
        "bounded": nsyms > MAX_SYMBOLS,
        "valid_range": bool(valid_range),
    }


def parse_fat_header(buf: bytes, *, file_size: int) -> list[MachOSliceRef]:
    if len(buf) < 8:
        raise MachOParseError("fat header truncated")
    magic = struct.unpack_from(">I", buf, 0)[0]
    if magic not in FAT_MAGICS:
        raise MachOParseError("not a fat Mach-O magic")
    is_64 = magic in (FAT_MAGIC_64, FAT_CIGAM_64)
    endian = ">" if magic in (FAT_MAGIC, FAT_MAGIC_64) else "<"
    nfat = struct.unpack_from(endian + "I", buf, 4)[0]
    if nfat < 1 or nfat > MAX_FAT_ARCHES:
        raise MachOParseError(f"fat nfat_arch {nfat} outside limit 1..{MAX_FAT_ARCHES}")
    entry_size = 32 if is_64 else 20
    table_size = 8 + nfat * entry_size
    if table_size > len(buf):
        raise MachOParseError("fat arch table truncated")
    refs: list[MachOSliceRef] = []
    for i in range(nfat):
        off = 8 + i * entry_size
        cputype = struct.unpack_from(endian + "i", buf, off)[0]
        cpusubtype = struct.unpack_from(endian + "i", buf, off + 4)[0]
        if is_64:
            offset = struct.unpack_from(endian + "Q", buf, off + 8)[0]
            size = struct.unpack_from(endian + "Q", buf, off + 16)[0]
            align = struct.unpack_from(endian + "I", buf, off + 24)[0]
        else:
            offset = struct.unpack_from(endian + "I", buf, off + 8)[0]
            size = struct.unpack_from(endian + "I", buf, off + 12)[0]
            align = struct.unpack_from(endian + "I", buf, off + 16)[0]
        ref = MachOSliceRef(index=i, cputype=cputype, cpusubtype=cpusubtype, offset=int(offset), size=int(size), align=int(align))
        if size <= 0 or not _safe_range(ref.offset, ref.size, file_size):
            ref.status = "invalid"
            ref.reason = "slice range out of file bounds"
        refs.append(ref)
    _mark_overlaps(refs)
    return refs


def _mark_overlaps(refs: list[MachOSliceRef]) -> None:
    valid = [r for r in refs if r.status == "supported"]
    valid.sort(key=lambda r: (r.offset, r.size))
    prev_end = -1
    prev_idx = -1
    for ref in valid:
        end = ref.offset + ref.size
        if ref.offset < prev_end:
            ref.status = "invalid"
            ref.reason = f"overlaps slice {prev_idx}"
        else:
            prev_end = end
            prev_idx = ref.index


def parse_macho(source: Path | bytes | bytearray | BinaryIO) -> MachOParseResult:
    file_size = _source_size(source)
    head = _read_source(source, min(file_size, ANALYSIS_WINDOW))
    if len(head) < 4:
        return MachOParseResult(kind="unknown", file_size=file_size, errors=["file too small"])
    magic = struct.unpack_from(">I", head, 0)[0]
    if magic in THIN_MAGICS:
        try:
            thin = parse_thin(head, file_size=file_size)
            res = MachOParseResult(kind="thin", file_size=file_size, thin=thin)
            if thin.errors:
                res.errors.extend(thin.errors)
            res.warnings.extend(thin.warnings)
            return res
        except Exception as exc:
            return MachOParseResult(kind="thin", file_size=file_size, errors=[str(exc)])
    if magic in FAT_MAGICS:
        res = MachOParseResult(kind="fat", file_size=file_size)
        try:
            refs = parse_fat_header(head, file_size=file_size)
            res.slices = refs
        except Exception as exc:
            res.errors.append(str(exc))
            return res
        inspected = 0
        inspected_bytes = 0
        for ref in refs:
            if ref.status != "supported":
                continue
            if inspected >= MAX_FAT_INSPECTED_SLICES or inspected_bytes + ref.size > MAX_FAT_TOTAL_INSPECTED_BYTES:
                ref.status = "not_inspected"
                ref.reason = "inspection limit reached"
                res.warnings.append("fat slice inspection limit reached")
                continue
            try:
                slice_buf = _read_slice(source, ref.offset, ref.size)
                thin = parse_thin(slice_buf, file_size=ref.size, slice_offset=ref.offset, slice_size=ref.size)
                res.analyzed_slices.append(thin)
                inspected += 1
                inspected_bytes += ref.size
                if thin.errors:
                    ref.status = "invalid"
                    ref.reason = "; ".join(thin.errors[:2])
            except Exception as exc:
                ref.status = "invalid"
                ref.reason = f"slice parse error: {type(exc).__name__}"
        if not res.analyzed_slices and not any(r.status == 'supported' for r in refs):
            res.errors.append("no supported fat slices")
        return res
    return MachOParseResult(kind="unknown", file_size=file_size, errors=["unknown Mach-O magic"])


def _read_slice(source: Path | bytes | bytearray | BinaryIO, offset: int, size: int) -> bytes:
    limit = min(size, ANALYSIS_WINDOW)
    if isinstance(source, (bytes, bytearray)):
        return bytes(source[offset:offset + limit])
    if isinstance(source, (str, Path)):
        with open(Path(source), "rb") as fh:
            fh.seek(offset)
            return fh.read(limit)
    if hasattr(source, "read"):
        pos = source.tell()
        try:
            source.seek(offset)
            return source.read(limit)
        finally:
            source.seek(pos)
    raise TypeError("unsupported Mach-O source")
