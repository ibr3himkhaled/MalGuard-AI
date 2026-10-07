"""Static ELF feature extraction for the first ELF malware candidate (v0.1.0).

Scope is deliberately narrow: ELF/Linux **executable static analysis only**
(ELF32/ELF64, ``ET_EXEC``/``ET_DYN``). This module reads raw bytes of a buffer
and nothing else: it never executes, OS-loads, disassembles or emulates a
sample, and it never invokes an external binary (``file``, ``readelf``, ...).
The parser is written on the ELF specification with :mod:`struct`, so the same
buffer produces the same feature vector on any machine.

Contract
--------
* :func:`detect_elf` is the magic-byte gate used before any further work.
* :func:`extract_elf_features` accepts a bytes-like buffer and returns a dict
  with every key in :data:`ELF_FEATURE_NAMES`, in that exact order. Keys are
  never omitted and values are always finite floats, so a training matrix and a
  serving vector can be built with the same code path.
* Malformed or truncated buffers degrade to explicit defaults (``0`` / empty)
  per feature rather than raising, so a corrupt sample becomes observable
  feature evidence instead of a silently skipped file. A non-ELF buffer raises
  :class:`ValueError` -- the detector exists precisely to refuse that earlier.
"""

from __future__ import annotations

import math
import struct
from typing import Any

#: The 4-byte ELF magic as it appears at the start of every valid ELF file.
ELF_MAGIC = b"\x7fELF"

#: Human-facing extractor identity used by the schema contract.
EXTRACTOR_NAME = "malguard.ml.elf_features"
EXTRACTOR_VERSION = "0.1.0"

# ELF identification bytes (e_ident).
EI_CLASS = 4
EI_DATA = 5

ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2

# e_type.
ET_NONE = 0
ET_REL = 1
ET_EXEC = 2
ET_DYN = 3
ET_CORE = 4

# e_machine values this schema distinguishes.
EM_386 = 3
EM_MIPS = 8
EM_PPC = 20
EM_PPC64 = 21
EM_ARM = 40
EM_IA_64 = 50
EM_X86_64 = 62
EM_AARCH64 = 183
EM_RISCV = 243

# Program header p_type.
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

# Section header sh_type.
SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_HASH = 5
SHT_DYNAMIC = 6
SHT_NOTE = 7
SHT_NOBITS = 8
SHT_REL = 9
SHT_SHLIB = 10
SHT_DYNSYM = 11
SHT_DWARF = 17

# Section flags.
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

# Dynamic tags (d_tag).
DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14
DT_RPATH = 15
DT_TEXTREL = 22
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS_1 = 0x6FFFFFFB
DT_AUXILIARY = 0x7FFFFFFD
DT_FILTER = 0x7FFFFFFF

#: Bound on per-file parsing work. Everything here is bounded so extraction cost
#: scales with the header, not with attacker-inflated counts inside it.
MAX_PHDRS = 2048
MAX_SECTIONS = 4096
MAX_DYN_ENTRIES = 4096
MAX_NEEDED_NAMES = 64
#: String-pattern scans and entropy sampling read at most this many bytes.
SCAN_LIMIT = 8 * 1024 * 1024
#: Block-wise entropy sampling window.
BLOCK_SIZE = 64 * 1024
BLOCK_LIMIT = 16  # first 1 MiB across 16 blocks
#: ASCII string runs shorter than this are not counted.
MIN_STR_RUN = 4
MAX_STR_RUNS = 50_000

# Binary context strings, searched as lower-cased substrings of the sample.
_HTTP_TERMS = (b"http://", b"https://", b"ftp://")
_SHELL_TERMS = (b"/bin/sh", b"/bin/bash", b"sh -c", b"/bin/ksh", b"/bin/zsh")
_SYSTEM_TERMS = (b"system(", b"popen(", b"execve(", b"execv(", b"/bin/busybox")
_NET_TERMS = (
    b"socket(",
    b"connect(",
    b"recv(",
    b"send(",
    b"af_inet",
    b"inet_addr",
    b"gethostbyname",
)
_DDOS_TERMS = (
    b"mirai",
    b"bashlite",
    b"gafgyt",
    b"tsunami",
    b"botnet",
    b"ddos",
    b"flood",
    b"syn flood",
    b"udp flood",
)
_CRYPTO_TERMS = (
    b"rc4",
    b"aes",
    b"md5",
    b"sha1",
    b"sha256",
    b"base64",
    b"encrypt",
    b"decrypt",
)
_PERSIST_TERMS = (
    b"rc.local",
    b"init.d",
    b"crontab",
    b"authorized_keys",
    b"passwd",
    b"shadow",
    b"chkconfig",
)
_PROC_TERMS = (b"/proc/", b"/proc/sys", b"getpid", b"kill(", b"parent pid")
_THREAD_TERMS = (b"pthread", b"pthread_create", b"mutex", b"thread ")
_OBFUSCATOR_TERMS = (b"mllvm", b"llvm-obfuscator", b"obfus")
_PACKER_TERMS = (b"vmprotect", b"themida", b"aspack", b"morpher")


def _feature_table() -> list[str]:
    """The ordered feature vector, constructed from grouped literals.

    Centralising the names list in one function (rather than one giant literal)
    keeps the ordering single-source while remaining independent of any data.
    """
    basic = [
        "elf_class_is64",
        "elf_endian_little",
        "elf_osabi",
        "elf_type_exec",
        "elf_type_dyn",
        "elf_type_other",
        "elf_machine_raw",
        "elf_machine_i386",
        "elf_machine_x86_64",
        "elf_machine_arm",
        "elf_machine_aarch64",
        "elf_machine_mips",
        "elf_machine_ppc",
        "elf_machine_other",
        "elf_entry_point",
        "elf_has_entry",
        "elf_e_flags",
        "elf_phnum",
        "elf_shnum",
        "elf_file_size",
        "elf_log_file_size",
    ]
    bytes_ = [
        "elf_entropy_overall",
        "elf_entropy_first4k",
        "elf_entropy_last4k",
        "elf_zero_byte_ratio",
        "elf_ascii_byte_ratio",
        "elf_unique_byte_ratio",
        "elf_high_entropy_block_ratio",
        "elf_max_zero_run_ratio",
        "elf_max_ident_run_ratio",
        "elf_overlay_bytes",
    ]
    phdrs = [
        "elf_ph_load_count",
        "elf_ph_exec_count",
        "elf_ph_write_count",
        "elf_ph_rwx_count",
        "elf_ph_has_rwx",
        "elf_ph_has_interp",
        "elf_ph_interp_size",
        "elf_ph_max_align",
        "elf_ph_load_max_size",
        "elf_ph_load_sum_size",
        "elf_ph_min_memsz",
        "elf_ph_max_vaddr",
    ]
    sections = [
        "elf_sh_code_count",
        "elf_sh_data_count",
        "elf_sh_has_text",
        "elf_sh_has_data",
        "elf_sh_has_rodata",
        "elf_sh_has_bss",
        "elf_sh_has_symtab",
        "elf_sh_has_dynsym",
        "elf_sh_has_strtab",
        "elf_sh_has_dynamic",
        "elf_sh_stripped",
        "elf_sh_has_debug",
        "elf_sh_null_count",
        "elf_sh_max_size",
        "elf_sh_sum_size",
        "elf_sh_unknown_name_count",
        "elf_sh_has_rel_rela",
        "elf_sh_has_hash",
    ]
    dynamic = [
        "elf_dyn_needed_count",
        "elf_dyn_imported_lib_count",
        "elf_dyn_has_rpath",
        "elf_dyn_has_runpath",
        "elf_dyn_has_soname",
        "elf_dyn_sym_count",
        "elf_dyn_entry_count",
        "elf_dyn_has_textrel",
        "elf_dyn_has_bind_now",
        "elf_dyn_has_flags_1",
        "elf_dyn_flags_1_value",
    ]
    strings = [
        "elf_str_run_count",
        "elf_str_max_len",
        "elf_has_url",
        "elf_has_http",
        "elf_has_ipv4",
        "elf_has_shell_cmd",
        "elf_has_system_exec",
        "elf_has_busybox",
        "elf_has_wget_curl",
        "elf_has_telnet",
        "elf_has_crypto_terms",
        "elf_has_network_terms",
        "elf_has_ddos_terms",
        "elf_has_persistence_terms",
        "elf_has_proc_terms",
        "elf_has_thread_terms",
    ]
    packing = [
        "elf_pack_upx_header",
        "elf_pack_upx_string",
        "elf_pack_suspicious_strings",
        "elf_pack_high_entropy_overall",
        "elf_pack_obfuscator_terms",
    ]
    return basic + bytes_ + phdrs + sections + dynamic + strings + packing


#: The complete, ordered feature vector. Recomputing once at import is cheap and
#: guarantees the schema and the extractor share one ordering source.
ELF_FEATURE_NAMES: tuple[str, ...] = tuple(_feature_table())


def detect_elf(data: bytes | bytearray | memoryview) -> bool:
    """True when ``data`` starts with the ELF magic bytes."""
    view = memoryview(data)
    return len(view) >= 4 and bytes(view[:4]) == ELF_MAGIC


def _entropy(chunk: bytes) -> float:
    """Shannon entropy (bits per byte) of ``chunk`` in [0, 8]. Empty -> 0."""
    if not chunk:
        return 0.0
    counts = [0] * 256
    for byte in chunk:
        counts[byte] += 1
    size = len(chunk)
    total = 0.0
    for count in counts:
        if count:
            prob = count / size
            total -= prob * math.log2(prob)
    return total


def _parse_header(
    data: bytes,
) -> dict[str, Any] | None:
    """Parse the ELF header; returns a dict or None when impossible to parse.

    The returned dict carries the class/endian/byte-order machinery needed by
    the program- and section-header parsers, so they cannot disagree about
    which struct format to use.
    """
    if len(data) < 16 or not detect_elf(data):
        return None
    elf_class = data[EI_CLASS]
    endian = data[EI_DATA]
    if elf_class not in (ELFCLASS32, ELFCLASS64) or endian not in (
        ELFDATA2LSB,
        ELFDATA2MSB,
    ):
        return None
    order = "<" if endian == ELFDATA2LSB else ">"
    if elf_class == ELFCLASS64:
        if len(data) < 64:
            return None
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags = (
            struct.unpack_from(order + "HHIIQQI", data, 16)
        )
        e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(order + "HHHHHH", data, 52)
        )
        phdr_fmt = order + "IIQQQQQQ"
        phdr_size = 56
        shdr_fmt = order + "IIQQQQIIQQ"
        shdr_size = 64
        dyn_fmt = order + "qQ"
        dyn_size = 16
    else:
        if len(data) < 52:
            return None
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags = (
            struct.unpack_from(order + "HHIIIII", data, 16)
        )
        e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = (
            struct.unpack_from(order + "HHHHHH", data, 40)
        )
        phdr_fmt = order + "IIIIIIII"
        phdr_size = 32
        shdr_fmt = order + "IIIIIIIIII"
        shdr_size = 40
        dyn_fmt = order + "iI"
        dyn_size = 8
    return {
        "class": elf_class,
        "order": order,
        "e_type": e_type,
        "e_machine": e_machine,
        "e_entry": e_entry,
        "e_phoff": e_phoff,
        "e_shoff": e_shoff,
        "e_flags": e_flags,
        "e_ehsize": e_ehsize,
        "e_phentsize": e_phentsize,
        "e_phnum": e_phnum,
        "e_shentsize": e_shentsize,
        "e_shnum": e_shnum,
        "e_shstrndx": e_shstrndx,
        "osabi": data[7],
        "phdr_fmt": phdr_fmt,
        "phdr_size": phdr_size,
        "shdr_fmt": shdr_fmt,
        "shdr_size": shdr_size,
        "dyn_fmt": dyn_fmt,
        "dyn_size": dyn_size,
    }


def _parse_program_headers(
    data: bytes, hdr: dict[str, Any]
) -> list[tuple[int, int, int, int, int]]:
    """Program headers as ``(p_type, p_flags, p_offset, p_filesz, p_align)``."""
    out: list[tuple[int, int, int, int, int]] = []
    order = hdr["order"]
    count = min(hdr["e_phnum"], MAX_PHDRS)
    if hdr["e_phoff"] <= 0 or count <= 0:
        return out
    size = hdr["phdr_size"]
    base = hdr["e_phoff"]
    need = size * count
    if base < 0 or base + need > len(data):
        # Truncated table: parse what fits, deterministically.
        count = max(0, (len(data) - base) // size) if base < len(data) else 0
        count = min(count, MAX_PHDRS)
    for i in range(count):
        off = base + i * size
        if off + size > len(data):
            break
        try:
            if hdr["class"] == ELFCLASS64:
                p_type, p_flags, p_offset, vaddr, _paddr, p_filesz, _memsz, p_align = (
                    struct.unpack_from(order + "IIQQQQQQ", data, off)
                )
            else:
                p_type, p_offset, _vaddr, _paddr, p_filesz, _memsz, p_flags, p_align = (
                    struct.unpack_from(order + "IIIIIIII", data, off)
                )
        except struct.error:
            break
        out.append((p_type, p_flags, p_offset, p_filesz, p_align))
    return out


def _parse_section_headers(
    data: bytes, hdr: dict[str, Any]
) -> list[tuple[int, int, int, int]]:
    """Section headers as ``(sh_type, sh_flags, sh_offset, sh_size)``."""
    out: list[tuple[int, int, int, int]] = []
    order = hdr["order"]
    count = min(hdr["e_shnum"], MAX_SECTIONS)
    if hdr["e_shoff"] <= 0 or count <= 0:
        return out
    size = hdr["shdr_size"]
    base = hdr["e_shoff"]
    need = size * count
    if base < 0 or base + need > len(data):
        count = max(0, (len(data) - base) // size) if base < len(data) else 0
        count = min(count, MAX_SECTIONS)
    for i in range(count):
        off = base + i * size
        if off + size > len(data):
            break
        try:
            if hdr["class"] == ELFCLASS64:
                _name, sh_type, sh_flags, _addr, sh_offset, sh_size, _link, _info = (
                    struct.unpack_from(order + "IIQQQQII", data, off)
                )
            else:
                _name, sh_type, sh_flags, _addr, sh_offset, sh_size, _link, _info = (
                    struct.unpack_from(order + "IIIIIIII", data, off)
                )
        except struct.error:
            break
        out.append((sh_type, sh_flags, sh_offset, sh_size))
    return out


def _section_names(data: bytes, hdr: dict[str, Any]) -> list[str]:
    """Decode section names from the section name string table, best-effort."""
    if hdr["e_shstrndx"] >= min(hdr["e_shnum"], MAX_SECTIONS):
        return []
    order = hdr["order"]
    size = hdr["shdr_size"]
    base = hdr["e_shoff"]
    if base < 0:
        return []
    off = base + hdr["e_shstrndx"] * size
    if hdr["class"] == ELFCLASS64:
        try:
            _name, sh_type, sh_flags, _a, sh_offset, sh_size, _l, _i, _al, _es = (
                struct.unpack_from(order + "IIQQQQIIQQ", data, off)
            )
        except struct.error:
            return []
    else:
        try:
            _name, sh_type, sh_flags, _a, sh_offset, sh_size, _l, _i, _al, _es = (
                struct.unpack_from(order + "IIIIIIIIII", data, off)
            )
        except struct.error:
            return []
    if sh_type != SHT_STRTAB or sh_offset < 0 or sh_size <= 0:
        return []
    if sh_offset + sh_size > len(data):
        return []
    table = data[sh_offset : sh_offset + sh_size]
    names: list[str] = []
    for shdr in range(min(hdr["e_shnum"], MAX_SECTIONS)):
        entry_off = base + shdr * size
        if entry_off + 4 > len(data):
            break
        try:
            (name_off,) = struct.unpack_from(order + "I", data, entry_off)
        except struct.error:
            break
        if name_off >= len(table):
            continue
        end = table.find(b"\x00", name_off)
        if end == -1:
            end = len(table)
        names.append(table[name_off:end].decode("utf-8", "replace"))
    return names


def _parse_dynamic(
    data: bytes, hdr: dict[str, Any]
) -> dict[str, Any]:
    """Parse the dynamic section, best-effort, with explicit defaults."""
    out: dict[str, Any] = {
        "needed": 0,
        "needed_names": [],
        "rpath": 0,
        "runpath": 0,
        "soname": 0,
        "textrel": 0,
        "bind_now": 0,
        "flags_1": 0,
        "aux_filter": 0,
        "entries": 0,
        "dynsym": 0,
        "strtab": None,
        "strsz": 0,
    }
    dyn_sec: tuple[int, int] | None = None
    for (sh_type, _flags, sh_offset, sh_size) in _parse_section_headers(data, hdr):
        if sh_type == SHT_DYNAMIC:
            dyn_sec = (sh_offset, sh_size)
            break
    if dyn_sec is None:
        # Fall back to the PT_DYNAMIC program header.
        for (p_type, _f, p_offset, p_filesz, _a) in _parse_program_headers(data, hdr):
            if p_type == PT_DYNAMIC:
                dyn_sec = (p_offset, p_filesz)
                break
    if dyn_sec is None:
        return out
    offset, size = dyn_sec
    fmt = hdr["dyn_fmt"]
    entry_size = hdr["dyn_size"]
    if offset < 0 or size <= 0 or offset + size > len(data):
        return out
    limit = min(size // entry_size, MAX_DYN_ENTRIES)
    needed_offsets: list[int] = []
    entries = 0
    for i in range(limit):
        off = offset + i * entry_size
        try:
            tag, val = struct.unpack_from(fmt, data, off)
        except struct.error:
            break
        if tag == DT_NULL:
            entries += 1
            break
        entries += 1
        if tag == DT_NEEDED:
            out["needed"] += 1
            needed_offsets.append(val)
        elif tag == DT_STRTAB:
            out["strtab"] = val
        elif tag == DT_STRSZ:
            out["strsz"] = val
        elif tag == DT_RPATH:
            out["rpath"] = 1
        elif tag == DT_RUNPATH:
            out["runpath"] = 1
        elif tag == DT_SONAME:
            out["soname"] = 1
        elif tag == DT_TEXTREL:
            out["textrel"] = 1
        elif tag == DT_BIND_NOW:
            out["bind_now"] = 1
        elif tag == DT_FLAGS_1:
            out["flags_1"] = val
        elif tag in (DT_AUXILIARY, DT_FILTER):
            out["aux_filter"] = 1
    out["entries"] = entries

    # Resolve DT_NEEDED names through the dynamic string table, boundedly.
    strtab = out.get("strtab")
    if isinstance(strtab, int) and strtab is not None and needed_offsets:
        strsz = int(out["strsz"])
        if 0 < strsz <= (1 << 20) and strtab + strsz <= len(data):
            table = data[strtab : strtab + strsz]
            names: list[str] = []
            for off in needed_offsets[: MAX_NEEDED_NAMES]:
                if 0 <= off < len(table):
                    end = table.find(b"\x00", off)
                    if end == -1:
                        end = len(table)
                    text = table[off:end].decode("utf-8", "replace")
                    if text:
                        names.append(text)
            out["needed_names"] = names

    # Dynamic symbol count from the SHT_DYNSYM section when present.
    for (sh_type, _f, sh_offset, sh_size) in _parse_section_headers(data, hdr):
        if sh_type == SHT_DYNSYM and hdr["e_shentsize"] and sh_size >= hdr["dyn_size"]:
            out["dynsym"] = sh_size // max(hdr["dyn_size"], 1)
            break
    return out


def _scan_strings(data: bytes, limit: int = SCAN_LIMIT) -> tuple[int, int]:
    """Count ASCII runs (len >= MIN_STR_RUN) and find the longest run.

    Reads at most ``limit`` bytes. Values are deterministic and capped
    (:data:`MAX_STR_RUNS`), so the result is a bounded summary of the buffer.
    """
    chunk = data[:limit]
    count = 0
    max_len = 0
    current = 0
    for byte in chunk:
        if 0x20 <= byte <= 0x7E:
            current += 1
            if current > max_len:
                max_len = current
        else:
            if current >= MIN_STR_RUN:
                count += 1
                if count >= MAX_STR_RUNS:
                    break
            current = 0
    if current >= MIN_STR_RUN and count < MAX_STR_RUNS:
        count += 1
    return count, max_len


def _block_entropy_summary(chunk: bytes) -> tuple[int, int]:
    """(#blocks, #blocks with entropy > 7.2) over the first :data:`BLOCK_LIMIT`."""
    high = 0
    blocks = 0
    sample = chunk[: BLOCK_SIZE * BLOCK_LIMIT]
    for i in range(0, len(sample), BLOCK_SIZE):
        block = sample[i : i + BLOCK_SIZE]
        if not block:
            break
        blocks += 1
        if _entropy(block) > 7.2:
            high += 1
    return blocks, high


def _ipv4_present(lower: bytes) -> bool:
    """Deterministic, regex-free IPv4-dotted-quad presence scan."""
    i = 0
    n = len(lower)
    while i < n:
        if 48 <= lower[i] <= 57:
            digits = 0
            while i < n and 48 <= lower[i] <= 57:
                digits += 1
                i += 1
            if digits in (1, 2, 3) and i < n and lower[i] == 46:
                # Checked one octet + dot; require three more octets below.
                j = i + 1
                ok = True
                for _ in range(3):
                    k = j
                    while k < n and 48 <= lower[k] <= 57:
                        k += 1
                    if k == j or k - j > 3:
                        ok = False
                        break
                    if _ < 2:
                        if k >= n or lower[k] != 46:
                            ok = False
                            break
                        j = k + 1
                    else:
                        j = k
                if ok:
                    return True
        else:
            i += 1
    return False


def extract_elf_features(
    data: bytes | bytearray | memoryview,
    *,
    scan_limit: int = SCAN_LIMIT,
) -> dict[str, float]:
    """Extract the ordered ELF feature vector from a raw buffer.

    Raises :class:`ValueError` for a non-ELF buffer (use :func:`detect_elf` as
    the gate). Deterministic: same bytes in, same dict out, on any platform.
    """
    raw = bytes(data)
    header = _parse_header(raw)
    if header is None:
        raise ValueError("not a parseable ELF buffer")

    hdr = header
    features: dict[str, float] = {}

    # -- basic header -------------------------------------------------------
    features["elf_class_is64"] = float(hdr["class"] == ELFCLASS64)
    features["elf_endian_little"] = float(hdr["order"] == "<")
    features["elf_osabi"] = float(hdr["osabi"])
    features["elf_type_exec"] = float(hdr["e_type"] == ET_EXEC)
    features["elf_type_dyn"] = float(hdr["e_type"] == ET_DYN)
    features["elf_type_other"] = float(hdr["e_type"] not in (ET_EXEC, ET_DYN))
    machine = hdr["e_machine"]
    features["elf_machine_raw"] = float(machine)
    features["elf_machine_i386"] = float(machine == EM_386)
    features["elf_machine_x86_64"] = float(machine == EM_X86_64)
    features["elf_machine_arm"] = float(machine == EM_ARM)
    features["elf_machine_aarch64"] = float(machine == EM_AARCH64)
    features["elf_machine_mips"] = float(machine == EM_MIPS)
    features["elf_machine_ppc"] = float(machine in (EM_PPC, EM_PPC64))
    features["elf_machine_other"] = float(
        machine
        not in (
            EM_386,
            EM_X86_64,
            EM_ARM,
            EM_AARCH64,
            EM_MIPS,
            EM_PPC,
            EM_PPC64,
        )
    )
    entry = int(hdr["e_entry"] or 0)
    features["elf_entry_point"] = float(entry)
    features["elf_has_entry"] = float(entry != 0)
    features["elf_e_flags"] = float(hdr["e_flags"])
    features["elf_phnum"] = float(hdr["e_phnum"])
    features["elf_shnum"] = float(hdr["e_shnum"])
    features["elf_file_size"] = float(len(raw))
    features["elf_log_file_size"] = float(math.log1p(len(raw)))

    # -- byte statistics -----------------------------------------------------
    sample = raw[: min(scan_limit, len(raw))]
    features["elf_entropy_overall"] = float(_entropy(sample))
    features["elf_entropy_first4k"] = float(_entropy(sample[:4096]))
    features["elf_entropy_last4k"] = float(_entropy(sample[-4096:]))
    if sample:
        zero = sum(1 for b in sample if b == 0)
        ascii_count = sum(1 for b in sample if 0x20 <= b <= 0x7E)
        unique = len(set(sample))
        features["elf_zero_byte_ratio"] = float(zero / len(sample))
        features["elf_ascii_byte_ratio"] = float(ascii_count / len(sample))
        features["elf_unique_byte_ratio"] = float(unique / 256.0)
    else:
        features["elf_zero_byte_ratio"] = 0.0
        features["elf_ascii_byte_ratio"] = 0.0
        features["elf_unique_byte_ratio"] = 0.0
    blocks, high = _block_entropy_summary(sample)
    features["elf_high_entropy_block_ratio"] = float(
        (high / blocks) if blocks else 0.0
    )

    max_zero = 0
    current = 0
    max_run = 0
    current_run = 0
    prev = -1
    for b in sample:
        if b == 0:
            current += 1
            if current > max_zero:
                max_zero = current
        else:
            current = 0
        if b == prev:
            current_run += 1
        else:
            current_run = 1
            prev = b
        if current_run > max_run:
            max_run = current_run
    denom = len(sample) or 1
    features["elf_max_zero_run_ratio"] = float(max_zero / denom)
    features["elf_max_ident_run_ratio"] = float(max_run / denom)

    # -- overlay / appended-data extent --------------------------------------
    extent = max(len(raw[: header["e_ehsize"] or 52]), 0) if header["e_ehsize"] else 52
    extent = max(extent, 0)
    for (_t, _f, _o, _s, _a) in _parse_program_headers(raw, hdr):
        if _o >= 0 and _s >= 0:
            extent = max(extent, min(_o + _s, len(raw)))
    for (_t, _f, _o, _s) in _parse_section_headers(raw, hdr):
        if _o >= 0 and _s >= 0:
            extent = max(extent, min(_o + _s, len(raw)))
    features["elf_overlay_bytes"] = float(max(0, len(raw) - extent))

    # -- program headers -----------------------------------------------------
    phdrs = _parse_program_headers(raw, hdr)
    order = hdr["order"]
    full_phdrs: list[tuple[int, int, int, int, int]] = []
    for i in range(len(phdrs)):
        off = hdr["e_phoff"] + i * hdr["phdr_size"]
        try:
            if hdr["class"] == ELFCLASS64:
                _pt, _pf, _po, _pv, _pp, _fs, _ms, _pa = struct.unpack_from(
                    order + "IIQQQQQQ", raw, off
                )
            else:
                _pt, _po, _pv, _pp, _fs, _ms, _pf, _pa = struct.unpack_from(
                    order + "IIIIIIII", raw, off
                )
            full_phdrs.append((_pt, _pf, _ms, _pv, _pa))
        except struct.error:
            break
    load_count = exec_count = write_count = rwx_count = interp = 0
    interp_size = 0.0
    max_align = 0.0
    load_max = 0.0
    load_sum = 0.0
    max_vaddr = 0.0
    memsizes: list[int] = []
    for (p_type, p_flags, p_memsz, p_vaddr, p_align) in full_phdrs:
        max_align = max(max_align, float(p_align))
        max_vaddr = max(max_vaddr, float(p_vaddr))
        if p_type == PT_LOAD:
            load_count += 1
            if p_memsz > 0:
                memsizes.append(p_memsz)
        if p_type == PT_INTERP:
            interp += 1
            interp_size = max(interp_size, float(p_memsz))
        if p_flags & 0x1:  # PF_X
            exec_count += 1
        if p_flags & 0x2:  # PF_W
            write_count += 1
        if p_flags & 0x1 and p_flags & 0x2 and p_flags & 0x4:
            rwx_count += 1
    # Note: load segment byte sizes come from the compact phdr tuples below.
    for (p_type, _f, _o, _s, _a) in phdrs:
        if p_type == PT_LOAD:
            load_max = max(load_max, float(_s))
            load_sum += float(_s)
    nonzero_memsz = [m for m in memsizes if m > 0] or [0]
    features["elf_ph_load_count"] = float(load_count)
    features["elf_ph_exec_count"] = float(exec_count)
    features["elf_ph_write_count"] = float(write_count)
    features["elf_ph_rwx_count"] = float(rwx_count)
    features["elf_ph_has_rwx"] = float(rwx_count > 0)
    features["elf_ph_has_interp"] = float(interp > 0)
    features["elf_ph_interp_size"] = float(interp_size)
    features["elf_ph_max_align"] = float(max_align)
    features["elf_ph_load_max_size"] = float(load_max)
    features["elf_ph_load_sum_size"] = float(load_sum)
    features["elf_ph_min_memsz"] = float(min(nonzero_memsz))
    features["elf_ph_max_vaddr"] = float(max_vaddr)

    # -- section headers -----------------------------------------------------
    sections = _parse_section_headers(raw, hdr)
    names = _section_names(raw, hdr)
    code_count = data_count = null_count = unknown_names = 0
    has_text = has_data = has_rodata = has_bss = 0
    has_symtab = has_dynsym = has_strtab = has_dynamic = has_debug = 0
    has_rel = has_hash = 0
    max_size = 0.0
    sum_size = 0.0
    for i, (sh_type, sh_flags, sh_offset, sh_size) in enumerate(sections):
        sum_size += float(sh_size)
        max_size = max(max_size, float(sh_size))
        if sh_type == SHT_NULL:
            null_count += 1
        if sh_type == SHT_PROGBITS:
            if sh_flags & SHF_EXECINSTR:
                code_count += 1
                has_text = 1
            elif sh_flags & SHF_WRITE:
                data_count += 1
                has_data = 1
            else:
                has_rodata = 1
        elif sh_type == SHT_NOBITS:
            has_bss = 1
        elif sh_type == SHT_SYMTAB:
            has_symtab = 1
        elif sh_type == SHT_DYNSYM:
            has_dynsym = 1
        elif sh_type == SHT_STRTAB:
            has_strtab = 1
        elif sh_type == SHT_DYNAMIC:
            has_dynamic = 1
        elif sh_type == SHT_DWARF:
            has_debug = 1
        elif sh_type in (SHT_REL, SHT_RELA):
            has_rel = 1
        elif sh_type == SHT_HASH:
            has_hash = 1
        if i < len(names):
            name = names[i]
            if name.startswith(".debug"):
                has_debug = 1
            if name in (".hash", ".gnu.hash"):
                has_hash = 1
            if not name:
                unknown_names += 1
    features["elf_sh_code_count"] = float(code_count)
    features["elf_sh_data_count"] = float(data_count)
    features["elf_sh_has_text"] = float(has_text)
    features["elf_sh_has_data"] = float(has_data)
    features["elf_sh_has_rodata"] = float(has_rodata)
    features["elf_sh_has_bss"] = float(has_bss)
    features["elf_sh_has_symtab"] = float(has_symtab)
    features["elf_sh_has_dynsym"] = float(has_dynsym)
    features["elf_sh_has_strtab"] = float(has_strtab)
    features["elf_sh_has_dynamic"] = float(has_dynamic)
    features["elf_sh_stripped"] = float(not (has_symtab or has_dynsym))
    features["elf_sh_has_debug"] = float(has_debug)
    features["elf_sh_null_count"] = float(null_count)
    features["elf_sh_max_size"] = float(max_size)
    features["elf_sh_sum_size"] = float(sum_size)
    features["elf_sh_unknown_name_count"] = float(unknown_names)
    features["elf_sh_has_rel_rela"] = float(has_rel)
    features["elf_sh_has_hash"] = float(has_hash)

    # -- dynamic --------------------------------------------------------------
    dyn = _parse_dynamic(raw, hdr)
    features["elf_dyn_needed_count"] = float(dyn["needed"])
    needed_names = set(dyn["needed_names"])
    features["elf_dyn_imported_lib_count"] = float(
        min(len(needed_names), MAX_NEEDED_NAMES)
    )
    features["elf_dyn_has_rpath"] = float(dyn["rpath"])
    features["elf_dyn_has_runpath"] = float(dyn["runpath"])
    features["elf_dyn_has_soname"] = float(dyn["soname"])
    features["elf_dyn_sym_count"] = float(dyn["dynsym"])
    features["elf_dyn_entry_count"] = float(dyn["entries"])
    features["elf_dyn_has_textrel"] = float(dyn["textrel"])
    features["elf_dyn_has_bind_now"] = float(dyn["bind_now"])
    features["elf_dyn_has_flags_1"] = float(dyn["flags_1"] != 0)
    features["elf_dyn_flags_1_value"] = float(dyn["flags_1"])

    # -- strings --------------------------------------------------------------
    lower = raw.lower()[: min(scan_limit, len(raw))]
    str_count, str_max = _scan_strings(raw, limit=scan_limit)
    features["elf_str_run_count"] = float(str_count)
    features["elf_str_max_len"] = float(str_max)
    any_term = lambda terms: any((t in lower) for t in terms)  # noqa: E731
    features["elf_has_url"] = float(any_term(_HTTP_TERMS))
    features["elf_has_http"] = float(
        any_term((b"http://", b"https://"))
    )
    features["elf_has_ipv4"] = float(_ipv4_present(lower))
    features["elf_has_shell_cmd"] = float(any_term(_SHELL_TERMS))
    features["elf_has_system_exec"] = float(any_term(_SYSTEM_TERMS))
    features["elf_has_busybox"] = float(b"/bin/busybox" in lower)
    features["elf_has_wget_curl"] = float(
        any_term((b"wget", b"curl ", b"curl."))
    )
    features["elf_has_telnet"] = float(b"telnet" in lower)
    features["elf_has_crypto_terms"] = float(any_term(_CRYPTO_TERMS))
    features["elf_has_network_terms"] = float(any_term(_NET_TERMS))
    features["elf_has_ddos_terms"] = float(any_term(_DDOS_TERMS))
    features["elf_has_persistence_terms"] = float(any_term(_PERSIST_TERMS))
    features["elf_has_proc_terms"] = float(any_term(_PROC_TERMS))
    features["elf_has_thread_terms"] = float(any_term(_THREAD_TERMS))

    # -- packing / obfuscation ------------------------------------------------
    head = raw[:4096]
    features["elf_pack_upx_header"] = float(
        any(magic in head for magic in (b"UPX!", b"URX!", b"UPX0", b"UPX1"))
    )
    features["elf_pack_upx_string"] = float(b"UPX" in lower)
    features["elf_pack_suspicious_strings"] = float(any_term(_PACKER_TERMS))
    features["elf_pack_high_entropy_overall"] = float(
        _entropy(sample) > 7.2
    )
    features["elf_pack_obfuscator_terms"] = float(any_term(_OBFUSCATOR_TERMS))

    missing = set(ELF_FEATURE_NAMES) - set(features)
    if missing:
        raise AssertionError(f"extractor omitted features: {sorted(missing)}")
    # Guarantee every value is finite (struct-sourced ints can exceed int64 for
    # huge ELF headers only; clamp such pathological values to a large bound).
    for name in ELF_FEATURE_NAMES:
        value = features[name]
        if not math.isfinite(value):
            features[name] = float(9.0e15 if value > 0 else -9.0e15)
    return {name: features[name] for name in ELF_FEATURE_NAMES}


__all__ = [
    "ELF_FEATURE_NAMES",
    "ELF_MAGIC",
    "EXTRACTOR_NAME",
    "EXTRACTOR_VERSION",
    "detect_elf",
    "extract_elf_features",
]
