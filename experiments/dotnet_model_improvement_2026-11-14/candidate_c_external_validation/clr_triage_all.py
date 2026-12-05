"""External malware validation, step 6: static CLR triage of all acquired
binaries. Validates DOS/PE headers, optional header, CLR data directory
(index 14), CLR header and metadata streams. Records machine, EXE/DLL,
runtime, mixed-mode/obfuscation indicators. No sample is executed.
"""
from __future__ import annotations

import io
import json
import sys
import contextlib
from pathlib import Path

import pefile

ROOT = Path("D:/MalGuard")
EV = ROOT / "experiments" / "dotnet_model_improvement_2026-11-14" / "candidate_c_external_validation"
sys.path.insert(0, str(ROOT))

DIRS = Path("D:/MalGuard-ResearchData/dotnet_external_malware")

MACHINE = {0x14C: "I386", 0x8664: "AMD64", 0xAA64: "ARM64", 0x1C0: "ARM", 0x1C4: "ARMNT"}


def triage(path: Path) -> dict:
    rec = {"sha256": path.stem, "path": str(path), "size": path.stat().st_size}
    try:
        data = path.read_bytes()
    except OSError as e:
        rec["valid_managed"] = False
        rec["classification"] = "read_error"
        rec["error"] = str(e)[:160]
        return rec
    if len(data) < 64 or data[:2] != b"MZ":
        rec["valid_managed"] = False
        rec["classification"] = "not_pe_dos_header"
        return rec
    try:
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            pe = pefile.PE(data=data, fast_load=False)
    except Exception as e:  # noqa: BLE001
        rec["valid_managed"] = False
        rec["classification"] = f"pe_parse_error:{type(e).__name__}"
        rec["error"] = str(e)[:160]
        return rec
    rec["machine"] = MACHINE.get(pe.FILE_HEADER.Machine, f"0x{pe.FILE_HEADER.Machine:04x}")
    rec["is_dll"] = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    opt = pe.OPTIONAL_HEADER
    clr = None
    try:
        entry = opt.DATA_DIRECTORY[14]
        if entry.VirtualAddress and entry.Size:
            clr = entry
    except (IndexError, AttributeError):
        pass
    rec["clr_dir_present"] = clr is not None
    if not clr:
        rec["valid_managed"] = False
        rec["classification"] = "native_pe_no_clr"
        return rec
    try:
        rva = clr.VirtualAddress
        off = pe.get_offset_from_rva(rva)
        import struct
        maj_rt, min_rt, md_rva, md_size, flags = struct.unpack_from("<HHIII", data, off + 4)
        rec["runtime_version"] = f"{maj_rt}.{min_rt}"
        rec["com_flags"] = flags
        rec["il_only"] = bool(flags & 0x1)
        rec["bit32_required"] = bool(flags & 0x2)
        rec["strongname_signed"] = bool(flags & 0x8)
        md_off = pe.get_offset_from_rva(md_rva)
        if data[md_off: md_off + 4] != b"BSJB":
            rec["valid_managed"] = False
            rec["classification"] = "clr_dir_invalid_metadata_root"
            return rec
        # parse stream names from metadata root
        streams = []
        try:
            ver_len = struct.unpack_from("<I", data, md_off + 12)[0]
            p = md_off + 16 + ver_len
            n_streams, = struct.unpack_from("<H", data, p + 2)
            p += 4
            for _ in range(n_streams):
                s_off, s_size = struct.unpack_from("<II", data, p)
                p += 8
                name = data[p: data.index(b"\x00", p)].decode("ascii", errors="replace")
                p += len(name) + 1
                p = (p + 3) & ~3
                streams.append(name)
        except Exception:
            streams = ["parse_error"]
        rec["metadata_streams"] = streams
        rec["valid_managed"] = True
        rec["classification"] = "managed_clr_valid"
        name_indicators = []
        text = " ".join(s.lower() for s in streams)
        for token in ("confuser", "dotfuscator", "smartassembly", "obfuscat", "reactor", "beebyte", "guard", "#baml", "costura"):
            if token in text:
                name_indicators.append(token)
        rec["obfuscation_name_indicators"] = name_indicators
    except Exception as e:  # noqa: BLE001
        rec["valid_managed"] = False
        rec["classification"] = f"clr_parse_error:{type(e).__name__}"
        rec["error"] = str(e)[:160]
    return rec


def main() -> None:
    out_path = EV / (sys.argv[2] if len(sys.argv) > 2 else "clr_triage.jsonl")
    out = open(out_path, "w", encoding="utf-8")
    counts: dict[str, int] = {}
    arch_counts: dict[str, int] = {}
    n = 0
    want = set(sys.argv[1:])
    for sub, src in (("malwarebazaar", "malwarebazaar_dotnet_tag"),
                     ("orderofsixangles_managed_dotnet", "oosa_managed_dotnet"),
                     ("dikediataset", "dikediataset")):
        if want and sub not in want:
            continue
        d = DIRS / sub
        if not d.exists():
            continue
        for p in sorted(d.glob("*.bin")) or sorted(d.glob("*.exe")):
            rec = triage(p)
            rec["source"] = src
            out.write(json.dumps(rec) + "\n")
            counts[rec["classification"]] = counts.get(rec["classification"], 0) + 1
            if rec.get("valid_managed"):
                arch_counts[rec.get("machine", "?")] = arch_counts.get(rec.get("machine", "?"), 0) + 1
            n += 1
            if n % 50 == 0:
                print(n, "triaged", flush=True)
    out.close()
    print("total:", n)
    print("classifications:", counts)
    print("managed arch:", arch_counts)


if __name__ == "__main__":
    main()
