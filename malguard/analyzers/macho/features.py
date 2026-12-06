from __future__ import annotations

import math
from collections import Counter
from pathlib import Path

from malguard.analyzers.macho.parser import (
    ANALYSIS_WINDOW,
    MachOParseResult,
    MachOThin,
    parse_macho,
)
from malguard.common.types import FeatureAccumulator, FeatureVector


SUSPICIOUS_IMPORT_HINTS = (
    "system", "exec", "ptrace", "task_for_pid", "dlopen", "dlsym", "mprotect",
    "connect", "socket", "open", "unlink", "chmod", "chown",
)


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _section_entropy(buf: bytes, offset: int, size: int) -> float | None:
    if offset < 0 or size <= 0 or offset >= len(buf):
        return None
    chunk = buf[offset:min(len(buf), offset + min(size, 65536))]
    if not chunk:
        return None
    return round(_entropy(chunk), 4)


def summarize_thin(thin: MachOThin, raw: bytes | None = None) -> dict:
    sections = []
    high_entropy_sections = 0
    executable_sections = 0
    writable_exec_sections = 0
    for seg in thin.segments:
        for sec in seg.sections:
            ent = _section_entropy(raw or b"", sec.offset, sec.size)
            if ent is not None and ent >= 7.2 and sec.size >= 1024:
                high_entropy_sections += 1
            is_exec = bool(seg.initprot & 0x4)
            is_write = bool(seg.initprot & 0x2)
            if is_exec:
                executable_sections += 1
            if is_exec and is_write:
                writable_exec_sections += 1
            sections.append({
                "name": sec.name,
                "segment": sec.segment,
                "addr": sec.addr,
                "size": sec.size,
                "offset": sec.offset,
                "align": sec.align,
                "flags": sec.flags,
                "entropy": ent,
                "executable": is_exec,
                "writable": is_write,
            })
    imports = list(thin.dylibs)
    suspicious_import_hints = [d for d in imports if any(h in d.lower() for h in SUSPICIOUS_IMPORT_HINTS)]
    return {
        "is_64bit": thin.is_64,
        "endian": "little" if thin.endian == "<" else "big",
        "cpu_type": thin.cputype,
        "cpu_type_name": thin.cpu_name,
        "cpusubtype": thin.cpusubtype,
        "filetype": thin.filetype,
        "filetype_name": thin.filetype_name,
        "ncmds": thin.ncmds,
        "sizeofcmds": thin.sizeofcmds,
        "flags": thin.flags,
        "segment_count": len(thin.segments),
        "section_count": len(sections),
        "segments": [{
            "name": s.name, "vmaddr": s.vmaddr, "vmsize": s.vmsize, "fileoff": s.fileoff,
            "filesize": s.filesize, "maxprot": s.maxprot, "initprot": s.initprot,
            "nsects": s.nsects, "flags": s.flags,
        } for s in thin.segments],
        "sections": sections,
        "dylibs": imports,
        "rpaths": list(thin.rpaths),
        "entrypoint": thin.entrypoint,
        "entrypoint_type": thin.entrypoint_type,
        "uuid": thin.uuid,
        "build_platform": thin.build_platform,
        "min_version": thin.min_version,
        "code_signature": thin.code_signature or {"present": False},
        "encryption": thin.encryption or {"present": False},
        "symbols": thin.symbols or {"present": False, "count": 0},
        "high_entropy_sections": high_entropy_sections,
        "executable_sections": executable_sections,
        "writable_exec_sections": writable_exec_sections,
        "suspicious_import_hints": suspicious_import_hints,
        "warnings": list(thin.warnings),
        "errors": list(thin.errors),
        "truncated": thin.truncated,
    }


def extract_macho_features(
    file_path: Path,
    *,
    defaults_out: set[str] | None = None,
    contract_defaults_out: set[str] | None = None,
) -> tuple[FeatureVector, dict]:
    raw = file_path.read_bytes()[:ANALYSIS_WINDOW]
    result = parse_macho(raw)
    parsed = summarize_result(result, raw)
    features = build_feature_vector(parsed)
    # Zero is a valid structural observation (for example, no dylibs or no
    # malformed slices), not proof that the parser substituted a policy
    # default. This extractor has no name-level fallback-origin annotations,
    # so both provenance collectors intentionally remain empty.
    return features, parsed


def summarize_result(result: MachOParseResult, raw: bytes) -> dict:
    summary: dict = {
        "format": "macho",
        "kind": result.kind,
        "file_size": result.file_size,
        "warnings": list(result.warnings),
        "errors": list(result.errors),
        "slices": [],
        "analyzed_slices": [],
        "unsupported_slices": [],
        "malformed_slices": [],
    }
    if result.kind == "thin" and result.thin is not None:
        thin = summarize_thin(result.thin, raw)
        summary["thin"] = thin
        summary["analyzed_slices"] = [thin]
        summary["architectures"] = [thin["cpu_type_name"]]
    elif result.kind == "fat":
        for ref in result.slices:
            item = {
                "index": ref.index,
                "cputype": ref.cputype,
                "cpusubtype": ref.cpusubtype,
                "offset": ref.offset,
                "size": ref.size,
                "align": ref.align,
                "status": ref.status,
                "reason": ref.reason,
            }
            summary["slices"].append(item)
            if ref.status in {"invalid", "unsupported"}:
                (summary["malformed_slices"] if ref.status == "invalid" else summary["unsupported_slices"]).append(item)
        for thin in result.analyzed_slices:
            # slice buffer not retained; entropy best-effort unavailable per-slice unless read again, keep None
            summary["analyzed_slices"].append(summarize_thin(thin, b""))
        summary["architectures"] = [s.get("cpu_type_name") for s in summary["analyzed_slices"]]
    return summary


def build_feature_vector(parsed: dict) -> FeatureVector:
    slices = parsed.get("analyzed_slices") or []
    first = slices[0] if slices else {}
    f: FeatureAccumulator = {
        "file_kind": parsed.get("kind", "unknown"),
        "file_size": int(parsed.get("file_size", 0) or 0),
        "slice_count": len(parsed.get("slices", []) or slices or []),
        "analyzed_slice_count": len(slices),
        "malformed_slice_count": len(parsed.get("malformed_slices", [])),
        "unsupported_slice_count": len(parsed.get("unsupported_slices", [])),
        "is_64bit": bool(first.get("is_64bit", False)),
        "segment_count": int(first.get("segment_count", 0) or 0),
        "section_count": int(first.get("section_count", 0) or 0),
        "dylib_count": len(first.get("dylibs", []) or []),
        "rpath_count": len(first.get("rpaths", []) or []),
        "has_entrypoint": bool(first.get("entrypoint") is not None),
        "has_code_signature": bool((first.get("code_signature") or {}).get("present", False)),
        "has_encryption_info": bool((first.get("encryption") or {}).get("cryptid", 0)),
        "high_entropy_section_count": int(first.get("high_entropy_sections", 0) or 0),
        "writable_exec_section_count": int(first.get("writable_exec_sections", 0) or 0),
        "symbol_count": int((first.get("symbols") or {}).get("count", 0) or 0),
        "warning_count": len(parsed.get("warnings", [])) + sum(len(s.get("warnings", [])) for s in slices),
        "error_count": len(parsed.get("errors", [])) + sum(len(s.get("errors", [])) for s in slices),
    }
    return dict(f)
