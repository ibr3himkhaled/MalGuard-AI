"""Candidate B extractor: dotnet_metadata_v1 static .NET metadata features.

Pure static parsing with dnfile (read-only, never executes anything). The
public entry point is:

    extract_features(data: bytes) -> tuple[list[float], dict]

Returns (feature_vector, diagnostics). On any parse failure the vector is the
documented missing vector and diagnostics carries the error class. Output is
deterministic: identical bytes -> identical vector; no dependence on paths,
order or environment.
"""
from __future__ import annotations

import math
import struct
import sys
from pathlib import Path

import dnfile
import pefile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from schema.dotnet_metadata_v1 import (  # noqa: E402
    FEATURE_NAMES, N_FEATURES, _TABLE_ATTRS, missing_vector,
)

_LOG_CAP = 1e9  # log1p inputs are capped to keep values finite and bounded


def _log1p(x: float) -> float:
    return math.log1p(min(max(float(x), 0.0), _LOG_CAP))


def _entropy(b: bytes) -> float:
    if not b:
        return 0.0
    counts = [0] * 256
    for x in b:
        counts[x] += 1
    n = len(b)
    e = 0.0
    for c in counts:
        if c:
            p = c / n
            e -= p * math.log2(p)
    return e


def extract_features(data: bytes):
    diag = {"ok": False, "error": None, "runtime": None}
    vec = missing_vector()
    idx = {n: i for i, n in enumerate(FEATURE_NAMES)}

    try:
        pe = dnfile.dnPE(data=data)
    except Exception as exc:  # dnfile.PEFormatError and friends
        diag["error"] = f"{type(exc).__name__}"
        return vec, diag

    net = getattr(pe, "net", None)
    if net is None or not getattr(net, "metadata", None) or not getattr(net, "struct", None):
        diag["error"] = "NoClrMetadata"
        return vec, diag

    try:
        s = net.struct
        size = len(data)
        vec[idx["clr_cb"]] = float(s.cb)
        vec[idx["clr_runtime_major"]] = float(s.MajorRuntimeVersion)
        vec[idx["clr_runtime_minor"]] = float(s.MinorRuntimeVersion)
        vec[idx["clr_md_rva"]] = float(s.MetaDataRva)
        vec[idx["clr_md_size"]] = float(s.MetaDataSize)
        vec[idx["clr_flags"]] = float(s.Flags)
        tok = int(s.EntryPointTokenOrRva)
        vec[idx["clr_has_entrypoint"]] = 1.0 if tok else 0.0
        vec[idx["clr_entry_token_type"]] = float((tok >> 24) & 0xFF)
        vec[idx["clr_resources_size"]] = float(s.ResourcesSize)
        vec[idx["clr_strongname_size"]] = float(s.StrongNameSignatureSize)
        vec[idx["clr_codemgr_size"]] = float(s.CodeManagerTableSize)
        vec[idx["clr_vtablefixups_size"]] = float(s.VTableFixupsSize)
        vec[idx["clr_eatjumps_size"]] = float(s.ExportAddressTableJumpsSize)
        vec[idx["clr_md_size_ratio"]] = float(s.MetaDataSize) / max(1.0, float(size))
        diag["runtime"] = f"{s.MajorRuntimeVersion}.{s.MinorRuntimeVersion}"

        md = net.metadata
        vec[idx["md_has_metadata"]] = 1.0
        vec[idx["md_root_size"]] = _log1p(md.struct.NumberOfStreams)
        vstr = md.struct.Version or b""
        vec[idx["md_version_len"]] = float(len(vstr))
        # runtime target: numeric from version string, e.g. "v4.0.30319" -> 4.30319
        try:
            parts = (md.struct.Version.decode("latin-1", "ignore").lstrip("v").split("."))
            vec[idx["md_runtime_target"]] = float(parts[0]) + float(parts[1]) / 100.0
        except Exception:
            vec[idx["md_runtime_target"]] = 0.0
        streams = md.streams
        vec[idx["md_num_streams"]] = float(len(streams))
        names = {k.lower() if isinstance(k, str) else k.lower() for k in streams}
        vec[idx["md_compressed"]] = 1.0 if "#~" in names or " #~-".strip() in names else 0.0

        def slen(key: str) -> float:
            kb = key.encode("latin-1", "ignore")
            for k, st in streams.items():
                kk = k if isinstance(k, bytes) else k.encode("latin-1", "ignore")
                if kk.lower() == kb.lower():
                    return float(st.struct.Size)
            return 0.0

        sys_size = slen("#~") or slen("#-")
        us_size = slen("#US")
        strings_size = slen("#Strings")
        guid_size = slen("#GUID")
        blob_size = slen("#Blob")
        vec[idx["md_stream_sys_size"]] = _log1p(sys_size)
        vec[idx["md_stream_us_size"]] = _log1p(us_size)
        vec[idx["md_stream_strings_size"]] = _log1p(strings_size)
        vec[idx["md_stream_guid_size"]] = _log1p(guid_size)
        vec[idx["md_stream_blob_size"]] = _log1p(blob_size)
        denom = sys_size + us_size + strings_size + guid_size + blob_size
        if denom > 0:
            vec[idx["md_stream_sys_ratio"]] = sys_size / denom
            vec[idx["md_stream_us_ratio"]] = us_size / denom
            vec[idx["md_stream_strings_ratio"]] = strings_size / denom
            vec[idx["md_stream_blob_ratio"]] = blob_size / denom

        tables = net.mdtables
        counts = {}
        for fname, attr in _TABLE_ATTRS.items():
            tbl = getattr(tables, attr, None)
            n = 0
            if tbl is not None:
                try:
                    n = tbl.num_rows
                except Exception:
                    n = len(getattr(tbl, "rows", []) or [])
            counts[fname] = float(n)
            vec[idx[fname]] = _log1p(n)
        t_typedef = counts["t_typedef"]
        t_methoddef = counts["t_methoddef"]
        if t_typedef > 0:
            vec[idx["r_methods_per_type"]] = _log1p(t_methoddef / t_typedef)
            vec[idx["r_fields_per_type"]] = _log1p(counts["t_field"] / t_typedef)
            vec[idx["r_customattr_per_typedef"]] = _log1p(counts["t_customattribute"] / t_typedef)
            vec[idx["r_nested_per_typedef"]] = _log1p(counts["t_nestedclass"] / t_typedef)
            if counts["t_manifestresource"]:
                vec[idx["r_resources_per_type"]] = _log1p(counts["t_manifestresource"] / t_typedef)
        if t_methoddef > 0:
            vec[idx["r_methodspec_per_methoddef"]] = _log1p(counts["t_methodspec"] / t_methoddef)
            vec[idx["r_genericparam_per_methoddef"]] = _log1p(counts["t_genericparam"] / t_methoddef)
            vec[idx["r_param_per_methoddef"]] = _log1p(counts["t_param"] / t_methoddef)
        if counts["t_typedef"] > 0:
            vec[idx["r_typeref_per_typedef"]] = _log1p(counts["t_typeref"] / t_typedef)
            if counts["t_memberref"]:
                vec[idx["r_memberref_per_typedef"]] = _log1p(counts["t_memberref"] / t_typedef)
        if counts["t_memberref"] > 0:
            vec[idx["pi_implmap_per_memberref"]] = counts["t_implmap"] / counts["t_memberref"]

        # assembly table
        asm = getattr(tables, "Assembly", None)
        if asm is not None and asm.num_rows:
            row = asm.rows[0]
            # ClrAssemblyFlags exposes named booleans; encode them numerically
            _f = row.Flags
            _enc = 0
            for bit, name in enumerate((
                    "afPublicKey", "afPA_None", "afPA_MSIL", "afPA_x86",
                    "afPA_IA64", "afPA_AMD64", "afPA_Specified",
                    "afEnableJITcompileTracking", "afDisableJITcompileOptimizer",
                    "afRetargetable")):
                if getattr(_f, name, False):
                    _enc |= 1 << bit
            vec[idx["asm_flags"]] = float(_enc)
            vec[idx["asm_hashalg"]] = float(int(row.HashAlgId))
            try:
                vec[idx["asm_has_pubkey"]] = 1.0 if row.PublicKey else 0.0
            except Exception:
                pass
            try:
                vec[idx["asm_culture_set"]] = 1.0 if row.Culture else 0.0
            except Exception:
                pass
        asmref = getattr(tables, "AssemblyRef", None)
        if asmref is not None and asmref.num_rows:
            names_seen = {}
            pk = cu = 0
            for r in asmref.rows:
                try:
                    nm = str(r.Name)
                    names_seen[nm] = names_seen.get(nm, 0) + 1
                except Exception:
                    pass
                try:
                    if r.PublicKeyToken:
                        pk += 1
                except Exception:
                    pass
                try:
                    if r.Culture:
                        cu += 1
                except Exception:
                    pass
            vec[idx["asmref_pubkey_count"]] = float(pk)
            vec[idx["asmref_culture_count"]] = float(cu)
            vec[idx["asmref_duplicate_names"]] = float(sum(c - 1 for c in names_seen.values() if c > 1))
        vec[idx["asm_processor_arch"]] = 1.0 if (pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS) else 0.0

        # P/Invoke
        vec[idx["pi_implmap_count"]] = _log1p(counts["t_implmap"])
        vec[idx["pi_moduleref_count"]] = _log1p(counts["t_moduleref"])

        # method bodies / IL structure
        md_tbl = getattr(tables, "MethodDef", None)
        if md_tbl is not None and md_tbl.num_rows:
            n_rva = 0
            total_il = 0
            fat = tiny = 0
            max_il = 0
            eh_total = 0
            max_eh = 0
            for r in md_tbl.rows:
                rva = getattr(r, "Rva", 0)
                if not rva:
                    continue
                n_rva += 1
                try:
                    b = pe.get_data(rva, 12)
                except Exception:
                    continue
                if not b:
                    continue
                if (b[0] & 0x3) == 0x2:
                    cs = b[0] >> 2
                    tiny += 1
                else:
                    if len(b) < 12:
                        continue
                    flags_size = struct.unpack_from("<H", b, 4)[0]
                    cs = flags_size >> 12
                    fat += 1
                    eh = ((b[8] | (b[9] << 8)) & 0xFF)
                    if (b[0] & 0x8) and eh:
                        eh_total += eh
                        max_eh = max(max_eh, int(eh))
                total_il += cs
                max_il = max(max_il, cs)
            vec[idx["il_methods_with_rva"]] = _log1p(n_rva)
            vec[idx["il_methods_ratio"]] = n_rva / md_tbl.num_rows
            vec[idx["il_total_size_log"]] = _log1p(total_il)
            vec[idx["il_mean_size_log"]] = _log1p(total_il / n_rva) if n_rva else 0.0
            vec[idx["il_max_size_log"]] = _log1p(max_il)
            vec[idx["il_fat_bodies"]] = _log1p(fat)
            vec[idx["il_tiny_bodies"]] = _log1p(tiny)
            vec[idx["il_fat_ratio"]] = fat / n_rva if n_rva else 0.0
            vec[idx["il_eh_total"]] = _log1p(eh_total)
            vec[idx["il_max_eh"]] = _log1p(max_eh)

        # resources
        res_tbl = getattr(tables, "ManifestResource", None)
        if res_tbl is not None and res_tbl.num_rows:
            base_rva = int(net.struct.ResourcesRva)
            sizes = []
            ents = []
            vis = 0
            nmlens = []
            for r in res_tbl.rows:
                try:
                    off = int(r.Offset)
                    sz = 0
                    data = b""
                    if base_rva:
                        try:
                            raw = pe.get_data(base_rva + off, 8)
                            sz = struct.unpack_from("<I", raw, 0)[0]
                            sz = min(sz, 1 << 26)
                            if sz:
                                data = pe.get_data(base_rva + off + 4, min(sz, 65536))
                        except Exception:
                            sz = 0
                    sizes.append(sz)
                    ents.append(_entropy(data) if data else 0.0)
                    nm = str(r.Name)
                    nmlens.append(len(nm))
                    if getattr(r, "Visibility", None) is not None and str(getattr(r, "Visibility", "")).endswith("Public"):
                        vis += 1
                except Exception:
                    continue
            if sizes:
                vec[idx["res_manifest_count"]] = _log1p(res_tbl.num_rows)
                vec[idx["res_sum_size_log"]] = _log1p(sum(sizes))
                vec[idx["res_max_size_log"]] = _log1p(max(sizes))
                vec[idx["res_mean_size_log"]] = _log1p(sum(sizes) / len(sizes))
                vec[idx["res_mean_entropy"]] = sum(ents) / len(ents)
                vec[idx["res_max_entropy"]] = max(ents)
                vec[idx["res_high_entropy_ratio"]] = sum(1 for e in ents if e >= 7.0) / len(ents)
                vec[idx["res_name_len_mean"]] = sum(nmlens) / len(nmlens) if nmlens else 0.0
                vec[idx["res_name_len_max"]] = float(max(nmlens)) if nmlens else 0.0
                vec[idx["res_visible_count"]] = _log1p(vis)

        # final safety: no NaN/inf anywhere
        for i, v in enumerate(vec):
            if not math.isfinite(v):
                vec[i] = 0.0
        diag["ok"] = True
        return vec, diag
    except Exception as exc:
        diag["error"] = f"{type(exc).__name__}"
        return missing_vector(), diag
