"""Candidate B feature schema: dotnet_metadata_v1.

An independent, versioned .NET metadata feature contract. Extracted from the
CLR data directory + .NET metadata root/streams/tables via dnfile + pefile.
Static parsing only; nothing is executed.

Design rules:
- normalized/log-scaled counts (never raw identifiers, names, paths or hashes);
- absent structures map to explicit 0.0 with companion presence indicators where
  ambiguity matters (e.g. has_metadata);
- every feature is a deterministic pure function of the file bytes;
- invalid/malformed inputs fail safe: extraction returns ok=False and the
  caller substitutes the documented missing-vector (all zeros).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

SCHEMA_NAME = "dotnet_metadata_v1"
EXTRACTOR_VERSION = "b-extractor-0.1.0"
N_FEATURES = 96

FEATURE_NAMES: list[str] = [
    # -- A. CLR header (group "clr", 14) --
    "clr_cb", "clr_runtime_major", "clr_runtime_minor", "clr_md_rva",
    "clr_md_size", "clr_flags", "clr_has_entrypoint", "clr_entry_token_type",
    "clr_resources_size", "clr_strongname_size", "clr_codemgr_size",
    "clr_vtablefixups_size", "clr_eatjumps_size", "clr_md_size_ratio",
    # -- B. metadata root & streams (group "streams", 15) --
    "md_has_metadata", "md_root_size", "md_version_len", "md_runtime_target",
    "md_num_streams", "md_compressed", "md_stream_sys_size",
    "md_stream_us_size", "md_stream_strings_size", "md_stream_guid_size",
    "md_stream_blob_size", "md_stream_sys_ratio", "md_stream_us_ratio",
    "md_stream_strings_ratio", "md_stream_blob_ratio",
    # -- C. metadata tables (group "tables", 26) --
    "t_module", "t_typeref", "t_typedef", "t_field", "t_methoddef",
    "t_param", "t_interfaceimpl", "t_memberref", "t_constant",
    "t_customattribute", "t_declsecurity", "t_standalonesig", "t_event",
    "t_property", "t_moduleref", "t_typespec", "t_implmap", "t_assembly",
    "t_assemblyref", "t_file", "t_exportedtype", "t_manifestresource",
    "t_nestedclass", "t_genericparam", "t_methodspec", "t_classlayout",
    # -- D. table ratios & structure (group "ratios", 10) --
    "r_methods_per_type", "r_fields_per_type", "r_typeref_per_typedef",
    "r_memberref_per_typedef", "r_methodspec_per_methoddef",
    "r_genericparam_per_methoddef", "r_param_per_methoddef",
    "r_customattr_per_typedef", "r_resources_per_type", "r_nested_per_typedef",
    # -- E. assembly & references (group "assembly", 8) --
    "asm_flags", "asm_hashalg", "asm_has_pubkey", "asm_culture_set",
    "asmref_pubkey_count", "asmref_culture_count", "asmref_duplicate_names",
    "asm_processor_arch",
    # -- F. P/Invoke / interop (group "pinvoke", 3) --
    "pi_implmap_count", "pi_moduleref_count", "pi_implmap_per_memberref",
    # -- G. method bodies / IL structure (group "il", 10) --
    "il_methods_with_rva", "il_methods_ratio", "il_total_size_log",
    "il_mean_size_log", "il_max_size_log", "il_fat_bodies", "il_tiny_bodies",
    "il_fat_ratio", "il_eh_total", "il_max_eh",
    # -- H. resources (group "resources", 10) --
    "res_manifest_count", "res_sum_size_log", "res_max_size_log",
    "res_mean_size_log", "res_mean_entropy", "res_max_entropy",
    "res_high_entropy_ratio", "res_name_len_mean", "res_name_len_max",
    "res_visible_count",
]

# table -> dnfile mdtables attribute
_TABLE_ATTRS = {
    "t_module": "Module", "t_typeref": "TypeRef", "t_typedef": "TypeDef",
    "t_field": "Field", "t_methoddef": "MethodDef", "t_param": "Param",
    "t_interfaceimpl": "InterfaceImpl", "t_memberref": "MemberRef",
    "t_constant": "Constant", "t_customattribute": "CustomAttribute",
    "t_declsecurity": "DeclSecurity", "t_standalonesig": "StandAloneSig",
    "t_event": "Event", "t_property": "Property", "t_moduleref": "ModuleRef",
    "t_typespec": "TypeSpec", "t_implmap": "ImplMap", "t_assembly": "Assembly",
    "t_assemblyref": "AssemblyRef", "t_file": "File",
    "t_exportedtype": "ExportedType", "t_manifestresource": "ManifestResource",
    "t_nestedclass": "NestedClass", "t_genericparam": "GenericParam",
    "t_methodspec": "MethodSpec", "t_classlayout": "ClassLayout",
}

_MISSING = 0.0


def missing_vector() -> list[float]:
    """Documented missing-value semantics: an unparseable sample yields the
    all-zero vector plus md_has_metadata=0 (never NaN/inf)."""
    v = [_MISSING] * N_FEATURES
    return v


def schema_id() -> str:
    """Stable schema identity derived from name + ordered feature names."""
    payload = json.dumps([SCHEMA_NAME, FEATURE_NAMES], separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()[:16]
