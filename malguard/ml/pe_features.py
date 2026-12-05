"""PE feature extractor for schema ``1.2.0`` (M12.1 / PE Sprint 2).

This module is the PE successor to :mod:`malguard.ml.universal_features`. It is
a **separate contract**, not a replacement: ``UNIVERSAL_SCHEMA`` (v1.0.0, 231
features) stays byte-for-byte as it is, because the three shipped models
(``xgboost:1.0`` active, ``lightgbm:1.0``, ``random_forest:1.0``) were fitted
against it and ``MLEngine`` refuses to score a model whose ordered feature list
does not match its declared contract. Changing v1.0.0 in place would have
changed the meaning of the active production model's inputs.

Why a new contract at all
-------------------------
Three defects were found in the v1.0.0 extractor while auditing PE:

1. ``flatten_features`` reads ``coff.get("time_date_stamp")`` but ``thrember``
   emits the field as ``coff["timestamp"]``. The ``timestamp`` feature was
   therefore ``0.0`` for **every** PE, ever.
2. It reads ``section.get("virtual_size")`` but ``thrember`` emits ``vsize``.
   ``vc_0_size`` and ``vc_1_size`` were ``0.0`` for every PE, ever.
3. ``machine`` and ``subsystem`` are the only two fields ``thrember`` emits as
   strings, and training coerced them with CPython's per-process-salted
   ``hash()``. The values the shipped model split on are not reproducible in
   any other process. See ``docs/ml/FEATURE_SCHEMA_SPECIFICATION.md`` section 6.

Defects 1 and 2 are repaired here. Defect 3 cannot be repaired for an already
fitted model -- it can only be avoided going forward.

Schema history
--------------
**1.1.0** -- inherited 231 names, added 142 PE features, repaired defects 1 and
2. For defect 3 it used :func:`malguard.ml.universal_features.stable_string_key`,
a deterministic SHA-256 digest.

**1.2.0** -- *no name and no ordering change.* Two feature **values** changed:

======================  ============================  ===============================
Feature                 1.1.0 (SHA-256 digest)       1.2.0 (canonical PE code)
======================  ============================  ===============================
``machine``             arbitrary in ``[0, 65536)``  ``0x014c``=332, ``0x8664``=34404
``subsystem``           arbitrary in ``[0, 65536)``  ``0x2``=2 (GUI), ``0x3``=3 (CUI)
======================  ============================  ===============================

The 1.1.0 encoding was already deterministic, so this is not a determinism fix.
It is a **meaningfulness** fix: a digest places the two machine types at
effectively arbitrary positions, so a tree can only split them at a threshold
that encodes nothing and cannot generalise to a machine type it never saw. The
canonical code is the value the PE specification itself assigns, is still fully
deterministic, and is ordinal in the way that matters -- 332 vs 34404 is a real,
learnable 32-bit-versus-64-bit distinction, which is precisely what separates
.NET from Win64 in the combined corpus.

Both columns are otherwise dead weight: measured on the combined EMBER2024
.NET+Win64 corpus, ``machine`` is at 0.06% and ``subsystem`` at 0.00% gain share.
Changing what they contain is therefore low-risk, and the ablation in
``docs/ml/PE_ABLATION_STUDY.md`` is what says so rather than this comment.

A model fitted under 1.1.0 must not be scored with 1.2.0 extraction or vice
versa; :data:`PE_SCHEMA_VERSION` and the registered schema id are what bind a
model to one extraction, and ``MLEngine._schema_for`` refuses a mismatch.

What was added, and why
-----------------------
Every group below exists because the v1.0.0 contract reduced it to a count (or
to nothing) even though ``thrember`` hands the extractor the underlying values.
Nothing here is padding to raise the feature count; ``docs/ml/
CORE_FEATURE_ENGINEERING.md`` reports the measured contribution of each group
in the trained model, including the groups that turned out to carry little.

* ``cc_*`` / ``dc_*``  -- PE file/DLL characteristic flags. v1.0.0 kept
  ``dll_chars = len(list)``, i.e. the *number* of mitigations, discarding which
  mitigations. Malware disproportionately lacks ``DYNAMIC_BASE`` / ``NX_COMPAT``
  / ``GUARD_CF``, so the bits matter and the count does not.
* ``dos_*``           -- all 19 DOS header fields. ``e_lfanew`` in particular is
  manipulated by packers; v1.0.0 ignored the whole header.
* ``pe_*``            -- the optional-header scalars v1.0.0 skipped. The
  code/initialised/uninitialised data sizes are the classic packing
  fingerprints; the linker version fingerprints the toolchain.
* ``sec_*_exec/write/uninit``, ``sec_*_size_ratio/vsize_ratio``,
  ``sec_*_name_is_standard`` -- per-section permission abuse and header naming.
  A writable+executable section, or a virtual size far above the raw size, is
  among the most reliable static packing signals there is.
* ``overlay_*``       -- v1.0.0 kept only the overlay *size*; an appended
  high-entropy blob is the signature of a packed second stage.
* ``ac_*``            -- the five Authenticode fields v1.0.0 did not read,
  including ``signing_time_diff`` (a countersigner older than the signature is a
  strong forgery signal).
* ``rich_*``          -- the Rich header encodes the toolchain that built the
  binary. Stripping it is a known anti-analysis step, so variety/extent of the
  tool records is real signal, not just a count.
* ``api_*``           -- per-category import counts. v1.0.0 reduced a PE's
  entire import table to two numbers (``num_imports``, ``num_import_functions``).
  The imported *names* say what the program can actually do -- process injection,
  network egress, anti-debug -- and that is the single highest-value family of
  features v1.0.0 was throwing away.
* ``timestamp_*``     -- cross-field consistency. A COFF timestamp newer than the
  Authenticode signing time, or a build date in the future, cannot both be true.

Missing-value policy
--------------------
Identical in spirit to v1.0.0 and for the same reason: the training pipeline
assembled rows as ``flat.get(k, 0.0)`` over the contract's names, so zero
filling an absent *optional* key is part of the training convention. Keys the
flattener emits for *any* input at all -- including ``{}`` -- are the required
set (:func:`malguard.ml.pe_schema.PE_REQUIRED_KEYS`); a vector missing one of
those did not come from this extractor and is rejected rather than padded.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from malguard.ml.pe_constants import (
    machine_code,
    subsystem_code,
)
from malguard.ml.universal_features import (
    EXTRACTOR_NAME,
    EXTRACTOR_VERSION,
    FEATURE_DTYPE,
    STRING_KEYWORDS,
    safe_float,
    stable_string_key,
)

#: The schema version this extractor produces input for.
#:
#: 1.2.0 differs from 1.1.0 in exactly two feature *values* and no feature names:
#: ``machine`` and ``subsystem`` now carry their canonical PE/COFF ``uint16``
#: codes instead of a deterministic SHA-256 digest. The prior encoding was
#: already reproducible, so this is not a determinism fix -- it is a
#: *meaningfulness* fix. A digest puts ``IMAGE_FILE_MACHINE_I386`` (332) and
#: ``IMAGE_FILE_MACHINE_AMD64`` (34404) at effectively arbitrary positions, so a
#: tree could split them only at a threshold that means nothing and could not
#: generalise. See :mod:`malguard.ml.pe_constants` for the full argument.
PE_SCHEMA_VERSION = "1.2.0"

#: Human label for the analyzer family this contract describes.
PE_SCHEMA_LABEL = "pe"

#: Number of section slots the contract carries, matching v1.0.0's
#: ``sec_0..sec_4`` / ``vc_0..vc_4`` series.
SECTION_SLOTS = 5


# --------------------------------------------------------------------------
# Flag vocabularies. Fixed, closed sets taken from the PE/COFF specification.
# Closed on purpose: a model fitted against this contract must score the same
# way tomorrow, so an unseen flag cannot become a new feature next week.
# --------------------------------------------------------------------------

#: ``IMAGE_FILE_*`` -- ``header.coff.characteristics``.
COFF_CHARACTERISTIC_FLAGS: tuple[str, ...] = (
    "RELOCS_STRIPPED",
    "EXECUTABLE_IMAGE",
    "LINE_NUMS_STRIPPED",
    "LOCAL_SYMS_STRIPPED",
    "AGGRESIVE_WS_TRIM",
    "LARGE_ADDRESS_AWARE",
    "BYTES_REVERSED_LO",
    "32BIT_MACHINE",
    "DEBUG_STRIPPED",
    "REMOVABLE_RUN_FROM_SWAP",
    "NET_RUN_FROM_SWAP",
    "SYSTEM",
    "DLL",
    "UP_SYSTEM_ONLY",
    "BYTES_REVERSED_HI",
)

#: ``IMAGE_DLLCHARACTERISTICS_*`` -- ``header.optional.dll_characteristics``.
DLL_CHARACTERISTIC_FLAGS: tuple[str, ...] = (
    "HIGH_ENTROPY_VA",
    "DYNAMIC_BASE",
    "FORCE_INTEGRITY",
    "NX_COMPAT",
    "NO_ISOLATION",
    "NO_SEH",
    "NO_BIND",
    "APPCONTAINER",
    "WDM_DRIVER",
    "GUARD_CF",
    "TERMINAL_SERVER_AWARE",
)

#: ``header.dos`` fields, in spec order. All 17 that ``thrember`` emits are
#: carried; none are derived from one another.
DOS_HEADER_FIELDS: tuple[str, ...] = (
    "e_magic",
    "e_cblp",
    "e_cp",
    "e_crlc",
    "e_cparhdr",
    "e_minalloc",
    "e_maxalloc",
    "e_ss",
    "e_sp",
    "e_csum",
    "e_ip",
    "e_cs",
    "e_lfarlc",
    "e_ovno",
    "e_oemid",
    "e_oeminfo",
    "e_lfanew",
)

#: ``header.optional`` scalars v1.0.0 did not read.
OPTIONAL_HEADER_SCALARS: tuple[str, ...] = (
    "sizeof_code",
    "sizeof_initialized_data",
    "sizeof_uninitialized_data",
    "sizeof_stack_reserve",
    "sizeof_stack_commit",
    "sizeof_heap_reserve",
    "sizeof_heap_commit",
    "address_of_entrypoint",
    "base_of_code",
    "number_of_rvas_and_sizes",
    "major_linker_version",
    "minor_linker_version",
    "major_operating_system_version",
    "minor_operating_system_version",
    "major_subsystem_version",
    "minor_subsystem_version",
    "major_image_version",
    "minor_image_version",
)

#: Section property flags worth one indicator each. The rest (``MEM_READ``,
#: ``CNT_CODE``, ``MEM_DISCARDABLE``, ``MEM_SHARED``, ...) say almost nothing
#: on their own -- nearly every section is readable -- so they are deliberately
#: not modelled. ``MEM_EXECUTE``/``MEM_WRITE``/``CNT_UNINITIALIZED_DATA`` are the
#: three that actually discriminate packed and self-modifying code.
SECTION_PROPERTY_FLAGS: tuple[str, ...] = (
    "MEM_EXECUTE",
    "MEM_WRITE",
    "CNT_UNINITIALIZED_DATA",
)

#: Section names every legitimate toolchain emits. A section outside this set
#: was named by a packer or by hand. Compared as a boolean rather than hashed:
#: the question is "is this name conventional", not "which name is it".
STANDARD_SECTION_NAMES: frozenset[str] = frozenset(
    {
        ".text",
        ".data",
        ".rdata",
        ".bss",
        ".idata",
        ".edata",
        ".rsrc",
        ".reloc",
        ".tls",
        ".pdata",
        ".xdata",
        ".debug",
        ".didat",
        ".CRT",
        ".00cfg",
        ".gfids",
        ".giats",
        ".retplne",
        "CODE",
        "DATA",
        "BSS",
        ".textbss",
        ".ndata",
        ".ntext",
    }
)


# --------------------------------------------------------------------------
# Import-API categories.
#
# Names are matched case-insensitively against a closed list. This is a fixed
# vocabulary committed to the schema: adding an API later is a schema change,
# not a code detail, because a model fitted today has never seen the new one.
# Each category names behaviour the binary is *capable* of, which is why these
# are legitimate model inputs -- unlike EMBER2024's ``detection_ratio`` or
# ``caps`` fields, which are analyst/labeller output and would leak the label.
# --------------------------------------------------------------------------

API_CATEGORIES: dict[str, tuple[str, ...]] = {
    # Creating a thread or mapping memory inside another process.
    "api_process_injection": (
        "createremotethread",
        "createremotethreadex",
        "ntcreatethreadex",
        "rtlcreateuserthread",
        "writeprocessmemory",
        "ntwritevirtualmemory",
        "readprocessmemory",
        "virtualallocex",
        "ntallocatevirtualmemory",
        "ntmapviewofsection",
        "queueuserapc",
        "setthreadcontext",
        "getthreadcontext",
        "resumethread",
        "createthread",
    ),
    # Dynamic memory / page-permission changes in the current process.
    "api_memory": (
        "virtualalloc",
        "virtualallocex",
        "virtualprotect",
        "virtualprotectex",
        "heapcreate",
        "heapalloc",
        "ntprotectvirtualmemory",
    ),
    # Network egress.
    "api_network": (
        "wsastartup",
        "wsacleanup",
        "socket",
        "connect",
        "bind",
        "listen",
        "accept",
        "send",
        "recv",
        "sendto",
        "recvfrom",
        "getaddrinfo",
        "gethostbyname",
        "internetopena",
        "internetopenw",
        "internetopenurla",
        "internetopenurlw",
        "internetconnecta",
        "internetconnectw",
        "internetreadfile",
        "internetwritefile",
        "internetclosehandle",
        "httpopenrequesta",
        "httpopenrequestw",
        "httpqueryinfoa",
        "httpqueryinfow",
        "httpsendrequesta",
        "httpsendrequestw",
        "urldownloadtofilea",
        "urldownloadtofilew",
        "urldownloadtocachefilea",
        "urldownloadtocachefilew",
        "winhttpopen",
        "winhttpconnect",
        "winhttpopenrequest",
        "winhttpsendrequest",
        "winhttpreaddata",
        "shellexecutea",
        "shellexecutew",
        "shellexecuteexa",
        "shellexecuteexw",
    ),
    # Cryptography, used both for ransomware and for unpacking payloads.
    "api_crypto": (
        "cryptacquirecontexta",
        "cryptacquirecontextw",
        "cryptcreatehash",
        "cryptderivekey",
        "cryptimportkey",
        "cryptgenkey",
        "cryptencrypt",
        "cryptdecrypt",
        "cryptgenrandom",
        "bcryptopenalgorithmprovider",
        "bcryptgenrandom",
        "bcryptencrypt",
        "bcryptdecrypt",
        "certopenstorea",
        "certopenstorew",
    ),
    # Anti-analysis / anti-debug.
    "api_antidebug": (
        "isdebuggerpresent",
        "checkremotedebuggerpresent",
        "ntqueryinformationprocess",
        "ntsetinformationthread",
        "outputdebugstringa",
        "outputdebugstringw",
        "debugbreak",
        "gettickcount",
        "gettickcount64",
        "queryperformancecounter",
        "findwindowa",
        "findwindoww",
        "enumwindows",
        "setunhandledexceptionfilter",
    ),
    # Persistence: registry keys and service control.
    "api_persistence": (
        "regcreatekeya",
        "regcreatekeyw",
        "regcreatekeyexa",
        "regcreatekeyexw",
        "regsetvaluea",
        "regsetvaluew",
        "regsetvalueexa",
        "regsetvalueexw",
        "regopenkeya",
        "regopenkeyw",
        "regopenkeyexa",
        "regopenkeyexw",
        "regdeletekeya",
        "regdeletekeyw",
        "createservicea",
        "createservicew",
        "createserviceexw",
        "openservicea",
        "openservicew",
        "startservicea",
        "startservicew",
        "changeserviceconfiga",
        "changeserviceconfigw",
    ),
    # File creation, modification, deletion, staging.
    "api_file_ops": (
        "createfilea",
        "createfilew",
        "writefile",
        "readfile",
        "deletefilea",
        "deletefilew",
        "movefilea",
        "movefilew",
        "movefileexw",
        "copyfilea",
        "copyfilew",
        "gettemppatha",
        "gettemppathw",
        "gettempfilenamea",
        "gettempfilenamew",
        "createdirectorya",
        "createdirectoryw",
        "remove_directorya",
        "removedirectorya",
        "findfirstfilea",
        "findfirstfilew",
        "findnextfilea",
        "findnextfilew",
        "setfileattributesa",
        "setfileattributesw",
        "getfileattributesa",
        "getfileattributesexw",
        "shfileoperationa",
    ),
    # Runtime API resolution -- the standard way to hide an import table.
    "api_dynamic_load": (
        "loadlibrarya",
        "loadlibraryw",
        "loadlibraryexa",
        "loadlibraryexw",
        "getprocaddress",
        "ldrloaddll",
        "ldrgetprocedureaddress",
        "freelibrary",
    ),
    # Reconnaissance of the host.
    "api_system_info": (
        "getsysteminfo",
        "getversiona",
        "getversionw",
        "getversionexa",
        "getversionexw",
        "rtlgetversion",
        "getcomputernamea",
        "getcomputernamew",
        "getusernamea",
        "getusernamew",
        "getsystemdirectorya",
        "getsystemdirectoryw",
        "getwindowsdirectorya",
        "getwindowsdirectoryw",
        "getenvironmentvariablea",
        "getenvironmentvariablew",
        "getmodulefilenamea",
        "getmodulefilenamew",
        "getcommandlinea",
        "getcommandlinew",
        "getlocaleinfoa",
        "getuserdefaultlcid",
    ),
    # Token / privilege manipulation, a prerequisite for most post-exploitation.
    "api_privilege": (
        "adjusttokenprivileges",
        "openprocesstoken",
        "opentoken",
        "lookupprivilegevaluea",
        "lookupprivilegevaluew",
        "impersonateloggedonuser",
        "settokeninformation",
        "duplicatetoken",
    ),
}


#: Imported DLLs whose presence indicates the corresponding capability.
DLL_CATEGORIES: dict[str, tuple[str, ...]] = {
    "dll_network": (
        "ws2_32.dll",
        "wininet.dll",
        "winhttp.dll",
        "urlmon.dll",
        "dnsapi.dll",
        "iphlpapi.dll",
        "mswsock.dll",
        "wsock32.dll",
    ),
    "dll_crypto": (
        "crypt32.dll",
        "bcrypt.dll",
        "ncrypt.dll",
        "advapi32.dll",
        "cryptsp.dll",
    ),
    "dll_system": (
        "kernel32.dll",
        "ntdll.dll",
        "user32.dll",
        "gdi32.dll",
        "shell32.dll",
        "ole32.dll",
        "oleaut32.dll",
        "msvcrt.dll",
        "api-ms-win-crt-runtime-l1-1-0.dll",
    ),
}


def _build_api_lookup() -> dict[str, str]:
    """``lowercased API name -> category``, built once at import time."""
    lookup: dict[str, str] = {}
    for category, names in API_CATEGORIES.items():
        for name in names:
            lookup[name.lower()] = category
    return lookup


#: Lower-cased API name -> the category it belongs to. An API listed in two
#: categories (``VirtualAllocEx``, ``CreateRemoteThread``) maps to the first
#: category that claims it, deterministically, in ``API_CATEGORIES`` order.
_API_LOOKUP: dict[str, str] = _build_api_lookup()


def _as_float_list(value: object) -> list[float]:
    """Coerce an extractor list to floats, dropping anything uncoercible."""
    if not isinstance(value, (list, tuple)):
        return []
    return [safe_float(v) for v in value if isinstance(v, (int, float))]


def _flag_set(value: object) -> frozenset[str]:
    """Normalise a ``thrember`` flag list into an upper-cased set."""
    if isinstance(value, (list, tuple, set)):
        return frozenset(str(v).upper() for v in value)
    return frozenset()


def _import_table(raw: Mapping[str, Any]) -> dict[str, list[str]]:
    """Return ``{dll: [function, ...]}`` from the raw import block.

    ``thrember`` has shipped two shapes for this field across versions: a plain
    ``{dll: [names]}`` mapping and a ``{"dll": {...}, "functions": [...]}``
    envelope. Both are accepted here because the extractor version is part of
    the schema contract and a silent change of shape would otherwise produce a
    column of zeros that looks like a real measurement.
    """
    imports = raw.get("imports")
    if not isinstance(imports, Mapping):
        return {}

    inner = imports.get("dll") if "dll" in imports else None
    if isinstance(inner, Mapping):
        functions = imports.get("functions")
        shared = functions if isinstance(functions, (list, tuple)) else []
        table: dict[str, list[str]] = {}
        for dll, funcs in inner.items():
            names = [str(f) for f in funcs] if isinstance(funcs, (list, tuple)) else []
            table[str(dll)] = names + [str(f) for f in shared]
        return table

    table = {}
    for dll, funcs in imports.items():
        table[str(dll)] = (
            [str(f) for f in funcs] if isinstance(funcs, (list, tuple)) else []
        )
    return table


#: Import names that carry no letters (e.g. ``"123"``, ``"Zx12"``). Syscall
#: stubs and hashed imports look like this; legitimate APIs never do.
def _is_syscall_like(name: str) -> bool:
    return not any("a" <= c.lower() <= "z" for c in name)


def flatten_pe_features(raw: Mapping[str, Any]) -> dict[str, float]:
    """Flatten a raw ``thrember`` PE record into the ``1.1.0`` feature space.

    Produces a value for every name in
    :data:`malguard.ml.pe_schema.PE_FEATURE_NAMES`. Keys whose backing
    sub-structure is absent from ``raw`` are written as ``0.0`` rather than
    omitted, which is what makes the required/optional split in the schema
    meaningful: a required key is one this function emits even for ``{}``.
    """
    flat: dict[str, float] = {}

    general = raw.get("general") or {}
    if not isinstance(general, Mapping):
        general = {}
    flat["file_size"] = safe_float(general.get("size", 0))
    flat["entropy"] = safe_float(general.get("entropy", 0))
    flat["is_pe"] = safe_float(general.get("is_pe", 0))
    start_bytes = general.get("start_bytes")
    flat["start_byte"] = (
        safe_float(start_bytes[0])
        if isinstance(start_bytes, (list, tuple)) and start_bytes
        else 0.0
    )

    # -- byte histogram ----------------------------------------------------
    histogram = raw.get("histogram")
    vals = _as_float_list(histogram)
    if isinstance(histogram, (list, tuple)) and vals:
        for i, v in enumerate(list(histogram)[:64]):
            flat[f"hist_{i}"] = safe_float(v)
        flat["hist_mean"] = sum(vals) / len(vals)
        flat["hist_max"] = max(vals)
        flat["hist_min"] = min(vals)
        # population std, matching numpy's default ddof=0
        mean = flat["hist_mean"]
        flat["hist_std"] = (sum((v - mean) ** 2 for v in vals) / len(vals)) ** 0.5

    # -- per-byte entropy --------------------------------------------------
    bent = raw.get("byteentropy")
    vals = _as_float_list(bent)
    if isinstance(bent, (list, tuple)) and vals:
        for i, v in enumerate(list(bent)[:64]):
            flat[f"bent_{i}"] = safe_float(v)
        flat["bent_mean"] = sum(vals) / len(vals)
        flat["bent_max"] = max(vals)
        flat["bent_min"] = min(vals)
        mean = flat["bent_mean"]
        flat["bent_std"] = (sum((v - mean) ** 2 for v in vals) / len(vals)) ** 0.5

    # -- strings -----------------------------------------------------------
    strings = raw.get("strings")
    if not isinstance(strings, Mapping):
        strings = {}
    flat["num_strings"] = safe_float(strings.get("numstrings", 0))
    flat["avg_string_length"] = safe_float(strings.get("avlength", 0))
    flat["printable_count"] = safe_float(strings.get("printables", 0))
    flat["string_entropy"] = safe_float(strings.get("entropy", 0))
    pdist = strings.get("printabledist")
    if isinstance(pdist, (list, tuple)):
        for i, v in enumerate(list(pdist)[:10]):
            flat[f"pdist_{i}"] = safe_float(v)
    counts = strings.get("string_counts")
    if isinstance(counts, Mapping):
        # STRING_KEYWORDS is inherited from v1.0.0 (the identical tuple is
        # re-exported there under a public name) so the str_* columns mean
        # exactly what they meant there. A test pins the two lists together.
        for kw in STRING_KEYWORDS:
            flat[f"str_{kw}"] = safe_float(counts.get(kw, 0))
        flat["unique_str_count"] = float(len(counts))

    # -- data directories --------------------------------------------------
    datadirs = raw.get("datadirectories")
    if isinstance(datadirs, (list, tuple)):
        flat["num_datadirs"] = float(len(datadirs))
        for i, dd in enumerate(list(datadirs)[:16]):
            if isinstance(dd, Mapping):
                flat[f"dd_{i}_size"] = safe_float(dd.get("size", 0))
                flat[f"dd_{i}_virtual"] = safe_float(dd.get("virtual_address", 0))

    # -- headers -----------------------------------------------------------
    header = raw.get("header")
    if not isinstance(header, Mapping):
        header = {}

    dos = header.get("dos")
    if isinstance(dos, Mapping):
        for field_name in DOS_HEADER_FIELDS:
            key = f"dos_{field_name}"
            # e_lfanew and friends are ints; duplicates in the tuple above are
            # impossible so a repeated write is harmless.
            flat[key] = safe_float(dos.get(field_name, 0))

    coff = header.get("coff")
    if not isinstance(coff, Mapping):
        coff = {}
    # SCHEMA 1.2.0: canonical PE/COFF machine code, not a digest. thrember emits
    # this as a string ("IMAGE_FILE_MACHINE_AMD64"), the only header field besides
    # `subsystem` that it does. See malguard.ml.pe_constants for why a
    # deterministic-but-arithmetic value is the wrong target.
    flat["machine"] = machine_code(coff.get("machine", 0))
    flat["num_sections"] = safe_float(coff.get("number_of_sections", 0))
    # DEFECT 1 REPAIR: thrember emits "timestamp", v1.0.0 read "time_date_stamp"
    # and therefore produced 0.0 for every PE in existence.
    coff_timestamp = safe_float(coff.get("timestamp", 0))
    flat["timestamp"] = coff_timestamp
    flat["coff_number_of_symbols"] = safe_float(coff.get("number_of_symbols", 0))
    flat["coff_sizeof_optional_header"] = safe_float(
        coff.get("sizeof_optional_header", 0)
    )
    flat["coff_pointer_to_symbol_table"] = safe_float(
        coff.get("pointer_to_symbol_table", 0)
    )
    coff_flags = _flag_set(coff.get("characteristics"))
    for flag in COFF_CHARACTERISTIC_FLAGS:
        flat[f"cc_{flag}"] = 1.0 if flag in coff_flags else 0.0

    optional = header.get("optional")
    if not isinstance(optional, Mapping):
        optional = {}
    flat["pe_magic"] = safe_float(optional.get("magic", 0))
    # SCHEMA 1.2.0: canonical IMAGE_SUBSYSTEM_* code. Same reasoning as
    # `machine` above -- this is thrember's other string-valued header field.
    flat["subsystem"] = subsystem_code(optional.get("subsystem", 0))
    flat["dll_chars"] = safe_float(optional.get("dll_characteristics", 0))
    flat["image_base"] = safe_float(optional.get("image_base", 0))
    flat["section_align"] = safe_float(optional.get("section_alignment", 0))
    flat["file_align"] = safe_float(optional.get("file_alignment", 0))
    flat["size_of_image"] = safe_float(optional.get("sizeof_image", 0))
    flat["size_of_headers"] = safe_float(optional.get("sizeof_headers", 0))
    flat["checksum"] = safe_float(optional.get("checksum", 0))
    dll_flags = _flag_set(optional.get("dll_characteristics"))
    for flag in DLL_CHARACTERISTIC_FLAGS:
        flat[f"dc_{flag}"] = 1.0 if flag in dll_flags else 0.0
    for field_name in OPTIONAL_HEADER_SCALARS:
        flat[f"pe_{field_name}"] = safe_float(optional.get(field_name, 0))

    # -- sections ----------------------------------------------------------
    section = raw.get("section")
    if not isinstance(section, Mapping):
        section = {}
    entries = section.get("sections")
    entries = entries if isinstance(entries, (list, tuple)) else []
    flat["num_sections_real"] = float(len(entries))
    entry_name = section.get("entry")
    flat["pe_entry_section_is_standard"] = (
        1.0 if isinstance(entry_name, str) and entry_name in STANDARD_SECTION_NAMES
        else 0.0
    )
    for i in range(SECTION_SLOTS):
        sec = entries[i] if i < len(entries) else None
        if not isinstance(sec, Mapping):
            sec = {}
        flat[f"sec_{i}_size"] = safe_float(sec.get("size", 0))
        flat[f"sec_{i}_entropy"] = safe_float(sec.get("entropy", 0))
        # DEFECT 2 REPAIR: thrember emits "vsize"; v1.0.0 read "virtual_size"
        # and therefore produced 0.0 for every PE in existence.
        flat[f"vc_{i}_size"] = safe_float(sec.get("vsize", 0))
        flat[f"sec_{i}_size_ratio"] = safe_float(sec.get("size_ratio", 0))
        flat[f"sec_{i}_vsize_ratio"] = safe_float(sec.get("vsize_ratio", 0))
        props = _flag_set(sec.get("props"))
        for flag in SECTION_PROPERTY_FLAGS:
            flat[f"sec_{i}_{flag.lower()}"] = 1.0 if flag in props else 0.0
        name = sec.get("name")
        flat[f"sec_{i}_name_is_standard"] = (
            1.0 if isinstance(name, str) and name in STANDARD_SECTION_NAMES
            else 0.0
        )
        # An executable section whose virtual size dwarfs its raw size reserves
        # memory that is populated at run time -- self-modifying code.
        raw_size = flat[f"sec_{i}_size"]
        flat[f"sec_{i}_vsize_over_size"] = (
            flat[f"vc_{i}_size"] / raw_size if raw_size else 0.0
        )

    overlay = section.get("overlay")
    if isinstance(overlay, Mapping):
        flat["overlay_size"] = safe_float(overlay.get("size", 0))
        flat["overlay_size_ratio"] = safe_float(overlay.get("size_ratio", 0))
        flat["overlay_entropy"] = safe_float(overlay.get("entropy", 0))

    # -- imports / exports -------------------------------------------------
    table = _import_table(raw)
    flat["num_imports"] = float(len(table))
    per_dll = [len(v) for v in table.values()]
    flat["num_import_functions"] = float(sum(per_dll))
    flat["imports_max_dll_funcs"] = float(max(per_dll)) if per_dll else 0.0
    flat["imports_mean_dll_funcs"] = (
        sum(per_dll) / len(per_dll) if per_dll else 0.0
    )
    dll_lower = {dll.lower() for dll in table}
    for category, names in DLL_CATEGORIES.items():
        flat[category] = float(sum(1 for dll in dll_lower if dll in names))
    flat["dll_unusual_ratio"] = (
        sum(
            1
            for dll in dll_lower
            if not any(dll in names for names in DLL_CATEGORIES.values())
        )
        / len(dll_lower)
        if dll_lower
        else 0.0
    )

    api_counts = {category: 0.0 for category in API_CATEGORIES}
    syscall_like = 0.0
    for functions in table.values():
        for name in functions:
            if _is_syscall_like(name):
                syscall_like += 1.0
                continue
            category = _API_LOOKUP.get(name.lower())
            if category is not None:
                api_counts[category] += 1.0  # type: ignore[index]
    for category, count in api_counts.items():
        flat[category] = count
    flat["imports_syscall_like_count"] = syscall_like

    exports = raw.get("exports")
    flat["num_exports"] = (
        float(len(exports)) if isinstance(exports, (list, tuple)) else 0.0
    )

    # -- authenticode ------------------------------------------------------
    auth = raw.get("authenticode")
    if isinstance(auth, Mapping):
        flat["ac_num_certs"] = safe_float(auth.get("num_certs", 0))
        flat["ac_self_signed"] = safe_float(auth.get("self_signed", 0))
        flat["ac_parse_error"] = safe_float(auth.get("parse_error", 0))
        flat["ac_empty_program_name"] = safe_float(auth.get("empty_program_name", 0))
        flat["ac_no_countersigner"] = safe_float(auth.get("no_countersigner", 0))
        flat["ac_chain_max_depth"] = safe_float(auth.get("chain_max_depth", 0))
        flat["ac_signing_time_diff"] = safe_float(auth.get("signing_time_diff", 0))
        flat["ac_has_signature"] = (
            1.0 if safe_float(auth.get("num_certs", 0)) > 0 else 0.0
        )
        latest_signing = safe_float(auth.get("latest_signing_time", 0))
        flat["ac_latest_signing_time"] = latest_signing
    else:
        auth = {}
        flat["ac_num_certs"] = 0.0
        flat["ac_self_signed"] = 0.0
        flat["ac_parse_error"] = 0.0
        flat["ac_empty_program_name"] = 0.0
        flat["ac_no_countersigner"] = 0.0
        flat["ac_chain_max_depth"] = 0.0
        flat["ac_signing_time_diff"] = 0.0
        flat["ac_has_signature"] = 0.0
        flat["ac_latest_signing_time"] = 0.0

    # -- rich header -------------------------------------------------------
    rich = raw.get("richheader")
    rich_ids: list[float] = []
    if isinstance(rich, (list, tuple)) and len(rich) >= 4:
        # Pairs of (comp_id, count) follow the DanS / xor-key quadruple.
        for i in range(4, len(rich) - 1, 2):
            rich_ids.append(safe_float(rich[i]))
    flat["num_rich_entries"] = float(len(rich)) if isinstance(rich, (list, tuple)) else 0.0
    flat["rich_tool_variety"] = float(len(set(rich_ids))) if rich_ids else 0.0
    flat["rich_compid_min"] = min(rich_ids) if rich_ids else 0.0
    flat["rich_compid_max"] = max(rich_ids) if rich_ids else 0.0

    warnings = raw.get("pefilewarnings")
    flat["num_pe_warnings"] = (
        float(len(warnings)) if isinstance(warnings, (list, tuple)) else 0.0
    )
    flat["num_distinct_pe_warnings"] = (
        float(len({str(w) for w in warnings}))
        if isinstance(warnings, (list, tuple))
        else 0.0
    )

    # -- cross-field timestamp consistency ---------------------------------
    # A COFF header is written by the linker; an Authenticode blob is written by
    # the signer. A signature that predates the build it certifies is a forgery,
    # not a clock skew, and a build stamped in the future is not a build.
    flat["timestamp_is_zero"] = 1.0 if coff_timestamp <= 0.0 else 0.0
    signing_time = flat["ac_latest_signing_time"]
    flat["timestamp_after_signing"] = (
        1.0
        if signing_time > 0.0 and coff_timestamp > 0.0 and coff_timestamp > signing_time
        else 0.0
    )
    flat["timestamp_in_future"] = 1.0 if coff_timestamp > _FUTURE_CUTOFF else 0.0
    flat["timestamp_before_2000"] = (
        1.0 if 0.0 < coff_timestamp < _PAST_FLOOR else 0.0
    )

    return flat


#: 2030-01-01T00:00:00Z as a POSIX timestamp. A COFF ``timestamp`` beyond this
#: is not a real build date; it is forged or corrupted. Fixed constant, not
#: ``now()``: the feature has to mean the same thing in a training run in 2026
#: and an inference run in 2031.
_FUTURE_CUTOFF = 1_893_456_000.0

#: 2000-01-01T00:00:00Z. PE did not exist in 1995, so a "build date" earlier
#: than this is a stub, a wildcard, or a hand-edited header.
_PAST_FLOOR = 946_684_800.0


def required_pe_feature_keys() -> frozenset[str]:
    """Keys :func:`flatten_pe_features` emits for *any* input, including ``{}``.

    These are the features the extractor must deliver. A vector missing one of
    them did not come from this extractor and is rejected rather than padded.
    """
    return frozenset(flatten_pe_features({}))


def vectorize_pe_record(
    raw: Mapping[str, Any],
    feature_names: Sequence[str],
) -> tuple[list[float], list[str]]:
    """Assemble a model-ready row in ``feature_names`` order.

    Returns the row and the list of names that were absent from ``raw`` and
    therefore zero-filled, so the caller can report how much of the row was
    padding instead of silently training on it.
    """
    flat = flatten_pe_features(raw)
    row: list[float] = []
    zero_filled: list[str] = []
    for name in feature_names:
        if name in flat:
            row.append(flat[name])
        else:
            row.append(0.0)
            zero_filled.append(name)
    return row, zero_filled


__all__ = [
    "API_CATEGORIES",
    "COFF_CHARACTERISTIC_FLAGS",
    "DLL_CATEGORIES",
    "DLL_CHARACTERISTIC_FLAGS",
    "DOS_HEADER_FIELDS",
    "EXTRACTOR_NAME",
    "EXTRACTOR_VERSION",
    "FEATURE_DTYPE",
    "OPTIONAL_HEADER_SCALARS",
    "PE_SCHEMA_LABEL",
    "PE_SCHEMA_VERSION",
    "SECTION_PROPERTY_FLAGS",
    "SECTION_SLOTS",
    "STANDARD_SECTION_NAMES",
    "flatten_pe_features",
    "required_pe_feature_keys",
    "safe_float",
    "stable_string_key",
    "vectorize_pe_record",
]
