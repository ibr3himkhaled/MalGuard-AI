"""Explicit regression vectors for PE feature determinism (PE Sprint 2, item 2).

The failure this guards against
------------------------------
``machine`` and ``subsystem`` reach the extractor as **strings**
(``IMAGE_FILE_MACHINE_AMD64``). Before this was addressed they were coerced with
CPython's ``hash()``, which is randomised per process by ``PYTHONHASHSEED``. The
consequence was invisible in every offline metric -- training, validation and test
all ran inside one process and agreed with each other -- while the split
thresholds baked into the model were unreproducible in any other process. A test
that only checks "training and inference agree" passes under exactly the
condition that is broken.

Three layers of proof, weakest to strongest:

1. **Golden vectors** (:func:`golden_vectors`, :func:`vector_digest`) -- fixed
   input/expected-value pairs pinned in this module. These detect a change in
   the *encoding*, which is the thing a schema bump must catch.
2. **Cross-process serialised parity** (:func:`cross_process_parity`) -- runs the
   real extractor in N independent subprocesses under *different*
   ``PYTHONHASHSEED`` values and requires byte-identical serialised feature
   vectors. This detects the salted-hash class of bug, which layer 1 cannot: a
   digest is wrong by construction, not by accident, so its golden value would
   simply be updated.
3. **Process-independent input check** (:func:`no_process_dependent_inputs`) --
   static evidence that the encoding path reads no environment, no clock and no
   interpreter hash state.

Usage::

    from malguard.ml.training.determinism_vectors import verify_determinism
    report = verify_determinism()
    assert report.ok
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from malguard.ml.pe_constants import (
    MACHINE_CODES,
    RESERVED_BAND_END,
    RESERVED_BAND_START,
    SUBSYSTEM_CODES,
    machine_code,
    subsystem_code,
    unknown_enum_code,
)

__all__ = [
    "GOLDEN_ENUM_VECTORS",
    "GOLDEN_PE_SNAPSHOT",
    "DeterminismReport",
    "vector_digest",
    "golden_vectors",
    "cross_process_parity",
    "no_process_dependent_inputs",
    "verify_determinism",
]


#: Hash seeds the parity harness runs under. ``0`` disables Python's string-hash
#: randomisation outright; the others force different salts. If any code under
#: test reached ``hash()`` on a string, these disagree.
PARITY_HASH_SEEDS: tuple[str, ...] = ("0", "1", "12345", "99999", "random")


# ---------------------------------------------------------------------------
# Layer 1: golden vectors
# ---------------------------------------------------------------------------

#: ``(kind, input, expected)`` triples for the two string-encoded columns.
#:
#: The expectations are the PE/COFF specification's own enumerator values, so
#: this table is checkable against any PE reference rather than against a
#: previous run of this code. That is the point: golden values that only encode
#: "what we did last time" cannot detect a wrong-but-stable encoding.
GOLDEN_ENUM_VECTORS: tuple[tuple[str, str | int, float], ...] = (
    # Machine types, specification Machine Types table.
    ("machine", "IMAGE_FILE_MACHINE_UNKNOWN", 0.0),
    ("machine", "IMAGE_FILE_MACHINE_I386", 332.0),  # 0x014C
    ("machine", "IMAGE_FILE_MACHINE_AMD64", 34404.0),  # 0x8664
    ("machine", "IMAGE_FILE_MACHINE_ARM", 448.0),  # 0x01C0
    ("machine", "IMAGE_FILE_MACHINE_ARM64", 43620.0),  # 0xAA64
    ("machine", "IMAGE_FILE_MACHINE_IA64", 512.0),  # 0x0200
    ("machine", "IMAGE_FILE_MACHINE_POWERPC", 496.0),  # 0x01F0
    # Subsystems, specification subsystem table.
    ("subsystem", "IMAGE_SUBSYSTEM_UNKNOWN", 0.0),
    ("subsystem", "IMAGE_SUBSYSTEM_NATIVE", 1.0),
    ("subsystem", "IMAGE_SUBSYSTEM_WINDOWS_GUI", 2.0),
    ("subsystem", "IMAGE_SUBSYSTEM_WINDOWS_CUI", 3.0),
    ("subsystem", "IMAGE_SUBSYSTEM_EFI_APPLICATION", 10.0),
    ("subsystem", "IMAGE_SUBSYSTEM_XBOX", 14.0),
    # Non-string inputs must pass through untouched.
    ("machine", 332, 332.0),
    ("subsystem", 3, 3.0),
)

#: A complete PE record used for whole-vector parity, kept small enough to read
#: in a diff. Every field the extractor reads is present, so a change to the
#: flattening of any of them moves the digest.
GOLDEN_PE_SNAPSHOT: dict[str, Any] = {
    "general": {"size": 369152, "entropy": 5.994654714012033, "is_pe": 1.0, "start_bytes": [77.0, 69.0, 0.0]},
    "histogram": [float(i % 7) for i in range(256)],
    "byteentropy": [float(i % 11) for i in range(256)],
    "strings": {
        "string_counts": {"http://": 2, "https://": 1, "download": 3, "password": 0},
        "string_entropy": 6.1,
        "avg_string_length": 9.4,
        "unique_str_count": 17,
        "paths": 4,
    },
    "header": {
        "coff": {
            # A string-valued field: the whole point of the exercise.
            "machine": "IMAGE_FILE_MACHINE_AMD64",
            "number_of_sections": 3,
            "timestamp": 1600000000,
            "characteristics": 0x0022,
            "size_of_optional_header": 240,
        },
        "optional": {
            "magic": 0x20B,
            "subsystem": "IMAGE_SUBSYSTEM_WINDOWS_CUI",  # also string-valued
            "dll_characteristics": 0x8160,
            "image_base": 140737488355328,
            "section_alignment": 4096,
            "file_alignment": 512,
            "size_of_image": 20480,
            "size_of_headers": 512,
            "checksum": 4096,
            "major_linker_version": 14,
            "minor_linker_version": 0,
            "size_of_initialized_data": 10240,
            "size_of_uninitialized_data": 0,
            "major_subsystem_version": 6,
            "minor_subsystem_version": 0,
        },
        "dos": {
            "e_magic": 23117,
            "e_lfanew": 240,
            "e_lfanew_alignment": 8,
            "stub_size": 160,
            "stub_sha256": "0" * 64,
            "rich_header_length": 0,
            "rich_header_sha256": "0" * 64,
        },
    },
    "section": {
        "sections": [
            {"name": ".text", "size": 8192, "entropy": 6.2, "vsize": 8192,
             "size_ratio": 0.41, "vsize_ratio": 0.41, "props": ["CODE", "EXECUTE", "READ"]},
            {"name": ".rsrc", "size": 4096, "entropy": 4.1, "vsize": 4096,
             "size_ratio": 0.2, "vsize_ratio": 0.2, "props": ["INITIALIZED", "READ"]},
            {"name": "UPX0", "size": 16384, "entropy": 0.0, "vsize": 40960,
             "size_ratio": 0.81, "vsize_ratio": 2.03, "props": []},
        ]
    },
    "richheader": {"checksum": 0, "clear_data": 0, "entries": []},
    "datadirectories": [
        {"virtual_address": 0, "size": 0},
        {"virtual_address": 0x2000, "size": 0x40},
    ],
    "imports": {"kernel32.dll": ["CreateFileA", "ReadFile"]},
    "overlay": {"present": True, "size": 2048, "entropy": 7.4},
    "authenticode": {"signed": True, "signers": 1, "chain_length": 2,
                     "signing_time_diff": -86400},
    "pefilewarnings": [],
}


def golden_vectors() -> tuple[tuple[str, str | int, float], ...]:
    """The pinned ``(kind, input, expected)`` triples."""
    return GOLDEN_ENUM_VECTORS


def _apply(kind: str, value: object) -> float:
    return machine_code(value) if kind == "machine" else subsystem_code(value)


def vector_digest(
    feature_names: Iterable[str],
    values: dict[str, float],
) -> str:
    """SHA-256 over a feature vector, in contract order, at full precision.

    ``repr`` of the float is used rather than a fixed format so that a change in
    the *value* is detected, and the key order is fixed by ``feature_names``
    rather than by dict insertion order so that the digest is meaningful.
    """
    h = hashlib.sha256()
    for name in feature_names:
        h.update(name.encode("utf-8"))
        h.update(b"=")
        h.update(repr(float(values.get(name, 0.0))).encode("ascii"))
        h.update(b"\n")
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Layer 2: cross-process parity
# ---------------------------------------------------------------------------

_CHILD_SOURCE = """
import hashlib, json, sys
sys.path.insert(0, {repo!r})
from malguard.ml.pe_features import flatten_pe_features
from malguard.ml.pe_schema import FEATURE_NAMES, PE_SCHEMA

record = json.loads({record!r})
flat = flatten_pe_features(record)
h = hashlib.sha256()
for name in FEATURE_NAMES:
    h.update(name.encode()); h.update(b"=")
    h.update(repr(float(flat.get(name, 0.0))).encode("ascii")); h.update(b"\\n")
print(json.dumps({{
    "vector_sha256": h.hexdigest(),
    "schema_id": PE_SCHEMA.schema_id,
    "schema_version": PE_SCHEMA.schema_version,
    "n_features": len(FEATURE_NAMES),
    "machine": flat.get("machine"),
    "subsystem": flat.get("subsystem"),
    "timestamp": flat.get("timestamp"),
}}))
"""


def cross_process_parity(
    record: dict[str, Any] | None = None,
    seeds: Iterable[str] = PARITY_HASH_SEEDS,
    timeout: float = 180.0,
) -> dict[str, Any]:
    """Run the extractor in independent processes and compare serialised output.

    Each child gets a different ``PYTHONHASHSEED``. ``"random"`` asks CPython to
    pick one, which is what an ordinary service start does. If any part of the
    encoding path reached ``hash()``, the children disagree and this returns
    ``identical: False``.
    """
    record = GOLDEN_PE_SNAPSHOT if record is None else record
    repo_root = str(Path(__file__).resolve().parents[3])
    code = _CHILD_SOURCE.format(repo=repo_root, record=json.dumps(record))

    results: list[dict[str, Any]] = []
    errors: list[str] = []
    for seed in seeds:
        env = dict(os.environ, PYTHONHASHSEED=seed)
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            env=env,
            cwd=repo_root,
            timeout=timeout,
        )
        if proc.returncode != 0:
            errors.append(f"seed {seed}: {proc.stderr.strip()[-400:]}")
            continue
        try:
            results.append(json.loads(proc.stdout))
        except json.JSONDecodeError as exc:  # pragma: no cover - defensive
            errors.append(f"seed {seed}: unparseable stdout {exc}")

    digests = sorted({r["vector_sha256"] for r in results})
    return {
        "processes": len(results),
        "hash_seeds": list(seeds),
        "identical": len(digests) == 1 and not errors,
        "vector_sha256": digests[0] if len(digests) == 1 else None,
        "distinct_digests": digests,
        "schema_id": results[0]["schema_id"] if results else None,
        "schema_version": results[0]["schema_version"] if results else None,
        "n_features": results[0]["n_features"] if results else None,
        "machine": sorted({r["machine"] for r in results}),
        "subsystem": sorted({r["subsystem"] for r in results}),
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Layer 3: static independence from process state
# ---------------------------------------------------------------------------

#: Identifiers whose use would make an encoding process-dependent. ``hash`` is
#: the target; ``getenv``/``environ``/``time``/``random`` catch the usual
#: companions.
_PROCESS_DEPENDENT = frozenset(
    {"hash", "getenv", "environ", "time", "monotonic", "perf_counter", "random"}
)


def no_process_dependent_inputs() -> dict[str, Any]:
    """Static check that the encoding path uses no process-randomised input.

    Parses the source of :mod:`malguard.ml.pe_constants` and the two extractor
    lines that call it. A runtime test cannot distinguish "deterministic" from
    "deterministic because this process happens to be the training process", so
    the claim is made against the source.
    """
    import ast

    findings: list[str] = []
    checked: list[str] = []

    sources = {
        "malguard/ml/pe_constants.py": Path(__file__).resolve().parents[1] / "pe_constants.py",
        "malguard/ml/pe_features.py": Path(__file__).resolve().parents[1] / "pe_features.py",
    }
    for label, path in sources.items():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        checked.append(label)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in _PROCESS_DEPENDENT:
                    findings.append(f"{label}:{node.lineno} calls {node.func.id}()")

    return {
        "sources": checked,
        "process_dependent_calls": findings,
        "clean": not findings,
    }


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------


@dataclass
class DeterminismReport:
    """Result of :func:`verify_determinism`."""

    schema_id: str
    schema_version: str
    golden_failures: list[str] = field(default_factory=list)
    golden_checked: int = 0
    parity: dict[str, Any] = field(default_factory=dict)
    static: dict[str, Any] = field(default_factory=dict)
    band_respected: bool = True
    unknown_distinct: bool = True

    @property
    def ok(self) -> bool:
        return (
            not self.golden_failures
            and bool(self.parity.get("identical"))
            and bool(self.static.get("clean"))
            and self.band_respected
            and self.unknown_distinct
        )

    def describe(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "schema_id": self.schema_id,
            "schema_version": self.schema_version,
            "golden_checked": self.golden_checked,
            "golden_failures": self.golden_failures,
            "cross_process": self.parity,
            "static": self.static,
            "reserved_band_respected": self.band_respected,
            "unknown_codes_distinct": self.unknown_distinct,
        }


def verify_determinism() -> DeterminismReport:
    """Run all three layers and return a single verdict."""
    from malguard.ml.pe_schema import PE_SCHEMA

    failures: list[str] = []
    for kind, value, expected in GOLDEN_ENUM_VECTORS:
        got = _apply(kind, value)
        if got != expected:
            failures.append(
                f"{kind}({value!r}) -> {got!r}, expected {expected!r} "
                f"(the PE specification's canonical code)"
            )

    # Reserved band: no canonical code may fall inside it, or an unknown name
    # could collide with a real one and the band would not separate them.
    band_ok = all(
        not (RESERVED_BAND_START <= code < RESERVED_BAND_END)
        for code in (*MACHINE_CODES.values(), *SUBSYSTEM_CODES.values())
    )

    # Distinct unknown names must stay distinct often enough to be useful. Not
    # guaranteed (a 2-byte digest can collide) but a total collision across a
    # large sample means the band is broken, not unlucky.
    unknowns = {unknown_enum_code(f"IMAGE_FILE_MACHINE_NOT_A_REAL_{i}") for i in range(512)}
    unknowns.update(unknown_enum_code(None) for _ in range(1))
    distinct_ok = len(unknowns) >= 500
    in_band = all(RESERVED_BAND_START <= u < RESERVED_BAND_END for u in unknowns)
    band_ok = band_ok and in_band

    return DeterminismReport(
        schema_id=PE_SCHEMA.schema_id,
        schema_version=PE_SCHEMA.schema_version,
        golden_failures=failures,
        golden_checked=len(GOLDEN_ENUM_VECTORS),
        parity=cross_process_parity(),
        static=no_process_dependent_inputs(),
        band_respected=band_ok,
        unknown_distinct=distinct_ok,
    )


def _main() -> int:
    report = verify_determinism()
    payload = report.describe()
    print(json.dumps(payload, indent=2, sort_keys=True))
    if not report.ok:
        print("\nDETERMINISM CHECK FAILED", file=sys.stderr)
        return 1
    print("\nOK: feature encoding is deterministic across processes", file=sys.stderr)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main())
