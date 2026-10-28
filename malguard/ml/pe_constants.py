"""Canonical PE/COFF enumeration constants, and their deterministic encoding.

Why this module exists
----------------------
``thrember`` emits exactly two ``header`` fields as **strings** rather than
numbers: ``header.coff.machine`` and ``header.optional.subsystem``. Every other
numeric field is already a number. Those two strings have to become numbers
before a model can use them, and every available encoding has a failure mode:

1. ``hash(name) % N`` -- CPython randomises string hashing **per process**
   (``PYTHONHASHSEED``). A value computed during training does not reproduce at
   inference. Worse, the failure is invisible offline: training, validation and
   test all run in one process and see one consistent space, so every metric
   looks healthy while the splits are unfalsifiable in production.
2. A deterministic cryptographic digest -- reproducible, but *semantically
   empty*. ``IMAGE_FILE_MACHINE_I386`` and ``IMAGE_FILE_MACHINE_AMD64`` land on
   effectively random numbers in ``[0, 65536)``, so a tree can only split them by
   an arbitrary threshold that carries no meaning. The split is stable but it
   cannot generalise: it encodes nothing about the machine type.
3. **The canonical numeric value** -- the PE/COFF specification assigns each of
   these enumerators a fixed ``uint16``. ``IMAGE_FILE_MACHINE_I386`` is
   ``0x014c`` = 332, ``IMAGE_FILE_MACHINE_AMD64`` is ``0x8664`` = 34404. This is
   deterministic across processes, machines, Python versions and architectures,
   and it is *ordinal in the way that matters*: a real, learnable distinction
   between 32-bit and 64-bit images.

This module implements (3), with (1) as a last resort only for names the
specification does not define.

Determinism contract
--------------------
For any input ``x``, :func:`encode_pe_enum` returns a value that depends only on
the characters of ``x``. It reads no environment variable, no clock, no
interpreter state and no ``hash()``. The transformation is:

- ``x`` is an ``int``/``float``  -> returned as ``float`` unchanged.
- ``x`` is a ``str`` whose name is in the relevant table -> the table's canonical
  ``uint16`` value, as a ``float``.
- ``x`` is a ``str`` not in the table, or any other type -> a value in the
  **reserved band** ``[65536, 131072)``, derived from
  ``SHA-256(x)[:2]`` read big-endian, offset by ``65536``.

The reserved band is why unknown names are safe. Every canonical PE enumerator
is below ``0x10000``, so a synthetic value can never collide with a real one,
and a tree can learn the single cut ``value >= 65536 means unrecognised`` instead
of scattering unknown cases across the known range. Measured on the EMBER2024
.NET corpus: 4 distinct ``machine`` values, 2 distinct ``subsystem`` values, all
in the tables, so the reserved band is not exercised by that corpus -- which is
exactly why it needs a test rather than an assumption.
"""

from __future__ import annotations

import hashlib
from typing import Final

__all__ = [
    "MACHINE_CODES",
    "SUBSYSTEM_CODES",
    "RESERVED_BAND_START",
    "RESERVED_BAND_END",
    "machine_code",
    "subsystem_code",
    "unknown_enum_code",
    "known_enum_names",
    "decode_pe_enum",
]


#: ``IMAGE_FILE_MACHINE_*`` -> canonical ``uint16``, from the PE/COFF
#: specification's Machine Types table. Values are the specification's, not
#: chosen here, so this table is checkable against any PE reference.
MACHINE_CODES: Final[dict[str, int]] = {
    "IMAGE_FILE_MACHINE_UNKNOWN": 0x0000,
    "IMAGE_FILE_MACHINE_I386": 0x014C,
    "IMAGE_FILE_MACHINE_R3000": 0x0162,
    "IMAGE_FILE_MACHINE_R4000": 0x0166,
    "IMAGE_FILE_MACHINE_R10000": 0x0168,
    "IMAGE_FILE_MACHINE_WCEMIPSV2": 0x0169,
    "IMAGE_FILE_MACHINE_ALPHA": 0x0184,
    "IMAGE_FILE_MACHINE_SH3": 0x01A2,
    "IMAGE_FILE_MACHINE_SH3DSP": 0x01A3,
    "IMAGE_FILE_MACHINE_SH3E": 0x01A4,
    "IMAGE_FILE_MACHINE_SH4": 0x01A6,
    "IMAGE_FILE_MACHINE_SH5": 0x01A8,
    "IMAGE_FILE_MACHINE_ARM": 0x01C0,
    "IMAGE_FILE_MACHINE_THUMB": 0x01C2,
    "IMAGE_FILE_MACHINE_ARMNT": 0x01C4,
    "IMAGE_FILE_MACHINE_AM33": 0x01D3,
    "IMAGE_FILE_MACHINE_POWERPC": 0x01F0,
    "IMAGE_FILE_MACHINE_POWERPCFP": 0x01F1,
    "IMAGE_FILE_MACHINE_IA64": 0x0200,
    "IMAGE_FILE_MACHINE_MIPS16": 0x0266,
    "IMAGE_FILE_MACHINE_ALPHA64": 0x0284,
    "IMAGE_FILE_MACHINE_MIPSFPU": 0x0366,
    "IMAGE_FILE_MACHINE_MIPSFPU16": 0x0466,
    "IMAGE_FILE_MACHINE_TRICORE": 0x0520,
    "IMAGE_FILE_MACHINE_CEF": 0x0CEF,
    "IMAGE_FILE_MACHINE_EBC": 0x0EBC,
    "IMAGE_FILE_MACHINE_RISCV32": 0x5032,
    "IMAGE_FILE_MACHINE_RISCV64": 0x5064,
    "IMAGE_FILE_MACHINE_RISCV128": 0x5128,
    "IMAGE_FILE_MACHINE_LOONGARCH32": 0x6232,
    "IMAGE_FILE_MACHINE_LOONGARCH64": 0x6264,
    "IMAGE_FILE_MACHINE_AMD64": 0x8664,
    "IMAGE_FILE_MACHINE_ARM64": 0xAA64,
    "IMAGE_FILE_MACHINE_ARM64EC": 0xA641,
    "IMAGE_FILE_MACHINE_ARM64X": 0xA64E,
}

#: ``IMAGE_SUBSYSTEM_*`` -> canonical ``uint16``, from the PE specification's
#: subsystem table.
SUBSYSTEM_CODES: Final[dict[str, int]] = {
    "IMAGE_SUBSYSTEM_UNKNOWN": 0,
    "IMAGE_SUBSYSTEM_NATIVE": 1,
    "IMAGE_SUBSYSTEM_WINDOWS_GUI": 2,
    "IMAGE_SUBSYSTEM_WINDOWS_CUI": 3,
    "IMAGE_SUBSYSTEM_OS2_CUI": 5,
    "IMAGE_SUBSYSTEM_POSIX_CUI": 7,
    "IMAGE_SUBSYSTEM_NATIVE_WINDOWS": 8,
    "IMAGE_SUBSYSTEM_WINDOWS_CE_GUI": 9,
    "IMAGE_SUBSYSTEM_EFI_APPLICATION": 10,
    "IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER": 11,
    "IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER": 12,
    "IMAGE_SUBSYSTEM_EFI_ROM": 13,
    "IMAGE_SUBSYSTEM_XBOX": 14,
    "IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION": 16,
}

#: Lower bound of the band reserved for values the tables do not define. Every
#: canonical enumerator is strictly below this, which is what makes the band
#: collision-free by construction rather than by inspection.
RESERVED_BAND_START: Final[int] = 0x10000  # 65536

#: One past the last value the reserved band can produce.
RESERVED_BAND_END: Final[int] = 0x20000  # 131072


def unknown_enum_code(name: object) -> float:
    """Deterministic value in the reserved band for an unrecognised ``name``.

    ``SHA-256`` over ``repr(name)``, first two bytes big-endian, offset into the
    reserved band. ``repr`` rather than ``str`` so that ``None``, ``1`` and
    ``"None"`` do not collide -- ``safe_float`` legitimately routes all three
    here, and a collision between "no value" and the literal string ``"None"``
    would merge two different facts about the file.
    """
    digest = hashlib.sha256(repr(name).encode("utf-8")).digest()
    return float(RESERVED_BAND_START + int.from_bytes(digest[:2], "big"))


def encode_pe_enum(value: object, table: dict[str, int]) -> float:
    """Encode a PE enumerator as its canonical ``uint16`` as a ``float``.

    See the module docstring for the full contract. The three branches, in
    order:

    1. already numeric -> unchanged. A different extractor may emit an ``int``
       here, and passing it through preserves the value instead of destroying it.
    2. a name in ``table`` -> the canonical code.
    3. anything else -> :func:`unknown_enum_code`.
    """
    if isinstance(value, bool):
        # bool is an int subclass; treating True as 1 would silently encode a
        # malformed field as a plausible machine type.
        return unknown_enum_code(value)
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        code = table.get(value)
        if code is not None:
            return float(code)
    return unknown_enum_code(value)


def machine_code(value: object) -> float:
    """Canonical ``IMAGE_FILE_MACHINE_*`` code. See :func:`encode_pe_enum`."""
    return encode_pe_enum(value, MACHINE_CODES)


def subsystem_code(value: object) -> float:
    """Canonical ``IMAGE_SUBSYSTEM_*`` code. See :func:`encode_pe_enum`."""
    return encode_pe_enum(value, SUBSYSTEM_CODES)


def known_enum_names() -> tuple[str, ...]:
    """Every enumerator name this build recognises, sorted.

    Used by the registry to decide whether a trained model's declared subtypes
    are ones it can actually have distinguished, and by the regression-vector
    test to check the tables against the PE specification's published values.
    """
    return tuple(sorted(set(MACHINE_CODES) | set(SUBSYSTEM_CODES)))


def decode_pe_enum(value: float) -> str | None:
    """Inverse of :func:`encode_pe_enum` for canonical values, else ``None``.

    Provided so a prediction's explanation can say *which* machine type or
    subsystem drove it, rather than showing the reader a bare ``34404.0``.
    Values in the reserved band decode to ``None``: they are deliberately not
    reversible, because two distinct unknown names may share a code.
    """
    for name, code in MACHINE_CODES.items():
        if float(code) == float(value):
            return name
    for name, code in SUBSYSTEM_CODES.items():
        if float(code) == float(value):
            return name
    return None
