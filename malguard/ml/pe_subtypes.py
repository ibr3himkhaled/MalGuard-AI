"""PE subtype taxonomy, detection, and capability-based routing safety.

The problem this solves
-----------------------
M12.1 produced a model trained on EMBER2024 ``.NET`` samples only. Nothing in
the ML layer recorded that. ``MLEngine`` routed on ``target_analyzer``, which for
PE is simply the string ``"pe"`` -- so once a PE model exists, **any** PE upload
resolves to it. A Win64 binary would have been scored by a model that had never
seen a Win64 sample, and the result would have carried no indication of that.

The measurement in ``docs/ml/PE_SPRINT_2_REPORT.md`` says this is not
hypothetical: on the EMBER2024 AV-evasive challenge set the FNR is already
0.08456, and on Win64-native samples a .NET-trained model is worse than that. A
confident-looking score from an out-of-scope model is worse than an honest
``inconclusive``, because the caller has no way to tell them apart.

How a subtype is detected
-------------------------
From the extracted feature vector, using two signals that are already in the
contract:

``dd_15_size`` -- the CLR Runtime Header size
    **This is ``COM_DESCRIPTOR``, PE data directory 14.** The ``dd_*`` feature
    family is off by one against the PE specification's numbering, because
    ``thrember`` prepends a metadata dict (``has_relocs``,
    ``has_dynamic_relocs``) at ``datadirectories[0]``. The feature names were
    inherited from v1.0.0 and kept as they are so the shared prefix stays
    byte-identical for the ablation, so ``dd_14_size`` reads
    ``DELAY_IMPORT``, not the CLR header. Measured on 36,000 EMBER2024 .NET
    rows: ``dd_14_size`` is 0 for 99.99 % of them while ``dd_15_size`` is 72 for
    99.7 % -- using ``dd_14`` as a .NET test would have reported "no .NET"
    for essentially the whole .NET corpus.
    Non-zero CLR header: **99.97 %** of .NET rows. That is the discriminator.

``machine`` -- the canonical PE machine code
    34404 (``IMAGE_FILE_MACHINE_AMD64``), 43620 (``ARM64``) -> 64-bit;
    332 (``I386``), 448 (``ARM``) -> 32-bit.

Machine type alone cannot identify the subtype -- an AnyCPU .NET assembly and a
native Win64 binary are both ``AMD64`` -- so CLR presence is checked first and
machine type only breaks the tie among non-.NET files.

Capability declarations
-----------------------
A trained model records ``supported_subtypes``. Routing consults it. A model with
no declaration is treated as supporting **nothing** rather than everything: an
unlabelled model is an unmeasured model, and the default that keeps a caller
safe is the one that refuses.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Final, Iterable, Mapping

from malguard.ml.pe_constants import MACHINE_CODES, SUBSYSTEM_CODES

__all__ = [
    "PESubtype",
    "SubtypeDetection",
    "SubtypeRoutingError",
    "detect_pe_subtype",
    "detect_pe_subtype_from_path",
    "MACHINE_64BIT_CODES",
    "MACHINE_32BIT_CODES",
    "CLR_HEADER_FEATURE",
    "CLR_HEADER_MIN_SIZE",
    "KERNEL_MODE_SUBSYSTEMS",
    "KERNEL_MODE_COVERAGE_GAP",
    "kernel_mode_coverage_gap",
    "parse_supported_subtypes",
    "subtype_capability_provenance",
    "subtype_label",
    "PE_MAGIC_FEATURE",
]

#: Subsystems that do not run in the Win32/Win64 user-mode population the PE
#: models were trained and measured on. ``NATIVE`` is what a kernel driver
#: declares: WireGuard's ``wireguard.sys`` reports subsystem 1 while its only
#: imports are ``NDIS.SYS``/``NETIO.SYS``/``ntoskrnl.exe``/``cng.sys``.
#: ``NATIVE_WINDOWS`` is the older native user-mode variant and is grouped with
#: it because the same user-mode model population does not cover it.
KERNEL_MODE_SUBSYSTEMS: Final[frozenset[float]] = frozenset(
    float(SUBSYSTEM_CODES[name])
    for name in ("IMAGE_SUBSYSTEM_NATIVE", "IMAGE_SUBSYSTEM_NATIVE_WINDOWS")
)

#: Coverage statement, not a verdict: no shipped PE model records a
#: driver-specific evaluation, so a score for this image is outside the
#: measured population.
# shortcut: subsystem != driver capability; upgrade with a driver-aware model.
KERNEL_MODE_COVERAGE_GAP: Final[str] = (
    "kernel-mode/native-subsystem image is outside the validated Win32/Win64 "
    "user-mode model population and no driver-specific model evaluation is "
    "recorded"
)


def kernel_mode_coverage_gap(features: Mapping[str, Any]) -> str | None:
    """Name the Win64-model coverage gap for a kernel-mode/native image.

    ``subsystem`` is a contract feature, so this uses only an observed header
    fact -- never the filename, signer, hash or a byte pattern. ``None`` means
    the image is not in the native subsystem family, not that it is benign.
    """
    raw = features.get("subsystem")
    if isinstance(raw, str):
        code = SUBSYSTEM_CODES.get(raw)
        subsystem = float(code) if code is not None else None
    else:
        try:
            subsystem = float(raw) if raw is not None else None
        except (TypeError, ValueError):
            subsystem = None
    if subsystem is not None and subsystem in KERNEL_MODE_SUBSYSTEMS:
        return KERNEL_MODE_COVERAGE_GAP
    return None


class PESubtype(str, Enum):
    """The PE sub-corpora this build can distinguish."""

    DOTNET = "dotnet"
    WIN64 = "win64"
    WIN32 = "win32"
    UNKNOWN = "unknown"


#: 64-bit PE machine codes.
MACHINE_64BIT_CODES: Final[frozenset[float]] = frozenset(
    float(v)
    for k, v in MACHINE_CODES.items()
    if k in {"IMAGE_FILE_MACHINE_AMD64", "IMAGE_FILE_MACHINE_ARM64", "IMAGE_FILE_MACHINE_ARM64EC",
             "IMAGE_FILE_MACHINE_ARM64X", "IMAGE_FILE_MACHINE_IA64", "IMAGE_FILE_MACHINE_ALPHA64",
             "IMAGE_FILE_MACHINE_RISCV64", "IMAGE_FILE_MACHINE_RISCV128",
             "IMAGE_FILE_MACHINE_LOONGARCH64"}
)

#: 32-bit PE machine codes.
MACHINE_32BIT_CODES: Final[frozenset[float]] = frozenset(
    float(v)
    for k, v in MACHINE_CODES.items()
    if k in {"IMAGE_FILE_MACHINE_I386", "IMAGE_FILE_MACHINE_ARM", "IMAGE_FILE_MACHINE_THUMB",
             "IMAGE_FILE_MACHINE_ARMNT", "IMAGE_FILE_MACHINE_POWERPC",
             "IMAGE_FILE_MACHINE_POWERPCFP", "IMAGE_FILE_MACHINE_R3000",
             "IMAGE_FILE_MACHINE_R4000", "IMAGE_FILE_MACHINE_R10000",
             "IMAGE_FILE_MACHINE_MIPS16", "IMAGE_FILE_MACHINE_RISCV32",
             "IMAGE_FILE_MACHINE_LOONGARCH32", "IMAGE_FILE_MACHINE_WCEMIPSV2"}
)

#: Feature holding the CLR Runtime Header size. See the module docstring for why
#: this is directory 15 and not 14.
CLR_HEADER_FEATURE: Final[str] = "dd_15_size"

#: Feature holding the optional-header magic (0x10B = PE32, 0x20B = PE32+).
PE_MAGIC_FEATURE: Final[str] = "pe_magic"
PE32_MAGIC: Final[int] = 0x10B
PE32_PLUS_MAGIC: Final[int] = 0x20B

#: Smallest CLR header a real assembly has. The specification's header is 72
#: bytes; anything above zero is treated as present because a handful of .NET
#: rows carry larger headers (measured: 72 for 99.7 %, 80 for 0.2 %, 8264 for
#: 0.1 %, 0 for 0.01 %).
CLR_HEADER_MIN_SIZE: Final[float] = 1.0


class SubtypeRoutingError(ValueError):
    """A model was asked about a PE subtype it was not trained and measured on.

    Deliberately a ``ValueError`` and not a silent fallback: the caller's correct
    response is an inconclusive verdict, and swallowing this would produce a
    confident prediction from a model with no evidence for the input.
    """


@dataclass(frozen=True)
class SubtypeDetection:
    """What the extractor could determine about a file's PE subtype."""

    subtype: PESubtype
    machine: float | None
    clr_header_size: float | None
    reason: str

    @property
    def is_known(self) -> bool:
        return self.subtype is not PESubtype.UNKNOWN

    def describe(self) -> dict[str, Any]:
        return {
            "subtype": self.subtype.value,
            "machine": self.machine,
            "clr_header_size": self.clr_header_size,
            "reason": self.reason,
        }


def detect_pe_subtype(features: Mapping[str, Any]) -> SubtypeDetection:
    """Classify a PE from its extracted feature vector.

    Order matters: CLR presence is checked before machine type, because a .NET
    assembly can be built for any machine and machine type alone would misfile
    the AnyCPU ones.

    A **missing** signal is not a **negative** one. If ``CLR_HEADER_FEATURE`` is
    absent from the mapping the detector cannot conclude "not .NET", so it
    returns ``UNKNOWN`` rather than falling through to the machine-type test. That
    distinction is not pedantry: the engine zero-fills *optional* features before
    vectorising, so a caller that supplies only required keys would otherwise get
    ``dd_15_size = 0.0`` -- indistinguishable from a native image that genuinely
    has no CLR header -- and a .NET assembly would be filed as Win64.

    The same reasoning applies to ``machine``. Both signals must be present for a
    positive classification.
    """
    raw_machine = features.get("machine")
    try:
        machine = float(raw_machine) if raw_machine is not None else None
    except (TypeError, ValueError):
        machine = None

    if CLR_HEADER_FEATURE not in features:
        return SubtypeDetection(
            subtype=PESubtype.UNKNOWN,
            machine=machine,
            clr_header_size=None,
            reason=(
                f"'{CLR_HEADER_FEATURE}' is absent, so managed code can be neither "
                "confirmed nor ruled out; refusing to classify on machine type alone"
            ),
        )

    raw_clr = features.get(CLR_HEADER_FEATURE)
    try:
        clr = float(raw_clr) if raw_clr is not None else None
    except (TypeError, ValueError):
        clr = None

    if clr is not None and clr >= CLR_HEADER_MIN_SIZE:
        return SubtypeDetection(
            subtype=PESubtype.DOTNET,
            machine=machine,
            clr_header_size=clr,
            reason=(
                f"CLR Runtime Header present ({CLR_HEADER_FEATURE}={clr:g}), so the "
                "image carries managed code"
            ),
        )

    if clr is None:
        # A key that is present but null carries no reading. Filing such a file as
        # native would be the same error as the absent-key case above, reached by a
        # different route: managed code would be ruled out on the strength of a
        # value nobody measured.
        return SubtypeDetection(
            subtype=PESubtype.UNKNOWN,
            machine=machine,
            clr_header_size=None,
            reason=(
                f"'{CLR_HEADER_FEATURE}' is present but null, so managed code can be "
                "neither confirmed nor ruled out; a null reading is not a negative one"
            ),
        )

    # The optional-header magic and the COFF machine code describe the same
    # architecture from two independent fields. When both are recorded and they
    # contradict each other the file is malformed or unsupported: picking either
    # side would route it to a model measured on a different population. Zero and
    # absent both mean "not recorded", never PE32.
    if PE_MAGIC_FEATURE in features:
        raw_magic = features.get(PE_MAGIC_FEATURE)
        try:
            magic = int(float(raw_magic)) if raw_magic is not None else 0
        except (TypeError, ValueError):
            magic = -1
        if magic not in (0, PE32_MAGIC, PE32_PLUS_MAGIC):
            return SubtypeDetection(
                PESubtype.UNKNOWN,
                machine,
                clr,
                f"optional-header magic {magic} is not PE32 (0x10B) or PE32+ (0x20B)",
            )
        if magic == PE32_MAGIC and machine in MACHINE_64BIT_CODES:
            return SubtypeDetection(
                PESubtype.UNKNOWN,
                machine,
                clr,
                f"machine code {machine:g} is 64-bit but the optional header is PE32",
            )
        if magic == PE32_PLUS_MAGIC and machine in MACHINE_32BIT_CODES:
            return SubtypeDetection(
                PESubtype.UNKNOWN,
                machine,
                clr,
                f"machine code {machine:g} is 32-bit but the optional header is PE32+",
            )

    if machine in MACHINE_64BIT_CODES:
        return SubtypeDetection(
            subtype=PESubtype.WIN64,
            machine=machine,
            clr_header_size=clr,
            reason=f"no CLR header, machine code {machine:g} is a 64-bit PE type",
        )
    if machine in MACHINE_32BIT_CODES:
        return SubtypeDetection(
            subtype=PESubtype.WIN32,
            machine=machine,
            clr_header_size=clr,
            reason=f"no CLR header, machine code {machine:g} is a 32-bit PE type",
        )
    if machine is None:
        return SubtypeDetection(
            PESubtype.UNKNOWN, None, clr, "no 'machine' feature to classify on"
        )
    return SubtypeDetection(
        PESubtype.UNKNOWN,
        machine,
        clr,
        f"machine code {machine:g} is neither a known 32- nor 64-bit PE type",
    )



def subtype_label(subtype: "PESubtype | str | None") -> str:
    """User-facing architecture name, derived only from a detected subtype.

    The generic ``pe`` format is never labelled Win32: an unrecognised or absent
    subtype is reported as undetermined. Kept here so the API, the dashboard and
    the PDF presentation all read the same mapping.
    """
    value = subtype.value if isinstance(subtype, PESubtype) else str(subtype or "")
    value = value.strip().lower()
    if not value or value == "unknown":
        return "Not determined"
    return {"win32": "Win32", "win64": "Win64", "dotnet": ".NET"}.get(
        value, value.replace("_", " ").capitalize()
    )


def detect_pe_subtype_from_path(file_path: str | Path) -> SubtypeDetection:
    """Detect PE subtype from bounded, directly observed DOS/COFF headers.

    Used when the feature extractor's encoded machine value is unknown or
    unavailable. It reads only the PE headers, never executes or maps the
    file, and never adds header-derived values to a model feature vector.
    A missing, truncated or unsupported header remains UNKNOWN.
    """
    def unknown(reason: str) -> SubtypeDetection:
        return SubtypeDetection(
            subtype=PESubtype.UNKNOWN,
            machine=None,
            clr_header_size=None,
            reason=reason,
        )

    try:
        with Path(file_path).open("rb") as stream:
            dos = stream.read(0x40)
            if len(dos) < 0x40 or dos[:2] != b"MZ":
                return unknown("DOS header is missing or truncated")
            pe_offset = struct.unpack_from("<I", dos, 0x3C)[0]
            if pe_offset < 0x40 or pe_offset > 1_048_576:
                return unknown("PE header offset is outside the bounded header window")

            stream.seek(pe_offset)
            coff = stream.read(24)
            if len(coff) != 24 or coff[:4] != b"PE\0\0":
                return unknown("PE signature or COFF header is missing or truncated")
            machine = struct.unpack_from("<H", coff, 4)[0]
            optional_size = struct.unpack_from("<H", coff, 20)[0]
            if optional_size < 2 or optional_size > 4096:
                return unknown("optional header size is invalid or exceeds the header bound")

            optional = stream.read(optional_size)
            if len(optional) != optional_size:
                return unknown("optional header is truncated")
            magic = struct.unpack_from("<H", optional, 0)[0]
            if magic == 0x10B:
                count_offset, directories_offset = 92, 96
            elif magic == 0x20B:
                count_offset, directories_offset = 108, 112
            else:
                return unknown("optional header magic is not PE32 or PE32+")

            if len(optional) < count_offset + 4:
                return unknown("optional header omits the data-directory count")
            directory_count = struct.unpack_from("<I", optional, count_offset)[0]
            if directory_count <= 14:
                clr_size = 0
            else:
                clr_size_offset = directories_offset + (14 * 8) + 4
                if len(optional) < clr_size_offset + 4:
                    return unknown("COM_DESCRIPTOR data directory is truncated")
                clr_size = struct.unpack_from("<I", optional, clr_size_offset)[0]

        return detect_pe_subtype(
            {
                "machine": float(machine),
                CLR_HEADER_FEATURE: float(clr_size),
                PE_MAGIC_FEATURE: float(magic),
            }
        )
    except (OSError, ValueError, struct.error):
        return unknown("PE headers could not be read safely")


def parse_supported_subtypes(value: Any) -> tuple[PESubtype, ...]:
    """Normalise a declared capability into a tuple of subtypes.

    Accepts a list of strings, a single string, :class:`PESubtype` members, or
    ``None``. ``None`` becomes the **empty** tuple: an absent declaration is an
    absent measurement. Callers must decide what to do with that rather than
    having it silently widened to "all".

    Enum members are accepted because they are what
    :func:`detect_pe_subtype` hands back, and ``str(PESubtype.WIN64)`` is
    ``"PESubtype.WIN64"`` -- not ``"win64"``. Without this branch a caller
    holding a detection would have to remember to reach through ``.value``
    before it could use it, and the mistake would surface as a refused
    registration mentioning ``PESubtype.WIN64`` rather than as a type error.
    """
    if value is None:
        return ()
    if isinstance(value, str):
        items: Iterable[Any] = [part for part in value.replace(";", ",").split(",")]
    else:
        items = list(value)
    out: list[PESubtype] = []
    for item in items:
        if item is None:
            continue
        if isinstance(item, PESubtype):
            out.append(item)
            continue
        text = str(item).strip()
        if not text:
            continue
        try:
            out.append(PESubtype(text.lower()))
        except ValueError as exc:
            raise ValueError(
                f"unknown PE subtype {text!r}; valid values are "
                f"{[s.value for s in PESubtype]}"
            ) from exc
    # Deterministic order regardless of how the declaration was written, so two
    # models declaring the same set produce the same provenance string.
    return tuple(sorted(set(out), key=lambda s: s.value))


def subtype_capability_provenance(
    supported: Iterable[PESubtype],
    *,
    dataset_subtypes: Iterable[str] = (),
) -> dict[str, Any]:
    """Provenance block recording what a model was measured on.

    ``evaluated`` is recorded separately from ``declared`` so that a model cannot
    quietly widen its own capability claim by editing one list: the registry
    compares them, and a widening without new evaluation data is the case worth
    catching.
    """
    declared = tuple(sorted({s.value for s in supported}, key=str))
    return {
        "supported_pe_subtypes": declared,
        "evaluated_pe_subtypes": sorted({str(s) for s in dataset_subtypes}),
        "routing_policy": "refuse undeclared subtypes; never widen silently",
        "detector": "clr_header_then_machine_code",
        "clr_header_feature": CLR_HEADER_FEATURE,
    }


def require_supported_subtype(
    supported: Iterable[PESubtype],
    detection: SubtypeDetection,
    *,
    model_label: str,
) -> None:
    """Raise :class:`SubtypeRoutingError` unless the model covers ``detection``.

    The error message names both sides so an operator reading a log can tell a
    *misrouted* upload from a *broken* extractor.
    """
    allowed = tuple(sorted({s.value for s in supported}, key=str))
    if detection.subtype.value in allowed:
        return
    if not allowed:
        raise SubtypeRoutingError(
            f"{model_label} declares no supported PE subtypes, so it cannot be "
            f"used to score any PE. It was most likely registered without a "
            f"training_corpus record."
        )
    raise SubtypeRoutingError(
        f"{model_label} was trained and evaluated on {allowed}, but this file is "
        f"detected as '{detection.subtype.value}' ({detection.reason}). Scoring it "
        f"would report a prediction from a model with no measured performance for "
        f"this subtype. Return an inconclusive/unsupported verdict instead, or "
        f"activate a model that declares '{detection.subtype.value}'."
    )
