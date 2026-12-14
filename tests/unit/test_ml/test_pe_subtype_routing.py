"""Tests for PE subtype detection, capability declaration and routing (item 6).

The invariant under test, stated once: **a PE model may only be asked about a PE
subtype it was trained and evaluated on, and every other case must produce an
honest refusal rather than a number.**

Three layers are exercised separately, because each can fail on its own:

* :mod:`malguard.ml.pe_subtypes` -- detection from a feature vector, and the
  refusal decision.
* :mod:`malguard.ml.registry.model_registry` -- a PE model cannot be registered
  without declaring what it covers, and the declaration survives a save/load
  round trip.
* :mod:`malguard.ml.engine` -- the gate runs on the prediction path, and the
  three shipped production models are unaffected by it.

The last of those matters most. A safety gate that changed how the active
production models behave would be a regression, not a fix, so
``TestProductionModelsAreExempt`` pins their behaviour explicitly.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest

from malguard.ml.pe_constants import (
    MACHINE_CODES,
    RESERVED_BAND_END,
    RESERVED_BAND_START,
    SUBSYSTEM_CODES,
    decode_pe_enum,
    machine_code,
    subsystem_code,
    unknown_enum_code,
)
from malguard.ml.pe_schema import FEATURE_NAMES
from malguard.ml.pe_subtypes import (
    KERNEL_MODE_COVERAGE_GAP,
    MACHINE_32BIT_CODES,
    MACHINE_64BIT_CODES,
    PE32_MAGIC,
    PE32_PLUS_MAGIC,
    PE_MAGIC_FEATURE,
    PESubtype,
    SubtypeRoutingError,
    detect_pe_subtype,
    kernel_mode_coverage_gap,
    parse_supported_subtypes,
    require_supported_subtype,
    subtype_capability_provenance,
    subtype_label,
)
from malguard.ml.universal_schema import FEATURE_NAMES as V100_FEATURE_NAMES

# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------


def _features(
    *, machine: float = 34404.0, clr: float = 0.0, **extra: float
) -> dict[str, float]:
    """A vector carrying only the two subtype signals, plus any extras.

    Everything else is irrelevant to detection, and building only the signals
    keeps these tests from breaking when unrelated features are added.
    """
    return {"machine": machine, "dd_15_size": clr, **extra}


class TestSubtypeDetection:
    def test_a_clr_header_means_dotnet(self):
        detection = detect_pe_subtype(_features(clr=72.0))
        assert detection.subtype is PESubtype.DOTNET
        assert "CLR" in detection.reason

    def test_a_native_64_bit_image_is_win64(self):
        assert detect_pe_subtype(_features(machine=34404.0)).subtype is PESubtype.WIN64

    def test_a_native_32_bit_image_is_win32(self):
        assert detect_pe_subtype(_features(machine=332.0)).subtype is PESubtype.WIN32

    def test_clr_is_checked_before_machine(self):
        """AnyCPU .NET and native Win64 are both AMD64.

        Machine type alone cannot separate them, so an AnyCPU managed assembly
        would be filed as Win64 and refused by a .NET-only model -- which would
        be the gate working, but for the wrong reason and with a misleading
        message. Checking the CLR header first is what makes the answer right.
        """
        dotnet = detect_pe_subtype(_features(machine=34404.0, clr=72.0))
        win64 = detect_pe_subtype(_features(machine=34404.0, clr=0.0))
        assert dotnet.subtype is PESubtype.DOTNET
        assert win64.subtype is PESubtype.WIN64

    def test_arm64_is_win64(self):
        assert detect_pe_subtype(_features(machine=43620.0)).subtype is PESubtype.WIN64

    @pytest.mark.parametrize("code", sorted(MACHINE_64BIT_CODES))
    def test_every_known_64_bit_code_is_win64(self, code: int):
        assert detect_pe_subtype(_features(machine=float(code))).subtype is PESubtype.WIN64

    @pytest.mark.parametrize("code", sorted(MACHINE_32BIT_CODES))
    def test_every_known_32_bit_code_is_win32(self, code: int):
        assert detect_pe_subtype(_features(machine=float(code))).subtype is PESubtype.WIN32

    def test_an_unrecognised_machine_code_is_unknown(self):
        detection = detect_pe_subtype(_features(machine=999.0))
        assert detection.subtype is PESubtype.UNKNOWN
        assert "neither a known 32- nor 64-bit" in detection.reason

    def test_a_missing_clr_feature_is_unknown_not_negative(self):
        """Absence of evidence is not evidence of absence.

        The engine zero-fills *optional* features before vectorising, so a caller
        supplying only required keys would otherwise produce ``dd_15_size = 0.0``
        -- indistinguishable from a native image with genuinely no CLR header --
        and a .NET assembly would be filed as Win64.
        """
        detection = detect_pe_subtype({"machine": 34404.0})
        assert detection.subtype is PESubtype.UNKNOWN
        assert "absent" in detection.reason

    def test_a_missing_machine_feature_is_unknown(self):
        detection = detect_pe_subtype({"dd_15_size": 0.0})
        assert detection.subtype is PESubtype.UNKNOWN

    def test_a_non_numeric_signal_is_unknown_not_an_exception(self):
        """Detection runs on unvalidated caller input.

        A detector that raised on a junk value would turn a routing decision
        into a crash, and the caller has no way to recover the subtype.
        """
        detection = detect_pe_subtype(
            {"machine": "not a number", "dd_15_size": "also not a number"}
        )
        assert detection.subtype is PESubtype.UNKNOWN

    def test_a_tiny_nonzero_clr_size_still_counts(self):
        """The threshold is 1.0, not "exactly 72".

        A CLR header is normally 72 bytes, but the discriminator is *presence*,
        and hard-coding the size would fail on a truncated or unusual one.
        """
        assert detect_pe_subtype(_features(clr=1.0)).subtype is PESubtype.DOTNET
        assert detect_pe_subtype(_features(clr=0.0)).subtype is PESubtype.WIN64

    def test_the_detection_reports_its_own_evidence(self):
        """A routing refusal is only actionable if it says what it saw."""
        detection = detect_pe_subtype(_features(machine=332.0, clr=72.0))
        assert detection.machine == 332.0
        assert detection.clr_header_size == 72.0


class TestHeaderCoherence:
    """Machine code and optional-header magic must not contradict each other.

    Each field independently describes the architecture. A file where they
    disagree is malformed or crafted, and picking either side would route it to
    a model measured on a different population. The detector must refuse and
    keep the evidence that made it refuse.
    """

    def test_pe32_plus_with_a_64_bit_machine_is_confirmed(self):
        detection = detect_pe_subtype(
            _features(machine=34404.0, **{PE_MAGIC_FEATURE: float(PE32_PLUS_MAGIC)})
        )
        assert detection.subtype is PESubtype.WIN64

    def test_pe32_with_a_32_bit_machine_is_confirmed(self):
        detection = detect_pe_subtype(
            _features(machine=332.0, **{PE_MAGIC_FEATURE: float(PE32_MAGIC)})
        )
        assert detection.subtype is PESubtype.WIN32

    def test_pe32_plus_with_a_32_bit_machine_is_unknown(self):
        detection = detect_pe_subtype(
            _features(machine=332.0, **{PE_MAGIC_FEATURE: float(PE32_PLUS_MAGIC)})
        )
        assert detection.subtype is PESubtype.UNKNOWN
        assert "PE32+" in detection.reason
        # The refusal keeps both readings so a reader can see the contradiction.
        assert detection.machine == 332.0

    def test_pe32_with_a_64_bit_machine_is_unknown(self):
        detection = detect_pe_subtype(
            _features(machine=34404.0, **{PE_MAGIC_FEATURE: float(PE32_MAGIC)})
        )
        assert detection.subtype is PESubtype.UNKNOWN
        assert "PE32" in detection.reason

    def test_a_magic_outside_the_two_defined_values_is_unknown(self):
        detection = detect_pe_subtype(
            _features(machine=34404.0, **{PE_MAGIC_FEATURE: float(0x999)})
        )
        assert detection.subtype is PESubtype.UNKNOWN
        assert "0x10B" in detection.reason

    def test_an_absent_magic_is_not_a_contradiction(self):
        """Older feature vectors predate the magic field; they still route."""
        assert detect_pe_subtype(_features(machine=34404.0)).subtype is PESubtype.WIN64
        assert detect_pe_subtype(_features(machine=332.0)).subtype is PESubtype.WIN32

    def test_a_zero_magic_is_treated_as_not_recorded(self):
        detection = detect_pe_subtype(
            _features(machine=34404.0, **{PE_MAGIC_FEATURE: 0.0})
        )
        assert detection.subtype is PESubtype.WIN64


class TestSubtypeLabel:
    """The label shown to a reader comes from the detected subtype alone."""

    @pytest.mark.parametrize(
        ("subtype", "expected"),
        [
            ("win32", "Win32"),
            ("win64", "Win64"),
            ("dotnet", ".NET"),
            (PESubtype.WIN64, "Win64"),
            ("unknown", "Not determined"),
            (None, "Not determined"),
            ("", "Not determined"),
        ],
    )
    def test_labels(self, subtype, expected):
        assert subtype_label(subtype) == expected

    def test_the_generic_pe_format_is_never_labelled_win32(self):
        """An undetected subtype is undetermined, not the default architecture."""
        assert subtype_label(None) != "Win32"


class TestKernelModeCoverageGap:
    """A native-subsystem driver is outside the user-mode model population."""

    def test_native_subsystem_is_named_as_a_coverage_gap(self):
        assert kernel_mode_coverage_gap({"subsystem": 1.0}) == KERNEL_MODE_COVERAGE_GAP

    def test_native_subsystem_string_encoding_is_understood(self):
        # The static encoder may emit the symbolic name.
        assert kernel_mode_coverage_gap({"subsystem": "IMAGE_SUBSYSTEM_NATIVE"}) == (
            KERNEL_MODE_COVERAGE_GAP
        )

    def test_a_user_mode_image_has_no_driver_gap(self):
        assert kernel_mode_coverage_gap({"subsystem": 3.0}) is None
        assert kernel_mode_coverage_gap({"subsystem": 2.0}) is None

    def test_a_missing_or_junk_subsystem_proves_no_gap(self):
        assert kernel_mode_coverage_gap({}) is None
        assert kernel_mode_coverage_gap({"subsystem": None}) is None
        assert kernel_mode_coverage_gap({"subsystem": "not a subsystem"}) is None


# ---------------------------------------------------------------------------
# Capability parsing
# ---------------------------------------------------------------------------


class TestCapabilityParsing:
    def test_names_normalise_to_the_enum_case_insensitively(self):
        assert parse_supported_subtypes(["dotnet", "Win64", "WIN32"]) == (
            PESubtype.DOTNET,
            PESubtype.WIN32,
            PESubtype.WIN64,
        )

    def test_enum_members_are_accepted(self):
        """A detection must be usable as a declaration without unwrapping.

        ``detect_pe_subtype`` returns ``PESubtype.WIN64``, whose ``str()`` is
        ``"PESubtype.WIN64"``. Feeding that straight back would otherwise be
        rejected with a message about a name the caller never wrote.
        """
        detection = detect_pe_subtype(_features(machine=34404.0))
        assert parse_supported_subtypes([detection.subtype]) == (PESubtype.WIN64,)

    def test_mixed_strings_and_members_are_accepted(self):
        assert parse_supported_subtypes([PESubtype.DOTNET, "win64"]) == (
            PESubtype.DOTNET,
            PESubtype.WIN64,
        )

    def test_none_is_absent_measurement_not_everything(self):
        assert parse_supported_subtypes(None) == ()

    def test_duplicates_collapse(self):
        assert parse_supported_subtypes(["win64", "dotnet", "win64"]) == (
            PESubtype.DOTNET,
            PESubtype.WIN64,
        )

    def test_order_is_canonicalised_not_preserved(self):
        """Two declarations of the same set must produce the same record.

        Provenance strings are compared across models; if declaration order
        leaked into them, two identically-scoped models would differ for a
        reason that means nothing.
        """
        a = parse_supported_subtypes(["win64", "dotnet"])
        b = parse_supported_subtypes(["dotnet", "win64"])
        assert a == b == (PESubtype.DOTNET, PESubtype.WIN64)

    def test_a_comma_separated_string_is_accepted(self):
        """Sidecar-shaped input: one string rather than a list."""
        assert parse_supported_subtypes("dotnet,win64") == (
            PESubtype.DOTNET,
            PESubtype.WIN64,
        )

    def test_an_unknown_name_is_refused_with_the_valid_set(self):
        with pytest.raises(ValueError) as exc:
            parse_supported_subtypes(["win64", "dos"])
        message = str(exc.value)
        assert "dos" in message
        for valid in ("dotnet", "win64", "win32", "unknown"):
            assert valid in message

    def test_elf_is_not_a_pe_subtype(self):
        """The PE contract has no ELF discriminator, so claiming it is a lie."""
        with pytest.raises(ValueError, match="elf"):
            parse_supported_subtypes(["elf"])


# ---------------------------------------------------------------------------
# The refusal decision
# ---------------------------------------------------------------------------


class TestRequireSupportedSubtype:
    def test_a_covered_subtype_is_allowed(self):
        detection = detect_pe_subtype(_features(clr=72.0))
        require_supported_subtype(
            (PESubtype.DOTNET,), detection, model_label="m v1"
        )

    def test_an_uncovered_subtype_is_refused(self):
        detection = detect_pe_subtype(_features(machine=34404.0))
        with pytest.raises(SubtypeRoutingError) as exc:
            require_supported_subtype(
                (PESubtype.DOTNET,), detection, model_label="model m v1"
            )
        message = str(exc.value)
        assert "model m v1" in message
        assert "win64" in message

    def test_an_empty_declaration_refuses_rather_than_permitting(self):
        """Undeclared means "supports nothing", not "supports everything".

        This is the single most important line in the routing layer. A .NET-only
        model with no declaration is exactly the case that would otherwise answer
        for Win64, and defaulting an empty tuple to "allow" is how that happens.
        """
        detection = detect_pe_subtype(_features(machine=34404.0))
        with pytest.raises(SubtypeRoutingError):
            require_supported_subtype((), detection, model_label="m v1")

    def test_unknown_must_be_declared_explicitly_too(self):
        """An undeterminable subtype is not a free pass either.

        Declaring ``unknown`` is a claim that the model was evaluated on inputs
        it could not classify. A model evaluated only on .NET and Win64 has no
        such evidence, so it must not answer for an unclassifiable upload.
        """
        detection = detect_pe_subtype(_features(machine=999.0))
        with pytest.raises(SubtypeRoutingError):
            require_supported_subtype(
                (PESubtype.DOTNET, PESubtype.WIN64), detection, model_label="m v1"
            )
        require_supported_subtype(
            (PESubtype.DOTNET, PESubtype.WIN64, PESubtype.UNKNOWN),
            detection,
            model_label="m v1",
        )

    def test_the_refusal_names_both_the_seen_and_the_covered_subtypes(self):
        """An operator reading a log should learn what to do next.

        The message is the only thing they get: they cannot see the vector. So it
        has to say what was detected, what the model covers, and that the answer
        is "do not classify this" rather than a low score.
        """
        detection = detect_pe_subtype(_features(machine=34404.0))
        with pytest.raises(SubtypeRoutingError) as exc:
            require_supported_subtype(
                (PESubtype.DOTNET,), detection, model_label="model m v1"
            )
        message = str(exc.value).lower()
        assert "win64" in message
        assert "dotnet" in message
        assert "inconclusive" in message or "unsupported" in message


class TestCapabilityProvenance:
    def test_provenance_names_the_extractor_it_relies_on(self):
        """The ``dd_*`` offset is an assumption about thrember's output shape.

        If that shape ever changes, the CLR discriminator silently becomes
        ``DELAY_IMPORT`` and every .NET sample is filed as Win64. The provenance
        block is what makes that checkable from the outside, so it has to name
        the feature rather than describe it.
        """
        provenance = subtype_capability_provenance((PESubtype.DOTNET,))
        assert provenance["clr_header_feature"] == "dd_15_size"

    def test_provenance_records_the_covered_subtypes_and_the_policy(self):
        """A reader must be able to tell coverage from routing policy.

        "Which subtypes were evaluated" and "what happens to an unevaluated one"
        are different facts, and conflating them is how a model ends up looking
        safer than it is.
        """
        provenance = subtype_capability_provenance(
            (PESubtype.DOTNET, PESubtype.WIN64),
            dataset_subtypes=("dotnet", "win64"),
        )
        assert set(provenance["supported_pe_subtypes"]) == {"dotnet", "win64"}
        assert provenance["routing_policy"]
        assert provenance["detector"]


# ---------------------------------------------------------------------------
# Enum encoding: canonical, deterministic, and collision-free by construction
# ---------------------------------------------------------------------------


class TestEnumEncoding:
    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("IMAGE_FILE_MACHINE_I386", 0x014C),
            ("IMAGE_FILE_MACHINE_AMD64", 0x8664),
            ("IMAGE_FILE_MACHINE_ARM64", 0xAA64),
            ("IMAGE_FILE_MACHINE_ARM", 0x01C0),
        ],
    )
    def test_machine_codes_match_the_pe_specification(self, name: str, expected: int):
        assert machine_code(name) == float(expected)

    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("IMAGE_SUBSYSTEM_NATIVE", 1),
            ("IMAGE_SUBSYSTEM_WINDOWS_GUI", 2),
            ("IMAGE_SUBSYSTEM_WINDOWS_CUI", 3),
            ("IMAGE_SUBSYSTEM_EFI_APPLICATION", 10),
        ],
    )
    def test_subsystem_codes_match_the_pe_specification(self, name: str, expected: int):
        assert subsystem_code(name) == float(expected)

    def test_every_canonical_code_is_outside_the_reserved_band(self):
        """The band is safe only if the real codes are below it."""
        assert max(MACHINE_CODES.values()) < RESERVED_BAND_START
        assert max(SUBSYSTEM_CODES.values()) < RESERVED_BAND_START

    def test_an_unknown_name_lands_in_the_reserved_band(self):
        code = unknown_enum_code("IMAGE_FILE_MACHINE_SOMETHING_NEW")
        assert RESERVED_BAND_START <= code < RESERVED_BAND_END

    def test_unknown_names_are_deterministic(self):
        assert unknown_enum_code("X") == unknown_enum_code("X")

    def test_distinct_unknown_names_do_not_collide_in_practice(self):
        """Collisions are possible, bounded, and rare -- not impossible.

        The reserved band has ``RESERVED_BAND_END - RESERVED_BAND_START`` = 65536
        slots, so the birthday bound puts the expected number of collisions for
        *n* distinct unknown names at ``n^2 / (2 * 65536)``. At n = 2000 that is
        about 30. Asserting zero would be asserting the hash never collides; the
        honest claim is that it collides at a rate a tree split will not notice,
        and this pins that claim to the real bound rather than to a hope.
        """
        band = RESERVED_BAND_END - RESERVED_BAND_START
        assert band == 65536
        names = [f"IMAGE_FILE_MACHINE_UNKNOWN_{i}" for i in range(2000)]
        codes = [unknown_enum_code(n) for n in names]
        distinct = len(set(codes))
        collisions = len(names) - distinct
        expected = len(names) ** 2 / (2 * band)
        assert collisions <= 4 * expected, (
            f"{collisions} collisions, expected about {expected:.0f} for "
            f"{len(names)} names in a {band}-slot band"
        )
        # And in absolute terms: a collision merges two machine names into one
        # column value for ~3 of 2000 rows. Even if both were seen in one corpus
        # it would be a handful of rows out of millions.
        assert collisions / len(names) < 0.05

    def test_a_collision_would_still_be_deterministic(self):
        """Whatever the collision rate, it must not vary between runs."""
        names = [f"X_{i}" for i in range(500)]
        first = [unknown_enum_code(n) for n in names]
        second = [unknown_enum_code(n) for n in reversed(names)]
        assert first == second[::-1]

    def test_none_and_the_string_none_do_not_collide(self):
        """``repr`` rather than ``str``, so ``None`` and ``"None"`` differ.

        ``str(None)`` and ``"None"`` are the same string, so a digest over ``str``
        would map two different records to one column value. The corpus contains
        real ``null`` fields, so this is not hypothetical.
        """
        assert unknown_enum_code(None) != unknown_enum_code("None")

    def test_the_encoding_round_trips(self):
        """Every canonical code decodes back to the name that produced it.

        ``machine`` and ``subsystem`` share one decoder and their name spaces are
        disjoint -- checked below -- so decoding is not ambiguous.
        """
        assert decode_pe_enum(machine_code("IMAGE_FILE_MACHINE_AMD64")) == (
            "IMAGE_FILE_MACHINE_AMD64"
        )
        assert decode_pe_enum(subsystem_code("IMAGE_SUBSYSTEM_WINDOWS_CUI")) == (
            "IMAGE_SUBSYSTEM_WINDOWS_CUI"
        )

    def test_the_two_name_spaces_are_disjoint(self):
        """Required for the shared decoder to be meaningful at all."""
        assert not set(MACHINE_CODES) & set(SUBSYSTEM_CODES)

    def test_the_two_code_spaces_share_only_the_zero_sentinel(self):
        """``machine`` and ``subsystem`` share one decoder, so codes must not clash.

        Machine codes are >= 256 and subsystem codes are < 32, so the only overlap
        is the ``UNKNOWN = 0`` sentinel both tables use. ``decode_pe_enum(0.0)``
        therefore reports a machine, but both spellings mean "not recognised", so
        the distinction cannot mislead a reader of an explanation.
        """
        overlap = set(MACHINE_CODES.values()) & set(SUBSYSTEM_CODES.values())
        assert overlap == {0}, (
            f"machine and subsystem codes now overlap on more than the zero "
            f"sentinel: {sorted(overlap)}"
        )
        assert decode_pe_enum(0.0) == "IMAGE_FILE_MACHINE_UNKNOWN"
        machine_real = [c for c in MACHINE_CODES.values() if c != 0]
        assert min(machine_real) > max(SUBSYSTEM_CODES.values()), (
            "PE machine codes (>= 0x14C) and subsystem codes (<= 0x10) are "
            "separated by a wide margin; if that stops being true the single "
            "shared decoder becomes ambiguous"
        )

    def test_every_non_sentinel_code_decodes_to_exactly_one_name(self):
        """The property the single shared decoder relies on."""
        all_codes = {**MACHINE_CODES, **SUBSYSTEM_CODES}
        ambiguous = [
            code
            for code in set(all_codes.values())
            if code != 0
            and sum(1 for c in (MACHINE_CODES, SUBSYSTEM_CODES) if code in c.values())
            > 1
        ]
        assert not ambiguous

    def test_an_unknown_code_is_not_recoverable_and_says_so(self):
        """The digest is one-way; the decoder must not invent a name.

        Returning a plausible-looking name for an unknown code would make the
        decode path untestable against the original records.
        """
        assert decode_pe_enum(unknown_enum_code("NEW_THING")) is None


# ---------------------------------------------------------------------------
# Registry: a PE model must declare what it covers
# ---------------------------------------------------------------------------


def _registry(tmp_path: Path, *, production: bool = False):
    from malguard.ml.registry.model_registry import ModelRegistry

    return ModelRegistry(tmp_path, production=production)


def _fitted(names: list[str] | tuple[str, ...], seed: int = 7):
    """A trivially-fitted model over a contract's real feature names.

    The names are not decoration: :class:`~malguard.ml.engine.MLEngine` checks a
    model's ``feature_names`` against the registered schema before it will score
    anything, so a model fitted on four made-up names is refused at the schema
    gate and never reaches the subtype gate at all. These tests need a model
    that gets *past* the contract check so the routing decision is what is under
    test.
    """
    from malguard.ml.training.experiment import build_model

    n = len(names)
    rng = np.random.default_rng(seed)
    X = rng.normal(size=(60, n))
    y = (X[:, 0] > 0).astype(int)
    model = build_model("logistic_regression", {"max_iter": 50}, seed=seed)
    model.fit(X, y)
    return model


def _pe_model():
    return _fitted(FEATURE_NAMES)


def _register_pe(registry, *, subtypes, name: str = "pe_m"):
    return registry.register(
        _pe_model(),
        name=name,
        version="1",
        model_type="logistic_regression",
        target_analyzer="pe",
        feature_names=list(FEATURE_NAMES),
        supported_pe_subtypes=subtypes,
        require_full_provenance=False,
    )


class TestRegistryCapabilityDeclaration:
    def test_a_pe_model_without_a_declaration_is_refused(self, tmp_path: Path):
        from malguard.ml.registry.model_registry import ModelRegistrationError

        with pytest.raises(ModelRegistrationError) as exc:
            _registry(tmp_path).register(
                _pe_model(),
                name="m",
                version="1",
                model_type="logistic_regression",
                target_analyzer="pe",
                feature_names=list(FEATURE_NAMES),
                require_full_provenance=False,
            )
        message = str(exc.value)
        assert "supported_pe_subtypes" in message
        assert "Win64" in message

    def test_a_declaration_is_written_to_the_sidecar(self, tmp_path: Path):
        registry = _registry(tmp_path)
        record = _register_pe(registry, subtypes=("dotnet", "win64"))
        sidecar = json.loads(
            (tmp_path / f"{record.name}_v{record.version}.json").read_text(
                encoding="utf-8"
            )
        )
        assert sidecar["supported_pe_subtypes"] == ["dotnet", "win64"]

    def test_the_declaration_survives_a_save_and_load_round_trip(self, tmp_path: Path):
        """A sidecar field that is not read back is not a declaration.

        This is the round trip that decides whether routing knows what the model
        covers. Reading it as absent -- rather than as permissive -- is what
        makes a legacy PE model refuse instead of guess.
        """
        _register_pe(_registry(tmp_path), subtypes=("dotnet",))
        reloaded = _registry(tmp_path).load("pe_m", "1")
        assert reloaded is not None
        assert reloaded.supported_pe_subtypes == ("dotnet",)
        assert reloaded.declares_pe_capability

    def test_a_sidecar_without_the_field_reads_as_undeclared(self, tmp_path: Path):
        """A pre-Sprint-2 PE model must refuse, not default to permissive."""
        import hashlib

        import joblib

        model = _pe_model()
        joblib.dump(model, tmp_path / "legacy_v1.joblib")
        artifact_digest = hashlib.sha256((tmp_path / "legacy_v1.joblib").read_bytes()).hexdigest()
        (tmp_path / "legacy_v1.json").write_text(
            json.dumps(
                {
                    "name": "legacy",
                    "version": "1",
                    "model_type": "logistic_regression",
                    "target_analyzer": "pe",
                    "feature_names": list(FEATURE_NAMES),
                    "provenance": {"artifact_sha256": artifact_digest},
                }
            ),
            encoding="utf-8",
        )
        record = _registry(tmp_path).load("legacy", "1")
        assert record is not None
        assert record.supported_pe_subtypes == ()
        assert not record.declares_pe_capability

    def test_a_non_pe_model_is_not_required_to_declare(self, tmp_path: Path):
        """The three shipped models are universal-contract, not PE.

        Requiring a PE subtype declaration from them would break the active
        production models for no safety gain -- they make no claim about PE
        subtypes at all.
        """
        record = _registry(tmp_path).register(
            _fitted(V100_FEATURE_NAMES),
            name="u",
            version="1",
            model_type="logistic_regression",
            target_analyzer="universal",
            feature_names=list(V100_FEATURE_NAMES),
            require_full_provenance=False,
        )
        assert record.supported_pe_subtypes == ()
        assert not record.declares_pe_capability

    def test_enum_members_are_accepted_as_a_declaration(self, tmp_path: Path):
        """A declaration built from detections must register.

        ``PESubtype.DOTNET`` is what the routing layer speaks, so requiring a
        caller to hand-convert before registering would invite the bug this
        parsing step exists to catch.
        """
        record = _register_pe(
            _registry(tmp_path), subtypes=(PESubtype.DOTNET, PESubtype.WIN64)
        )
        assert record.supported_pe_subtypes == ("dotnet", "win64")

    def test_an_unparseable_declaration_is_refused_before_any_write(self, tmp_path: Path):
        from malguard.ml.registry.model_registry import ModelRegistrationError

        with pytest.raises(ModelRegistrationError):
            _register_pe(
                _registry(tmp_path), subtypes=("dotnet", "mainframes")
            )
        assert not (tmp_path / "pe_m_v1.joblib").exists()
        assert not (tmp_path / "pe_m_v1.json").exists()


# ---------------------------------------------------------------------------
# The engine gate
# ---------------------------------------------------------------------------


def _vector(**overrides: float) -> dict[str, float]:
    """A complete, contract-valid PE vector with two signals overridden."""
    base = {name: 0.0 for name in FEATURE_NAMES}
    base.update(overrides)
    return base


class TestEngineSubtypeGate:
    def _engine(self, tmp_path: Path, subtypes: tuple[str, ...]):
        from malguard.ml.engine import MLEngine

        registry = _registry(tmp_path)
        _register_pe(registry, subtypes=subtypes)
        return MLEngine(registry=registry)

    def test_a_covered_subtype_is_scored(self, tmp_path: Path):
        engine = self._engine(tmp_path, ("dotnet", "win64"))
        result = engine.predict(
            _vector(machine=34404.0, dd_15_size=0.0),
            model_name="pe_m",
            model_version="1",
        )
        assert result.prediction in (0, 1)

    def test_an_uncovered_subtype_is_refused_with_no_prediction(self, tmp_path: Path):
        engine = self._engine(tmp_path, ("dotnet",))
        with pytest.raises(SubtypeRoutingError) as exc:
            engine.predict(
                _vector(machine=34404.0, dd_15_size=0.0),
                model_name="pe_m",
                model_version="1",
            )
        assert "win64" in str(exc.value)

    def test_a_dotnet_image_is_scored_by_a_dotnet_only_model(self, tmp_path: Path):
        """The intended path, stated end to end.

        AnyCPU .NET and native Win64 are both AMD64, so this only works because
        the CLR header is checked first. If that order ever regressed, this test
        would fail as a routing refusal rather than as a wrong label -- which is
        the failure mode the ordering was chosen to avoid.
        """
        engine = self._engine(tmp_path, ("dotnet",))
        result = engine.predict(
            _vector(machine=34404.0, dd_15_size=72.0),
            model_name="pe_m",
            model_version="1",
        )
        assert result.prediction in (0, 1)

    def test_a_non_pe_model_is_never_gated(self, tmp_path: Path):
        """A universal-contract model has no subtypes and must not be asked."""
        from malguard.ml.engine import MLEngine

        registry = _registry(tmp_path)
        registry.register(
            _fitted(V100_FEATURE_NAMES),
            name="u",
            version="1",
            model_type="logistic_regression",
            target_analyzer="universal",
            feature_names=list(V100_FEATURE_NAMES),
            require_full_provenance=False,
        )
        engine = MLEngine(registry=registry)
        result = engine.predict(
            {name: 0.0 for name in V100_FEATURE_NAMES},
            model_name="u",
            model_version="1",
        )
        assert result.prediction in (0, 1)

    def test_a_pe_model_with_no_declaration_refuses_everything(self, tmp_path: Path):
        """The floor case: an unmeasured PE model must answer nothing."""
        import hashlib

        import joblib

        from malguard.ml.engine import MLEngine

        artifact = _pe_model()
        joblib.dump(artifact, tmp_path / "undeclared_v1.joblib")
        artifact_bytes = (tmp_path / "undeclared_v1.joblib").read_bytes()
        artifact_digest = hashlib.sha256(artifact_bytes).hexdigest()
        (tmp_path / "undeclared_v1.json").write_text(
            json.dumps(
                {
                    "name": "undeclared",
                    "version": "1",
                    "model_type": "logistic_regression",
                    "target_analyzer": "pe",
                    "feature_names": list(FEATURE_NAMES),
                    "provenance": {"artifact_sha256": artifact_digest},
                }
            ),
            encoding="utf-8",
        )
        engine = MLEngine(registry=_registry(tmp_path))
        with pytest.raises(SubtypeRoutingError):
            engine.predict(
                _vector(machine=34404.0, dd_15_size=72.0),
                model_name="undeclared",
                model_version="1",
            )

    def test_the_gate_runs_after_schema_validation(self, tmp_path: Path):
        """A malformed input reports the schema error it always reported.

        Reordering these two would change an existing error contract for callers
        that catch ``FeatureSchemaMismatch``, and would reclassify a missing-key
        bug as a routing problem, which sends the reader looking in the wrong
        place.
        """
        from malguard.ml.schema import FeatureSchemaMismatch

        engine = self._engine(tmp_path, ("dotnet",))
        with pytest.raises(FeatureSchemaMismatch):
            engine.predict({}, model_name="pe_m", model_version="1")

    def test_the_gate_can_be_turned_off_explicitly(self, tmp_path: Path):
        """Escape hatch, off by default and never the default path.

        An operator reproducing an old behaviour needs to be able to; the
        guarantee that no such call site exists in the request path is what
        keeps the escape hatch from becoming the rule.
        """
        engine = self._engine(tmp_path, ("dotnet",))
        features = _vector(machine=34404.0, dd_15_size=0.0)
        with pytest.raises(SubtypeRoutingError):
            engine.predict(features, model_name="pe_m", model_version="1")
        result = engine.predict(
            features,
            model_name="pe_m",
            model_version="1",
            enforce_pe_subtypes=False,
        )
        assert result.prediction in (0, 1)


class TestProductionContractIsExempt:
    """The shipped contract must keep behaving exactly as it did.

    This is the test that would catch a gate applied too broadly.

    Worth being precise about what the exemption is: the universal contract
    **does** carry ``machine`` and ``dd_15_size``, so subtype detection on one of
    its vectors returns a real answer. The gate is skipped because the model's
    ``target_analyzer`` is not ``pe`` -- not because the signals are missing. So
    the exemption is a decision about the *model's declared contract*, and it is
    the right one: the three shipped models were fitted and evaluated against a
    broad PE population under v1.0.0 and never claimed per-subtype coverage.
    Refusing them would break the active production models to no safety gain.
    """

    def test_the_shipped_contract_makes_no_pe_subtype_claim(self):
        from malguard.ml.universal_schema import UNIVERSAL_SCHEMA

        assert UNIVERSAL_SCHEMA.label != "pe"
        assert UNIVERSAL_SCHEMA.schema_version == "1.0.0"
        assert len(UNIVERSAL_SCHEMA.feature_names) == 231

    def test_the_shipped_contract_carries_the_detection_signals_anyway(self):
        """Stated so the exemption above cannot be mistaken for a technicality.

        If a future refactor removed these from the universal contract, the gate
        would start returning UNKNOWN for universal vectors -- which would be a
        *different* exemption for the *wrong* reason, and this test would notice.
        """
        assert "machine" in V100_FEATURE_NAMES
        assert "dd_15_size" in V100_FEATURE_NAMES

    def test_a_universal_model_is_scored_even_when_detection_says_win64(self, tmp_path: Path):
        """The concrete exemption, at the level where it actually applies.

        The vector below is a native AMD64 image with no CLR header: detection
        says ``win64``. A universal-contract model must still score it, because
        that model was evaluated across PE subtypes without declaring any of
        them, and a gate here would refuse every PE upload on the shipped model.
        """
        from malguard.ml.engine import MLEngine

        detection = detect_pe_subtype({"machine": 34404.0, "dd_15_size": 0.0})
        assert detection.subtype is PESubtype.WIN64

        registry = _registry(tmp_path)
        registry.register(
            _fitted(V100_FEATURE_NAMES),
            name="universal_pe_model",
            version="1",
            model_type="logistic_regression",
            target_analyzer="universal",
            feature_names=list(V100_FEATURE_NAMES),
            require_full_provenance=False,
        )
        engine = MLEngine(registry=registry)
        features = {name: 0.0 for name in V100_FEATURE_NAMES}
        features["machine"] = 34404.0
        features["dd_15_size"] = 0.0
        result = engine.predict(
            features, model_name="universal_pe_model", model_version="1"
        )
        assert result.prediction in (0, 1)
