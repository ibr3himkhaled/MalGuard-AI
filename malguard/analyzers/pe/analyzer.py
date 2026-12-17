from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from malguard.analyzers.base import BaseAnalyzer
from malguard.analyzers.pe.context import PEExtractionContext
from malguard.analyzers.pe.features import extract_pe_features
from malguard.analyzers.pe.raw_record import (
    PEFeatureExtractionError,
    extract_pe_contract_features,
)
from malguard.analyzers.pe.validator import validate_pe
from malguard.common.constants import PE_EXTENSIONS
from malguard.common.types import FeatureVector, ValidationResult
from malguard.ml.dotnet_hybrid_schema import META_FEATURE_NAMES as DOTNET_META_FEATURE_NAMES
from malguard.ml.dotnet_metadata_features import extract_features as extract_dotnet_metadata
from malguard.ml.ember_pe_features import extract_ember_pe_features
from malguard.ml.pe_features import vectorize_pe_record
from malguard.ml.pe_schema import FEATURE_NAMES as PE_FEATURE_NAMES
from malguard.ml.pe_subtypes import PESubtype, detect_pe_subtype
from malguard.ml.universal_features import (
    extract_raw_features,
    extract_universal_features,
    extract_universal_features_from_path,
)
from malguard.security.limits import get_max_size_for_analyzer

logger = logging.getLogger(__name__)


def _resolve_layer_provenance(
    defaults: set[str] | None,
    contract_defaults: set[str] | None,
    measured_names: set[str],
) -> None:
    """Drop default markers for names a later layer actually measured.

    Analyzers report defaults per layer; the merge then overrides earlier
    values with later ones. A name whose final value came from a measured
    layer is not a policy fill, even when a lower layer could not derive it --
    keeping the stale marker made complete model inputs look partial.
    """
    if defaults is not None:
        defaults.difference_update(measured_names)
    if contract_defaults is not None:
        contract_defaults.difference_update(measured_names)


class PEAnalyzer(BaseAnalyzer):
    file_type = "pe"
    supported_extensions = PE_EXTENSIONS
    max_file_size = get_max_size_for_analyzer("pe")

    def validate(self, file_path: Path) -> ValidationResult:
        return validate_pe(file_path)

    def extract_features(
        self,
        file_path: Path,
        *,
        defaults_out: set[str] | None = None,
        contract_defaults_out: set[str] | None = None,
        context: PEExtractionContext | None = None,
        evidence_out: dict[str, Any] | None = None,
    ) -> FeatureVector:
        """Static PE features, the EMBER2024 features, and the PE 1.2.0 contract.

        Four layers, in descending precedence, and the order matters:

        1. ``extract_universal_features_from_path`` -- the 231-feature contract the
           shipped production models were fitted against. Unchanged, and still
           first in precedence for any name the PE contract does not also carry.
        2. :func:`extract_pe_contract_features` -- the 373-name PE contract
           (``4e90a866324b0758``), which is the contract the Win32 candidate was
           trained against. It **overwrites** the universal values for the 231
           names it shares, because those columns must come from the extractor
           the model was fitted with; keeping the universal extractor's value for
           a name both contracts define would hand the model a column whose
           meaning it was never fitted on, and the schema check cannot catch it
           because the name matches.
        3. ``extract_pe_features`` -- static analyzer indicators (``suspicious_
           api_count`` and friends). Lowest precedence: they are inputs to the
           risk engine, not to any model, so a name collision with a model column
           must never silently retarget it.
        4. ``extract_ember_pe_features`` -- the 2,568-dimension EMBER2024 PE
           Feature Version 3 vector. **Only added for confirmed WIN64 subtype.**
           This layer is separate from the Win32 PE contract because the feature
           sets are completely different (different extractors, different schemas).

        When the PE contract cannot be derived the analyzer returns what it has
        rather than failing the whole analysis. That is not a silent partial
        vector: the absent columns are exactly the ones the PE contract owns, and
        the ML layer's routing step sees the vector without them and refuses
        rather than zero-filling a model input.

        M17 shared context: the input file is read exactly once at the top of
        this method (unless reading it fails, in which case every layer falls
        back to its own original read-and-classify behaviour), and the same
        ``bytes`` snapshot is handed to all three layers. The snapshot cannot
        observe a file changing between layers; every layer still parses with
        its own library, and the "cannot derive" fallbacks are unchanged.

        M18: ``context`` (optional) lets the caller hand in an already-built
        shared context -- the worker creates one per analysis and passes the
        identical snapshot to the structural-validation stage, so validation
        and extraction are provably about the same bytes. When it is None
        (every historical caller) this method builds its own context exactly
        as in M17.
        """
        if context is None:
            try:
                context = PEExtractionContext.from_file(file_path)
            except OSError:
                context = None  # each layer keeps its historical failure behaviour

        # Layer 2: PE contract features (373 features) -- extracted FIRST for subtype detection
        # This provides the 'machine' and 'dd_15_size' features needed for WIN64 detection.
        pe_contract_features: dict[str, float] = {}
        ember_pe_features: dict[str, float] = {}
        zero_filled: list[str] = []
        if not file_path.is_file():
            # A missing input has no PE contract to parse. The legacy static
            # layer supplies its documented zero/default indicators, while
            # universal features report their own unavailable defaults. Do
            # not reopen a path that the shared context already failed to read.
            logger.info(
                "PE contract features unavailable for %s: input file is missing",
                file_path.name,
            )
            pe_contract_features = {}
        else:
            try:
                row, zero_filled, _raw = extract_pe_contract_features(
                    file_path,
                    PE_FEATURE_NAMES,
                    context=context,
                )
                pe_contract_features = dict(zip(PE_FEATURE_NAMES, row))
                if contract_defaults_out is not None:
                    contract_defaults_out.update(zero_filled)
                # Display-only signature evidence (M29), handed to the caller as a
                # side channel: the model vector is unchanged.
                if evidence_out is not None and isinstance(_raw, dict):
                    authenticode = _raw.get("authenticode")
                    evidence_out["authenticode"] = authenticode
                    indicators = evidence_out.setdefault("pe_indicators", {})
                    if isinstance(indicators, dict):
                        # Entropy/API wording needs the measured context, so the
                        # same records travel in the PE evidence sidecar. Both
                        # copies are display/evidence only.
                        if isinstance(authenticode, dict):
                            indicators["authenticode"] = authenticode
                        section = _raw.get("section")
                        if isinstance(section, dict):
                            indicators["pe_layout"] = section
            except PEFeatureExtractionError as exc:
                logger.info(
                    "PE contract features unavailable for %s: %s", file_path.name, exc
                )
                # PE contract features unavailable -- cannot determine subtype,
                # so Win64 EMBER features are not extracted.
                pe_contract_features = {}

        # Subtype detection using PE contract features (machine + dd_15_size)
        if pe_contract_features:
            detection = detect_pe_subtype(pe_contract_features)
        else:
            # Cannot determine subtype without PE contract features
            detection = None

        # Layer 4: Win64 EMBER2024 PE Feature Version 3 (2,568 features)
        # ONLY extracted for confirmed WIN64 subtype.
        if detection is not None and detection.subtype is PESubtype.WIN64:
            raw_bytes = context.data if context is not None else None
            if raw_bytes is None:
                try:
                    raw_bytes = file_path.read_bytes()
                except OSError:
                    raw_bytes = None
            if raw_bytes:
                try:
                    ember_pe_features = extract_ember_pe_features(
                        raw_bytes, context=context
                    )
                except ValueError:
                    # Not a PE buffer (no MZ signature) -- silently skip Win64 features
                    ember_pe_features = {}
                    logger.debug("Win64 EMBER PE features skipped: no MZ signature")
                except Exception as exc:  # noqa: BLE001
                    # Any other extraction failure is logged but does not fail analysis
                    ember_pe_features = {}
                    logger.warning(
                        "Win64 EMBER PE feature extraction failed for %s: %s",
                        file_path.name,
                        exc,
                    )
            else:
                ember_pe_features = {}
        else:
            ember_pe_features = {}

        # Layer 5: managed .NET hybrid features (Candidate C2 contract,
        # 373 PE + 96 dotnet_metadata_v1) -- DOTNET subtype only.
        #
        # Values come from the *training* extraction path (the exact modules the
        # frozen Candidate C2 artifact and its external evaluation used), not
        # from the local PE-contract reimplementation above, so the inference
        # vector is bit-identical to the one the model was validated against.
        #
        # Fail-closed rules (mirroring the validated evaluation contract):
        #  - the PE block is only emitted when the raw thrember extractor
        #    actually produced a record; an empty record withholds the whole
        #    hybrid vector so a zero-filled guess can never become a benign
        #    prediction;
        #  - the metadata block is only emitted when CLR parsing succeeded
        #    (diag.ok); unparseable CLR metadata leaves those keys absent so
        #    the ML schema check refuses the vector (abstention) rather than
        #    scoring fabricated zeros.
        dotnet_hybrid_features: dict[str, float] = {}
        #: Names the .NET training-path block actually derived. A name that
        #: block could not derive stays default-origin; an absent name is not
        #: turned into a measurement just because the block runs for .NET.
        dotnet_measured: set[str] = set()
        if detection is not None and detection.subtype is PESubtype.DOTNET:
            raw_bytes = context.data if context is not None else None
            if raw_bytes is None:
                try:
                    raw_bytes = file_path.read_bytes()
                except OSError:
                    raw_bytes = None
            if raw_bytes:
                # The extractor stack prints library diagnostics on stdout;
                # capture them so analyzer output stays clean, exactly like
                # the validated external-evaluation harness did.
                import io
                from contextlib import redirect_stderr, redirect_stdout

                sink = io.StringIO()
                with redirect_stdout(sink), redirect_stderr(io.StringIO()):
                    raw = extract_raw_features(raw_bytes)
                    if raw:
                        row, pe_missing = vectorize_pe_record(raw, PE_FEATURE_NAMES)
                        dotnet_hybrid_features.update(dict(zip(PE_FEATURE_NAMES, row)))
                        dotnet_measured.update(set(PE_FEATURE_NAMES) - set(pe_missing))
                        meta_vec, meta_diag = extract_dotnet_metadata(raw_bytes)
                        if meta_diag.get("ok"):
                            dotnet_hybrid_features.update(
                                {
                                    name: float(value)
                                    for name, value in zip(
                                        DOTNET_META_FEATURE_NAMES, meta_vec
                                    )
                                }
                            )
                            dotnet_measured.update(DOTNET_META_FEATURE_NAMES)
                        else:
                            logger.info(
                                "Managed .NET metadata extraction failed for %s "
                                "(%s): withholding the hybrid vector for ML "
                                "abstention, static analysis continues",
                                file_path.name,
                                meta_diag.get("error"),
                            )
                    else:
                        logger.info(
                            "Raw PE feature extraction failed for managed .NET "
                            "file %s: withholding the hybrid vector for ML "
                            "abstention, static analysis continues",
                            file_path.name,
                        )

        # Layer 1: Universal features (231 features)
        universal_features: FeatureVector = (
            extract_universal_features(
                context.data, defaults_out=defaults_out, context=context
            )
            if context is not None
            else extract_universal_features_from_path(
                file_path, defaults_out=defaults_out
            )
        )

        # Layer 3: Static analyzer indicators (30 features)
        static_features = extract_pe_features(
            file_path, context=context, evidence_out=evidence_out
        )

        # Merge all layers in precedence order (highest first):
        # 1. Win64 EMBER features (highest precedence for WIN64)
        # 2. PE contract features (overwrites universal for shared names)
        # 3. Universal features
        # 4. Static analyzer indicators (lowest precedence)
        features: FeatureVector = {}
        features.update(universal_features)
        features.update(pe_contract_features)
        features.update(static_features)
        features.update(ember_pe_features)  # Win64 features last = highest precedence
        features.update(dotnet_hybrid_features)  # DOTNET training-path values, highest precedence

        # The merge decides origin: a stale default from a lower layer whose
        # name a later layer measured is not a policy fill.
        measured_names = (
            (set(pe_contract_features) - set(zero_filled))
            | set(static_features)
            | set(ember_pe_features)
            | dotnet_measured
        )
        _resolve_layer_provenance(defaults_out, contract_defaults_out, measured_names)

        return features
