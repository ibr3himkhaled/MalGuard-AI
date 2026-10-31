from __future__ import annotations

import logging
from pathlib import Path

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
from malguard.ml.ember_pe_features import extract_ember_pe_features
from malguard.ml.pe_schema import FEATURE_NAMES as PE_FEATURE_NAMES
from malguard.ml.universal_features import (
    extract_universal_features,
    extract_universal_features_from_path,
)
from malguard.security.limits import get_max_size_for_analyzer

logger = logging.getLogger(__name__)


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
           Feature Version 3 vector. Only added for PE files (MZ signature) so
           the Win64 candidate can be scored. This layer is separate from the
           Win32 PE contract because the feature sets are completely different
           (different extractors, different schemas).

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

        # Layer 4: Win64 EMBER2024 PE Feature Version 3 (2,568 features)
        # Extract FIRST, before any layer can fail, so even malformed PE files
        # with MZ signature get the Win64 feature vector.
        # This enables the win64_candidate v0.3.0 to be scored when routed.
        raw_bytes = None
        if context is not None:
            raw_bytes = context.data
        else:
            try:
                raw_bytes = file_path.read_bytes()
            except OSError:
                raw_bytes = None
        ember_pe_features: dict[str, float] = {}
        if raw_bytes:
            try:
                ember_pe_features = extract_ember_pe_features(raw_bytes)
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

        features: FeatureVector = {
            **ember_pe_features,
            **extract_pe_features(file_path, context=context),
            **(
                extract_universal_features(
                    context.data, defaults_out=defaults_out, context=context
                )
                if context is not None
                else extract_universal_features_from_path(
                    file_path, defaults_out=defaults_out
                )
            ),
        }
        try:
            row, zero_filled, _raw = extract_pe_contract_features(
                file_path,
                PE_FEATURE_NAMES,
                context=context,
            )
        except PEFeatureExtractionError as exc:
            logger.info(
                "PE contract features unavailable for %s: %s", file_path.name, exc
            )
            # Still include the Win64 features if they were extracted
            features.update(ember_pe_features)
            return features
        if contract_defaults_out is not None:
            contract_defaults_out.update(zero_filled)
        features.update(zip(PE_FEATURE_NAMES, row))

        return features
