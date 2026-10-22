from __future__ import annotations

import logging
from pathlib import Path

from malguard.common.types import ValidationResult
from malguard.core.file_type_detector import file_type_detector

logger = logging.getLogger(__name__)


def validate_pe(file_path: Path) -> ValidationResult:
    result = file_type_detector.detect(file_path)
    if not result.valid:
        return result

    try:
        import lief
        binary = lief.parse(str(file_path))
        if binary is None:
            return ValidationResult(
                valid=False,
                file_type="pe",
                mime_type=result.mime_type,
                extensions=result.extensions,
                error="LIEF could not parse PE file",
            )
    except ImportError:
        # M13 WS-D: a missing parser is analyzer *unavailability*, not valid
        # input. The signature-only verdict stands (it is the detector's own
        # claim), but it must not silently masquerade as a successful deep
        # parse -- say so, instead of swallowing the dependency error.
        logger.warning(
            "PE deep validation skipped: LIEF unavailable; %s was checked by "
            "signature only",
            file_path.name,
        )
    except Exception as e:
        return ValidationResult(
            valid=False,
            file_type="pe",
            mime_type=result.mime_type,
            extensions=result.extensions,
            error=f"PE validation error: {e}",
        )

    return result
