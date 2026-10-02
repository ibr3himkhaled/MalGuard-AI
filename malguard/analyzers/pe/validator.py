from __future__ import annotations

from pathlib import Path

from malguard.common.types import ValidationResult
from malguard.core.file_type_detector import file_type_detector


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
        pass
    except Exception as e:
        return ValidationResult(
            valid=False,
            file_type="pe",
            mime_type=result.mime_type,
            extensions=result.extensions,
            error=f"PE validation error: {e}",
        )

    return result
