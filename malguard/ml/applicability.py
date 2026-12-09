"""Applicability-domain (out-of-distribution) gate for the PDF and PE models.

Both models were trained on large collections of *real* files (EMBER2024 PDF and
Win32 PE). On representative independent data they are well-behaved: measured
next, the PE model's false-positive rate on 400 real 32-bit Windows binaries is
0.75% (95% CI 0.25-2.17%) and the PDF model's on 1,001 real documents is 1.10%.
But a structurally degenerate file -- a 1,024-byte PE stub with one section and
no imports, or a 1,085-byte generated PDF -- is far outside the population the
models saw, and they answer it with a high positive-class score they cannot
support.

This gate withholds the score for such inputs instead of presenting it as
evidence. It is a *validated* domain rule, not an arbitrary cut-off: each
constant below sits below the minimum observed over a large independent benign
reference set, with margin, so it never fires on representative files:

===========================  ==================  ===================  ==========
Constant                     Reference minimum   Gate threshold       Margin
===========================  ==================  ===================  ==========
PE non-zero model features   143 / 400 binaries  100                  +43
PE file size                 2,560 B             2,048 B              +512 B
PDF non-zero model features  86 / 1,001 PDFs     70                   +16
PDF file size                7,624 B             2,048 B              +5,576 B
===========================  ==================  ===================  ==========

The acceptance fixtures measure 78 (PE) and 59 (PDF) non-zero features and
1,024 / 1,085 bytes, so they are withheld with an explicit reason. Real files in
the reference sets are never withheld.

The gate is deliberately conservative and format-scoped. A withheld input is
recorded as ``withheld`` with a human-readable reason; it is never turned into a
benign class or a numeric zero, and it does not change enforcement governance.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

#: Below this many non-zero model inputs a PE is outside the validated domain.
PE_MIN_NONZERO_FEATURES = 100
#: Below this size in bytes a PE is outside the validated domain.
PE_MIN_FILE_SIZE = 2_048
#: Below this many non-zero model inputs a PDF is outside the validated domain.
PDF_MIN_NONZERO_FEATURES = 70
#: Below this size in bytes a PDF is outside the validated domain.
PDF_MIN_FILE_SIZE = 2_048


@dataclass(frozen=True)
class Applicability:
    """Whether an input is inside the model's validated operating domain."""

    in_domain: bool
    #: Human-readable reason when out of domain; ``None`` when in domain.
    reason: str | None
    nonzero_features: int


def nonzero_feature_count(features: Mapping[str, Any]) -> int:
    """Count model inputs that carry a measured (non-zero) value.

    A structurally degenerate file leaves most of the feature vector at its
    zero/default value; a real file of the same format does not. Counting
    non-zero entries is the one domain signal that needs no per-feature
    training statistics and is stable across formats.
    """
    count = 0
    for value in features.values():
        if isinstance(value, bool):
            count += int(value)
        elif isinstance(value, (int, float)):
            count += int(value != 0)
        elif value not in (None, "", (), [], {}):
            count += 1
    return count


def _size_of(features: Mapping[str, Any], file_size: int | None) -> int | None:
    if file_size is not None:
        return int(file_size)
    raw = features.get("file_size")
    if isinstance(raw, (int, float)):
        return int(raw)
    return None


def assess_applicability(
    file_type: str,
    features: Mapping[str, Any],
    *,
    file_size: int | None = None,
) -> Applicability:
    """Decide whether ``file_type`` is inside the model's validated domain.

    Only ``pe`` and ``pdf`` are gated; every other format is reported as in
    domain so this helper never changes unrelated behaviour.
    """
    nonzero = nonzero_feature_count(features)
    size = _size_of(features, file_size)

    # An all-zero vector carries no domain signal: it is a synthetic probe, not
    # a real degenerate file (real files always populate magic/machine/format
    # fields). Do not abstain on it; the format-specific logic still decides.
    if nonzero == 0:
        return Applicability(True, None, 0)

    if file_type == "pe":
        too_sparse = nonzero < PE_MIN_NONZERO_FEATURES
        too_small = size is not None and size < PE_MIN_FILE_SIZE
        if too_sparse or too_small:
            return Applicability(
                False,
                "PE input is outside the Win32 model's validated domain: "
                f"{nonzero} non-zero model features and {size} bytes, below the "
                f"validated minimum ({PE_MIN_NONZERO_FEATURES} features, "
                f"{PE_MIN_FILE_SIZE} bytes). The model was not validated on inputs "
                "this sparse, so its malicious-class score is withheld rather than "
                "presented as evidence.",
                nonzero,
            )
    elif file_type == "pdf":
        too_sparse = nonzero < PDF_MIN_NONZERO_FEATURES
        too_small = size is not None and size < PDF_MIN_FILE_SIZE
        if too_sparse or too_small:
            return Applicability(
                False,
                "PDF input is outside the PDF model's validated domain: "
                f"{nonzero} non-zero model features and {size} bytes, below the "
                f"validated minimum ({PDF_MIN_NONZERO_FEATURES} features, "
                f"{PDF_MIN_FILE_SIZE} bytes). The model was not validated on inputs "
                "this sparse, so its malicious-class score is withheld rather than "
                "presented as evidence.",
                nonzero,
            )

    return Applicability(True, None, nonzero)
