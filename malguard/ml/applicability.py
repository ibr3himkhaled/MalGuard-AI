"""Applicability-domain (out-of-distribution) gate for the PDF and PE models.

Both models were trained on large collections of *real* files (EMBER2024 PDF and
Win32 PE). On representative independent data they are well-behaved: the real
benign PE false-positive rate is **1/400 = 0.25%** (95% Wilson CI 0.044%-1.40%)
on 400 real 32-bit Windows binaries, and the PDF model's is **11/1001 = 1.10%**
on 1,001 real documents. But a structurally degenerate file -- a 1,024-byte PE
stub with one section and no imports, or a 1,085-byte generated PDF -- is far
outside the population the models saw, and they answer it with a high
positive-class score they cannot support.

This gate withholds the score for such inputs instead of presenting it as
evidence.

Model-specific by construction
------------------------------
A rule is bound to a **model identity** and **subtype**; it is never applied to a
different model or subtype by inheritance. Only ``win32_candidate`` (Win32) and
``pdf_xgboost_unified_candidate`` have a rule, because only those were validated
against the reference sets above. A PE model with no registered rule is not
gated by another model's thresholds; the fact that no rule exists is logged.

Rule evaluation uses the **selected model's own input contract**
(``feature_names``): the non-zero count is taken over exactly the features the
model consumes, so unrelated analyzer metadata cannot inflate it. If the rule
cannot be evaluated (the file size is missing or unknown), the result is a
documented abstention -- never an assumed pass.

===========================  ==================  ===================  ==========
Constant                     Reference minimum   Gate threshold       Margin
===========================  ==================  ===================  ==========
PE non-zero model features   143 / 400 binaries  100                  +43
PE file size                 2,560 B             2,048 B              +512 B
PDF non-zero model features  86 / 1,001 PDFs     70                   +16
PDF file size                7,624 B             2,048 B              +5,576 B
===========================  ==================  ===================  ==========

A withheld input is recorded as ``withheld`` with a human-readable reason; it is
never turned into a benign class or a numeric zero, and it does not change
enforcement governance.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence


class OutOfDomainInput(RuntimeError):
    """Raised before inference when an input is outside a model's domain."""


@dataclass(frozen=True)
class DomainRule:
    """A validated applicability rule bound to one model identity."""

    model_name: str
    #: Versions this rule was validated for; ``None`` means any version.
    model_versions: tuple[str, ...] | None
    #: PE subtype this rule was validated for; ``None`` means not subtype-scoped.
    subtype: str | None
    min_nonzero_features: int
    min_file_size: int
    note: str = ""

    def matches(
        self, model_name: str | None, model_version: str | None, subtype: str | None
    ) -> bool:
        if not model_name or model_name != self.model_name:
            return False
        if self.model_versions is not None and (model_version or "") not in self.model_versions:
            return False
        if self.subtype is not None and (subtype or "") != self.subtype:
            return False
        return True


#: PE rules. Only the Win32 candidate was measured against a reference set.
PE_DOMAIN_RULES: tuple[DomainRule, ...] = (
    DomainRule(
        model_name="win32_candidate",
        model_versions=None,
        subtype="win32",
        min_nonzero_features=100,
        min_file_size=2_048,
        note="reference: 400 real 32-bit Windows binaries (SysWOW64)",
    ),
)

#: PDF rules.
PDF_DOMAIN_RULES: tuple[DomainRule, ...] = (
    DomainRule(
        model_name="pdf_xgboost_unified_candidate",
        model_versions=None,
        subtype=None,
        min_nonzero_features=70,
        min_file_size=2_048,
        note="reference: 1,001 real documents (NapierOne)",
    ),
)


@dataclass(frozen=True)
class Applicability:
    """Whether an input is inside the selected model's validated domain."""

    in_domain: bool
    reason: str | None
    nonzero_features: int
    #: False when no rule is registered for the model, so nothing was gated.
    rule_applied: bool


def nonzero_feature_count(
    features: Mapping[str, Any],
    feature_names: Sequence[str] | None = None,
) -> int:
    """Count model inputs that carry a measured (non-zero) value.

    When ``feature_names`` is given, only the selected model's own inputs are
    counted, so unrelated analyzer metadata cannot inflate the number. A model
    feature absent from the mapping is the zero-fill the vectoriser would apply,
    so it counts as zero.

    A structurally degenerate file leaves most of its contract features at zero;
    a real file of the same format does not. This is the one domain signal that
    needs no per-feature training statistics and is stable across formats.
    """
    if feature_names is None:
        values: Any = features.values()
    else:
        values = (features.get(name, 0) for name in feature_names)
    count = 0
    for value in values:
        if isinstance(value, bool):
            count += int(value)
        elif isinstance(value, (int, float)):
            count += int(value != 0)
        elif value not in (None, "", (), [], {}):
            count += 1
    return count


def _resolved_size(features: Mapping[str, Any], file_size: int | None) -> int | None:
    if file_size is not None:
        return int(file_size)
    raw = features.get("file_size")
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        return int(raw)
    return None


def assess_applicability(
    file_type: str,
    features: Mapping[str, Any],
    *,
    model_name: str | None = None,
    model_version: str | None = None,
    subtype: str | None = None,
    feature_names: Sequence[str] | None = None,
    file_size: int | None = None,
) -> Applicability:
    """Decide whether ``file_type`` is inside the selected model's domain.

    Only ``pe`` and ``pdf`` have rules. A model with no matching rule is **not**
    gated (``rule_applied=False``); the caller should log that fact rather than
    assume the input is validated. A matching rule that cannot be evaluated
    because the size is unknown returns ``in_domain=False`` with an abstention
    reason.
    """
    rules = PE_DOMAIN_RULES if file_type == "pe" else PDF_DOMAIN_RULES if file_type == "pdf" else ()
    if not rules:
        return Applicability(True, None, 0, rule_applied=False)

    rule = next(
        (r for r in rules if r.matches(model_name, model_version, subtype)),
        None,
    )
    nonzero = nonzero_feature_count(features, feature_names)
    if rule is None:
        # No validated rule for this model/subtype: do NOT inherit another
        # model's thresholds. The caller records that the gate did not apply.
        return Applicability(True, None, nonzero, rule_applied=False)

    size = _resolved_size(features, file_size)
    if size is None or size <= 0:
        return Applicability(
            False,
            f"{file_type.upper()} applicability cannot be established: the file "
            "size is unavailable, so the validated-domain rule for "
            f"{rule.model_name} cannot be evaluated. The model is not run and no "
            "score is produced.",
            nonzero,
            rule_applied=True,
        )

    too_sparse = nonzero < rule.min_nonzero_features
    too_small = size < rule.min_file_size
    if too_sparse or too_small:
        return Applicability(
            False,
            f"{file_type.upper()} input is outside {rule.model_name}'s validated "
            f"domain: {nonzero} non-zero model features and {size} bytes, below the "
            f"validated minimum ({rule.min_nonzero_features} features, "
            f"{rule.min_file_size} bytes). The model was not validated on inputs "
            "this sparse, so its malicious-class score is withheld rather than "
            "presented as evidence.",
            nonzero,
            rule_applied=True,
        )

    return Applicability(True, None, nonzero, rule_applied=True)
