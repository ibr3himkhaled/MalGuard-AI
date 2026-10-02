"""One rule for when a metric may be shown as a number (M9).

The same metric was being presented three different ways: qualified with its
evidence class on the models page, bare in the site footer, and bare in the
public API. A reader who saw the footer and a reader who saw the models page
were being told different things about the same figure.

The rule, in one place:

* **A or B may be shown as a number**, carrying its scope.
* **C or D may not be shown as a headline number.** They are returned with
  ``displayable=False`` so a caller can explain *why* there is no number rather
  than silently rendering nothing.
* **A pooled figure is never shown under a per-format label.** The scope string
  travels with the value, so a caller physically cannot render "PDF 96.2%"
  from a number measured on 1,212,000 pooled rows.

Nothing here changes what the sidecars record. It only governs presentation.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

#: Lower is better. Anything not listed ranks below every class.
EVIDENCE_RANK: dict[str, int] = {
    "A": 0,  # independently reproduced in-repo
    "B": 1,  # reproduced by an external, cited run
    "C": 2,  # recorded at training time, never reproduced
    "D": 3,  # recorded but known-defective
}
UNPROVENANCED = "unprovenanced"

#: Classes allowed to surface as a standalone number.
SHOWABLE = frozenset({"A", "B"})

#: Used when a sidecar predates the provenance envelope.
_FALLBACK_SCOPE = "not recorded"
_FALLBACK_NOTE = "no provenance recorded for this metric"


@dataclass(frozen=True)
class DisplayMetric:
    """A metric resolved for presentation."""

    key: str
    value: float | int | None
    evidence_class: str
    scope: str
    evidence: str | None
    note: str | None

    @property
    def displayable(self) -> bool:
        """True only when this number may be shown on its own."""
        return (
            self.value is not None
            and self.evidence_class in SHOWABLE
            and not _is_pooled_only(self.scope)
        )

    @property
    def reason_hidden(self) -> str | None:
        """Why there is no number, or None when there is one."""
        if self.displayable:
            return None
        if self.value is not None:
            if self.evidence_class not in SHOWABLE:
                return (
                    f"evidence class {self.evidence_class} - recorded but never "
                    f"independently reproduced"
                )
            return "measured on a pooled split; not a per-format figure"
        # Value is absent. A note explains *why* far better than "not recorded"
        # does, and "no value recorded" on a metric that was in fact measured is
        # simply misleading.
        if self.note:
            return self.note
        return "no value recorded"

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "value": self.value if self.displayable else None,
            "evidence_class": self.evidence_class,
            "scope": self.scope,
            "evidence": self.evidence,
            "note": self.note,
            "displayable": self.displayable,
            "withheld_reason": self.reason_hidden,
        }

    def format(self, spec: str = ".2f", scale: float = 1.0) -> str | None:
        """Formatted value, or None when it must not be shown."""
        if not self.displayable or not isinstance(self.value, (int, float)):
            return None
        return format(self.value * scale, spec)


def _is_pooled_only(scope: str | None) -> bool:
    """True when the scope says this is a pooled figure and nothing more."""
    if not scope:
        return True
    low = scope.lower()
    return "not a per-format" in low or "pooled" in low


def resolve(
    provenance_metrics: dict[str, Any] | None,
    key: str,
) -> DisplayMetric:
    """Resolve one metric from a sidecar's ``provenance.metrics`` envelope."""
    entry = (provenance_metrics or {}).get(key)
    if not isinstance(entry, dict):
        return DisplayMetric(key=key, value=None, evidence_class=UNPROVENANCED,
                             scope=_FALLBACK_SCOPE, evidence=None,
                             note=_FALLBACK_NOTE)
    return DisplayMetric(
        key=key,
        value=entry.get("value"),
        evidence_class=entry.get("evidence_class") or UNPROVENANCED,
        scope=entry.get("scope") or "not recorded",
        evidence=entry.get("evidence"),
        note=entry.get("note"),
    )


def best(
    provenance_metrics: dict[str, Any] | None,
    keys: list[str],
) -> DisplayMetric | None:
    """Pick the best-evidenced metric from ``keys``, preferring showable ones.

    Falls back to a withheld metric when nothing is showable, so the caller can
    still report *why* the number is absent.
    """
    candidates = [resolve(provenance_metrics, k) for k in keys]
    if not candidates:
        return None
    showable = [c for c in candidates if c.displayable]
    pool = showable or candidates
    return min(pool, key=lambda c: EVIDENCE_RANK.get(c.evidence_class, 99))


def generic_accuracy(provenance_metrics: dict[str, Any] | None) -> DisplayMetric:
    """The figure to show for an unqualified "accuracy" claim.

    Deliberately does **not** fall back to a per-format number. An APK-only
    accuracy presented under a generic label is a different kind of lie from a
    pooled one: it is a real, reproduced measurement attached to a scope the
    reader did not ask for. If the only reproduced figures are per-format, the
    headline is withheld and the per-format values are shown where they are
    labelled with their format.
    """
    pooled = resolve(provenance_metrics, "test_accuracy")
    if pooled.displayable:
        return pooled
    per_format = {
        key: resolve(provenance_metrics, key)
        for key in ("apk_test_accuracy", "pdf_test_accuracy")
        if key in (provenance_metrics or {})
    }
    reproduced = {k: v for k, v in per_format.items() if v.displayable}
    if not reproduced:
        return pooled
    label = ", ".join(
        f"{k.split('_')[0].upper()} {v.format('.4f', 100.0)}%"
        for k, v in sorted(reproduced.items())
    )
    return DisplayMetric(
        key="test_accuracy",
        value=None,
        evidence_class=min(
            (v.evidence_class for v in reproduced.values()),
            key=lambda c: EVIDENCE_RANK.get(c, 99),
        ),
        scope="per-format only; no single overall figure is reproduced",
        evidence=next(iter(reproduced.values())).evidence,
        note=(
            f"no overall accuracy is independently reproduced; per-format "
            f"figures are {label}"
        ),
    )


def display_block(model_metadata: dict[str, Any]) -> dict[str, Any]:
    """Per-model display payload for the API.

    Raw metrics are left untouched for backward compatibility; this *adds* the
    evidence envelope so a consumer does not have to know the sidecar layout.
    """
    prov = model_metadata.get("provenance") or {}
    pm = prov.get("metrics") or {}
    accuracy = generic_accuracy(pm)
    per_format = {
        key: resolve(pm, key).to_dict()
        for key in ("apk_test_accuracy", "pdf_test_accuracy")
        if key in pm
    }
    return {
        "accuracy": accuracy.to_dict(),
        "per_format": per_format,
        "worst_evidence_class": prov.get("worst_evidence_class") or UNPROVENANCED,
        "caveat": (
            "Values are withheld unless independently reproduced. See "
            "/api/v1/models/provenance for the evidence behind every metric."
        ),
    }
