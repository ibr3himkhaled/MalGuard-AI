"""Canonical analysis evidence envelope (M11 WS-B).

One versioned, serializable object that groups the evidence components an
analysis actually produced, with each section's presence stated explicitly:

* structural validation   (M10 ``StructuralValidationResult``, verbatim dict)
* extraction provenance   (M10 ``ExtractionRecord``, verbatim dict)
* extraction observations (declared non-contract analyzer values, bounded)
* feature diagnostics     (M11 WS-E report, names, counts and fill reasons)
* pending diagnostics are carried in the feature-diagnostics section;
  analyzer availability lives in the trace and the structural section.

Nothing is inferred across sections: a recorded structural result keeps its
own status semantics, an absent section is ``recorded: false``, and no
section can be promoted into a success-shaped default by this envelope.
Sections are *referenced*, not transformed -- content is exactly what the
producing stage emitted, so there is exactly one representation of each
fact in the result object.

Memory discipline: the envelope holds references to the producer's own
dicts, not copies (the serialized form used for a response is produced on
demand and bounded by the underlying contracts' own caps).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from malguard.common.versions import version_supported
from malguard.evidence.identity import VALID, execution_identity_state

#: Version of this envelope contract. Component contracts (validation,
#: envelope, diagnostics, trace) carry their own versions inside their
#: sections and are not defined here.
EVIDENCE_VERSION = "1"

#: Upper bound for any *free-text* reason carried on the envelope itself.
#: Section content is bounded by the sections' own contracts.
MAX_ENVELOPE_TEXT = 400

SECTIONS = (
    "structural",
    "extraction",
    "observations",
    "diagnostics",
    "inference",
    "risk",
    "verdict",
)


def _bound(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value)
    return text if len(text) <= MAX_ENVELOPE_TEXT else text[:MAX_ENVELOPE_TEXT]


@dataclass
class AnalysisEvidence:
    """Evidence produced by one analysis run, grouped and versioned.

    Every section is either a dict produced by its owning stage or ``None``.
    ``None`` means **not recorded** -- which may mean the stage never ran,
    the stage failed, or the producer predates the field. The envelope never
    guesses which: the decision trace tells that story, and this object
    deliberately does not contradict it.
    """

    analysis_id: str
    structural: dict[str, Any] | None = None
    extraction: dict[str, Any] | None = None
    #: Declared non-contract analyzer values (archive inventory, manifest
    #: permission records, signature metadata). Bounded by
    #: ``evidence.observations``; ``None`` means the analyzer declared none.
    observations: dict[str, Any] | None = None
    diagnostics: dict[str, Any] | None = None
    inference: dict[str, Any] | None = None
    risk: dict[str, Any] | None = None
    verdict: dict[str, Any] | None = None

    # ------------------------------------------------------------- sections

    def state_of(self, section: str) -> str:
        """``recorded`` / ``not_recorded`` for one section name.

        Raises ``ValueError`` for an unknown section name rather than
        answering a question nobody asked.
        """
        if section not in SECTIONS:
            raise ValueError(f"unknown evidence section: {section!r}")
        return "recorded" if getattr(self, section) is not None else "not_recorded"

    # ------------------------------------------------------------- serialize

    def as_dict(self) -> dict[str, Any]:
        """Persistable/serializable envelope.

        Each section is emitted with an explicit ``recorded`` flag; content
        is included only when recorded. A section's ``contract_version`` is
        echoed at section level when the section declares one, so a consumer
        can check versions without knowing each section's internal layout.
        """
        sections: dict[str, Any] = {}
        for name in SECTIONS:
            content = getattr(self, name)
            entry: dict[str, Any] = {"recorded": content is not None}
            if content is not None:
                entry["contract_version"] = _contract_version_of(content)
                entry["content"] = content
            sections[name] = entry
        return {
            "evidence_version": EVIDENCE_VERSION,
            "analysis_id": self.analysis_id,
            "sections": sections,
        }

    @classmethod
    def from_dict(cls, data: Any) -> AnalysisEvidence | None:
        """Rebuild from :meth:`as_dict` output. ``None`` when absent/malformed:
        lost evidence is never fabricated into recorded evidence.

        An envelope that declares a *different* evidence version is refused
        (M14 WS-F): its section semantics are not this contract's. An
        envelope that declares no version is a legacy record and is read as
        before.
        """
        if not isinstance(data, dict):
            return None
        if not version_supported(data, "evidence_version", EVIDENCE_VERSION):
            return None
        # M15 WS-C: the envelope binds its whole payload to one execution
        # through ``analysis_id``. A non-string, empty or oversized value is
        # a corrupted binding: refuse instead of coercing the payload into a
        # record that claims a different execution than it was written for.
        if execution_identity_state(data.get("analysis_id")).state != VALID:
            return None
        try:
            kwargs: dict[str, Any] = {"analysis_id": data["analysis_id"]}
            raw_sections = data.get("sections")
            if not isinstance(raw_sections, dict):
                raw_sections = {}
            for name in SECTIONS:
                entry = raw_sections.get(name)
                if isinstance(entry, dict) and entry.get("recorded") is True:
                    content = entry.get("content")
                    kwargs[name] = content if isinstance(content, dict) else None
                else:
                    kwargs[name] = None
            return cls(**kwargs)
        except (KeyError, TypeError, ValueError):
            return None


def _contract_version_of(content: dict[str, Any]) -> str | None:
    """Echo a section's own contract version, when it declares one."""
    for key in (
        "contract_version",  # structural
        "envelope_version",  # extraction
        "observations_version",  # observations
        "diagnostics_version",  # feature diagnostics
    ):
        value = content.get(key)
        if value is not None:
            return str(value)
    return None
