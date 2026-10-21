"""The labelled-case manifest: what a end-to-end verdict benchmark may claim.

A manifest is a fixed, deterministic set of analysis records plus the ground
truth each case carries. Two honesty rules are enforced at load time so a
benchmark run cannot silently drift into making claims it cannot support:

* **Synthetic cases must be declared synthetic.** Any case generated or
  curated in-repo is flagged ``synthetic: true``. A case claiming to be real
  evidence must carry a non-empty ``label_evidence`` string naming the
  measured source of its ground truth — a hand-assigned label with no
  provenance is refused, because "we labelled it ourselves last night" is
  exactly the kind of unverable claim the evaluation rules forbid.
* **Verdicts are validated, not ad-hoc strings.** Captured records may only
  present the four states the verdict contract defines; ``suspicious`` and
  other freelancing values are refused here.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from malguard.eval.metrics import OBSERVED_STATES

MANIFEST_VERSION = "1.0.0"


@dataclass(frozen=True)
class LabeledCase:
    """One case of a manifest: what was analysed, and why the label holds."""

    case_id: str
    analysis_ref: str
    label: str
    #: ``True`` for cases generated or curated in-repo (must be declared).
    synthetic: bool
    #: Provenance of the ground-truth label. Mandatory for ``synthetic=False``.
    label_evidence: str = ""


def validate_manifest(raw: dict) -> list[LabeledCase]:
    """Parse and validate a manifest, refusing vague or drifting claims."""
    version = raw.get("manifest_version")
    if version != MANIFEST_VERSION:
        raise ValueError(
            f"manifest_version must be {MANIFEST_VERSION!r} (got {version!r}); "
            "a bump requires updating this module and its tests on purpose"
        )
    cases = raw.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("a manifest carries at least one case under 'cases'")

    parsed: list[LabeledCase] = []
    seen: set[str] = set()
    for i, entry in enumerate(cases):
        where = f"case #{i}"
        case_id = entry.get("case_id")
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError(f"{where}: missing 'case_id'")
        if case_id in seen:
            raise ValueError(f"{where}: duplicate 'case_id' {case_id!r}")
        seen.add(case_id)

        analysis_ref = entry.get("analysis_ref")
        if not isinstance(analysis_ref, str) or not analysis_ref.strip():
            raise ValueError(f"{where} ({case_id}): missing 'analysis_ref'")

        label = entry.get("label")
        if label not in ("malicious", "benign"):
            raise ValueError(f"{where} ({case_id}): 'label' must be malicious|benign")

        synthetic = entry.get("synthetic")
        if not isinstance(synthetic, bool):
            raise ValueError(
                f"{where} ({case_id}): 'synthetic' must be declared explicitly"
            )

        evidence = entry.get("label_evidence", "") or ""
        if not synthetic and not evidence.strip():
            raise ValueError(
                f"{where} ({case_id}): a non-synthetic case must carry "
                "'label_evidence' naming the measured source of its label"
            )
        parsed.append(
            LabeledCase(
                case_id=case_id,
                analysis_ref=analysis_ref,
                label=label,
                synthetic=synthetic,
                label_evidence=evidence,
            )
        )
    return parsed


def load_manifest(path: Path) -> list[LabeledCase]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return validate_manifest(raw)


#: The demo manifest: five synthetic cases covering every verdict state,
#: including the unresolved ones, and one resolved-but-uncooperative pair to
#: give the confusion cells all four values.
DEMO_SYNTHETIC_MANIFEST: dict = {
    "manifest_version": "1.0.0",
    "cases": [
        {
            "case_id": "demo-pe-packing-signature-suite",
            "analysis_ref": "captured/demo-0001.json",
            "label": "malicious",
            "synthetic": True,
        },
        {
            "case_id": "demo-clean-installer",
            "analysis_ref": "captured/demo-0002.json",
            "label": "benign",
            "synthetic": True,
        },
        {
            "case_id": "demo-ml-refused-script",
            "analysis_ref": "captured/demo-0003.json",
            "label": "malicious",
            "synthetic": True,
        },
        {
            "case_id": "demo-unreadable-pdf",
            "analysis_ref": "captured/demo-0004.json",
            "label": "benign",
            "synthetic": True,
        },
    ],
}


def verdict_of_captured_record(record: dict) -> str:
    """Read the observed verdict of a captured analysis record, refusing
    values outside the verdict contract."""
    verdict = record.get("verdict")
    if verdict not in OBSERVED_STATES:
        raise ValueError(
            f"captured record declares verdict {verdict!r}, which is not one "
            f"of {OBSERVED_STATES}; refusing to classify it as a negative"
        )
    return verdict
