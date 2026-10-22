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
* **Unknown labels are refused by name** (:class:`UnknownLabelError`): a
  label outside the approved two-state contract is a hard manifest error
  naming the case and the offending value, never a silent default.

Hashing (M13 WS-G): :func:`manifest_digest` produces a stable SHA-256 over
the validated case set so an evaluation run can record exactly which case
list it was built against. A digest records *what* was validated; it is not
an evaluation authorisation.
"""

from __future__ import annotations

import hashlib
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


class UnknownLabelError(ValueError):
    """A manifest carried a label outside the approved contract.

    Explicitly typed (M13 WS-G) so evaluation tooling can distinguish
    "unknown label" from other manifest failures without string matching,
    and can report the offending case and value verbatim.
    """

    def __init__(self, case_id: str, label: object) -> None:
        self.case_id = case_id
        self.label = label
        super().__init__(
            f"case {case_id!r}: label {label!r} is outside the approved "
            "malicious|benign contract; refusing the whole manifest"
        )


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
            raise UnknownLabelError(case_id, label)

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


def manifest_digest(cases: list[LabeledCase]) -> str:
    """Stable SHA-256 over the validated case set (M13 WS-G).

    Canonical form: the cases sorted by ``case_id``, each projected to its
    five contract fields, serialized deterministically. Two manifests with
    the same validated cases produce the same digest regardless of input
    order; a single changed case, label or evidence string changes it.
    This is an identity check, not an authorisation and not a metric.
    """
    canonical = [
        {
            "case_id": case.case_id,
            "analysis_ref": case.analysis_ref,
            "label": case.label,
            "synthetic": case.synthetic,
            "label_evidence": case.label_evidence,
        }
        for case in sorted(cases, key=lambda c: c.case_id)
    ]
    payload = json.dumps(
        {"manifest_version": MANIFEST_VERSION, "cases": canonical},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class DuplicateReport:
    """Duplicate/derivative-detection over ``analysis_ref`` (M13 WS-G).

    Two cases pointing at the *same captured analysis record* are a
    derived-duplicate group: the confusion counts would weight one record
    twice (the confusion M9.1 found between row counts and distinct
    samples, restated at case level). A group whose labels agree is
    reported so a deduplicated view can be computed; a group whose labels
    disagree is a hard contradiction, because one analysis record cannot
    honestly carry two ground truths.
    """

    #: analysis_ref -> sorted case_ids sharing it
    groups: dict[str, tuple[str, ...]]
    #: groups where the two cases claim different labels: never resolvable
    label_contradictions: dict[str, tuple[str, ...]]
    #: cases in duplicate groups that agree in label
    agreeable_case_count: int

    @property
    def has_duplicates(self) -> bool:
        return bool(self.groups)


def duplicate_analysis_refs(cases: list[LabeledCase]) -> DuplicateReport:
    """Report derived-duplicate case groups, bounded, without refusing.

    A duplicate group is *reported*, not silently dropped: resolution is a
    readiness decision (M9.5 policy), and deliberately not made here.
    """
    grouped: dict[str, list[LabeledCase]] = {}
    for case in cases:
        grouped.setdefault(case.analysis_ref, []).append(case)
    groups: dict[str, tuple[str, ...]] = {}
    contradictions: dict[str, tuple[str, ...]] = {}
    agreeable = 0
    for analysis_ref, members in sorted(grouped.items()):
        if len(members) < 2:
            continue
        groups[analysis_ref] = tuple(
            sorted(member.case_id for member in members)
        )
        labels = {member.label for member in members}
        if len(labels) > 1:
            contradictions[analysis_ref] = groups[analysis_ref]
        else:
            agreeable += len(members)
    return DuplicateReport(
        groups=groups,
        label_contradictions=contradictions,
        agreeable_case_count=agreeable,
    )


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
