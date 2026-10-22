"""Evaluation-authorization readiness: what is still missing (M14 WS-J).

This module answers one question about *proposed* evaluations:

    "given the records in the repository, what is still missing before an
    authorized evaluation could be run -- and what is present?"

It answers it **without granting anything**. There is no ``authorize()``
here, no token, no approval record, and no code path that turns a
self-digested configuration into permission. The report's ``authorized``
field is a constant ``False``, and its ``state`` is one of two values that
both mean "not authorized":

* ``prerequisites_missing``            -- named prerequisites are unmet;
* ``prerequisites_met_pending_approval`` -- the repository-side records
  look complete, but the external approval is not something this code can
  verify, so the evaluation is still not authorized.

Why this exists: the M14 milestone asks for the *specific* missing
approvals and prerequisites when an evaluation cannot be authorized from
repository state. Before M14 that answer lived only in prose
(``docs/evaluation/PRE_EVALUATION_PLAN.md`` §1). A mechanized, testable
version of the same answer is governance-neutral: it reads records, names
what is absent, and cannot influence the pipeline, the models, the
thresholds or the verdict.

The prerequisites below are the repository-side ones the pre-evaluation
plan already names; this module makes them checkable:

============================  ==========================================
prerequisite                  what it means
============================  ==========================================
``real_data_corpus``          at least one non-synthetic case exists
``authorization_reference``   every real case names its authorization
``origin_source``             every real case names its dataset
``label_provenance``          every labeled case names who labelled it
``structural_evidence``       analytic structural claims carry evidence
``split_role_declared``       every real case declares its split role
``no_label_contradiction``    no two cases disagree about one record
``no_content_duplicate``      no two cases carry the same content digest
``model_artifact_digest``     the evaluated artifact is pinned by digest
``split_digest``              an authorized split is bound to the run
``external_approval``         an approval reference was supplied
============================  ==========================================
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Sequence

EVAL_AUTHORIZATION_REPORT_VERSION = "1.0.0"

#: The only states this report can be in. Neither of them means
#: "authorized": the external approval is not verifiable from inside the
#: repository, so the report never claims it.
AUTHORIZATION_STATES = (
    "prerequisites_missing",
    "prerequisites_met_pending_approval",
)

#: The names of the prerequisites, in report order.
PREREQUISITES = (
    "real_data_corpus",
    "authorization_reference",
    "origin_source",
    "label_provenance",
    "structural_evidence",
    "split_role_declared",
    "no_label_contradiction",
    "no_content_duplicate",
    "model_artifact_digest",
    "split_digest",
    "external_approval",
)


@dataclass(frozen=True)
class Prerequisite:
    """One named prerequisite and whether the records satisfy it."""

    name: str
    satisfied: bool
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "satisfied": self.satisfied, "detail": self.detail}


@dataclass(frozen=True)
class AuthorizationReadiness:
    """What a proposed evaluation has, and what it still lacks.

    ``authorized`` is a constant ``False`` by construction: this module
    reports readiness, it never grants authorization. ``state`` says which
    of the two not-authorized states applies.
    """

    prerequisites: tuple[Prerequisite, ...] = ()

    @property
    def missing(self) -> tuple[Prerequisite, ...]:
        """The unmet prerequisites, in report order."""
        return tuple(p for p in self.prerequisites if not p.satisfied)

    @property
    def satisfied(self) -> tuple[Prerequisite, ...]:
        """The met prerequisites, in report order."""
        return tuple(p for p in self.prerequisites if p.satisfied)

    @property
    def state(self) -> str:
        """``prerequisites_missing`` or ``prerequisites_met_pending_approval``.

        Never ``authorized``: the external approval cannot be verified from
        inside the repository, and this module does not attempt it.
        """
        return (
            "prerequisites_missing"
            if self.missing
            else "prerequisites_met_pending_approval"
        )

    @property
    def authorized(self) -> bool:
        """Always ``False``. See the module docstring."""
        return False

    def missing_names(self) -> tuple[str, ...]:
        """The names of the unmet prerequisites -- the short answer to
        "what is still missing"."""
        return tuple(p.name for p in self.missing)

    def as_dict(self) -> dict[str, Any]:
        return {
            "authorization_report_version": EVAL_AUTHORIZATION_REPORT_VERSION,
            "state": self.state,
            "authorized": False,
            "prerequisites": [p.as_dict() for p in self.prerequisites],
            "missing": list(self.missing_names()),
            "satisfied": [p.name for p in self.satisfied],
        }


def assess_authorization_readiness(
    cases: Sequence[Any],
    *,
    model_artifact_digest: str = "",
    split_digest: str | None = None,
    approval_ref: str = "",
    content_digests: dict[str, str] | None = None,
) -> AuthorizationReadiness:
    """Report which evaluation prerequisites the records satisfy.

    ``cases`` are :class:`~malguard.eval.readiness.DatasetCase` records (the
    readiness layer carries the authorization, origin, structural-evidence
    and split metadata). Each prerequisite is evaluated from the records
    only -- nothing is inferred, and nothing is assumed to exist because it
    is missing.

    ``content_digests`` maps a case id to the digest of the file it stands
    for. It is optional: without it, content-level duplicates cannot be
    detected and the prerequisite says so instead of pretending to pass.

    ``approval_ref`` is an *external* approval reference supplied by the
    caller (the project owner). This module never creates one, never
    validates its provenance and never treats a configuration digest as an
    approval.
    """
    real_cases = [c for c in cases if not getattr(c, "synthetic", False)]
    labeled_cases = [
        c for c in cases if getattr(c, "ground_truth", "unlabeled") != "unlabeled"
    ]
    digests = content_digests or {}

    checks: list[Prerequisite] = []

    checks.append(
        Prerequisite(
            "real_data_corpus",
            bool(real_cases),
            (
                f"{len(real_cases)} non-synthetic case(s) present"
                if real_cases
                else "no non-synthetic case: a synthetic-only manifest "
                "cannot support a real-data evaluation"
            ),
        )
    )

    missing_auth = [c.case_id for c in real_cases if not c.authorization_ref.strip()]
    checks.append(
        Prerequisite(
            "authorization_reference",
            not missing_auth,
            (
                "every real case names its authorization"
                if not missing_auth
                else f"{len(missing_auth)} real case(s) carry no authorization "
                "reference; a missing reference is not implicit permission"
            ),
        )
    )

    missing_origin = [c.case_id for c in real_cases if not c.origin_source.strip()]
    checks.append(
        Prerequisite(
            "origin_source",
            not missing_origin,
            (
                "every real case names its dataset"
                if not missing_origin
                else f"{len(missing_origin)} real case(s) name no origin dataset"
            ),
        )
    )

    missing_label = [
        c.case_id
        for c in labeled_cases
        if not c.label_provenance.strip() or c.label_basis == "none_declared"
    ]
    checks.append(
        Prerequisite(
            "label_provenance",
            not missing_label,
            (
                "every labeled case names who labelled it and how"
                if not missing_label
                else f"{len(missing_label)} labeled case(s) carry no label "
                "provenance"
            ),
        )
    )

    from malguard.eval.readiness import _EVIDENCE_REQUIRED

    missing_structural = [
        c.case_id
        for c in cases
        if c.structural_status in _EVIDENCE_REQUIRED
        and not c.structural_evidence.strip()
    ]
    checks.append(
        Prerequisite(
            "structural_evidence",
            not missing_structural,
            (
                "every analytic structural claim carries its evidence"
                if not missing_structural
                else f"{len(missing_structural)} case(s) claim an analytic "
                "structural state without recorded evidence"
            ),
        )
    )

    missing_split = [c.case_id for c in real_cases if not c.split_role.strip()]
    roles = sorted({c.split_role for c in real_cases if c.split_role.strip()})
    checks.append(
        Prerequisite(
            "split_role_declared",
            not missing_split,
            (
                f"every real case declares its split role ({', '.join(roles)})"
                if not missing_split
                else f"{len(missing_split)} real case(s) declare no split role"
            ),
        )
    )

    contradictions = _label_contradictions(cases)
    checks.append(
        Prerequisite(
            "no_label_contradiction",
            not contradictions,
            (
                "no two cases disagree about one analysis record"
                if not contradictions
                else f"{len(contradictions)} analysis record(s) carry "
                "conflicting ground truth"
            ),
        )
    )

    content_duplicates = _content_duplicates(cases, digests)
    if not digests:
        detail = (
            "content digests were not supplied, so content-level duplicates "
            "cannot be established from these records"
        )
        satisfied = False
    else:
        satisfied = not content_duplicates
        detail = (
            "no two cases share a content digest"
            if satisfied
            else f"{len(content_duplicates)} content digest(s) are shared by "
            "more than one case"
        )
    checks.append(Prerequisite("no_content_duplicate", satisfied, detail))

    checks.append(
        Prerequisite(
            "model_artifact_digest",
            bool(model_artifact_digest.strip()),
            (
                "the evaluated model artifact is pinned by digest"
                if model_artifact_digest.strip()
                else "no model artifact digest is pinned; a named model is not "
                "a pinned artifact"
            ),
        )
    )

    checks.append(
        Prerequisite(
            "split_digest",
            bool(split_digest),
            (
                "an authorized split is bound to the run"
                if split_digest
                else "no split is bound to the run: an absent split digest is "
                "the honest value, not a fabricated default"
            ),
        )
    )

    checks.append(
        Prerequisite(
            "external_approval",
            bool(approval_ref.strip()),
            (
                "an approval reference was supplied by the caller; this "
                "module records its presence and cannot verify its origin"
                if approval_ref.strip()
                else "no external approval reference was supplied; this "
                "module never creates one and never treats a configuration "
                "digest as an approval"
            ),
        )
    )

    return AuthorizationReadiness(prerequisites=tuple(checks))


def _label_contradictions(cases: Iterable[Any]) -> dict[str, tuple[str, ...]]:
    """Case ids grouped per analysis record where the ground truth differs."""
    grouped: dict[str, list[Any]] = {}
    for case in cases:
        ref = getattr(case, "analysis_ref", "") or ""
        if not ref:
            continue
        grouped.setdefault(ref, []).append(case)
    contradictions: dict[str, tuple[str, ...]] = {}
    for ref, members in sorted(grouped.items()):
        truths = {m.ground_truth for m in members}
        if len(truths) > 1:
            contradictions[ref] = tuple(sorted(m.case_id for m in members))
    return contradictions


def _content_duplicates(
    cases: Iterable[Any], digests: dict[str, str]
) -> dict[str, tuple[str, ...]]:
    """Case ids grouped per content digest, where a digest is shared."""
    grouped: dict[str, list[str]] = {}
    for case in cases:
        digest = digests.get(case.case_id)
        if not digest:
            continue
        grouped.setdefault(digest, []).append(case.case_id)
    return {
        digest: tuple(sorted(ids))
        for digest, ids in sorted(grouped.items())
        if len(ids) > 1
    }
