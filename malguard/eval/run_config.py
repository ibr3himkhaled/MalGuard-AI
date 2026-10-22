"""Evaluation-run configuration capture (M13 WS-G).

A versioned record of *what a proposed evaluation was configured against* --
which validated manifest (by digest), which model artefact (by name and
version), which label-multiplicity report, which split audit digest. It is
captured before any metric could exist and carries none: capture records
configuration, never effectiveness.

This is deliberately narrow. The M9.3 reproduction-only authorisation and
the M9.5 gap analysis are untouched (``docs/evaluation/``); a filled run
config is not an authorisation, not a permission to retrain, and not a
model-selection decision. The record exists so that, *if* an authorised run
happens, its configuration is pinned, hashable and comparable.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

EVAL_RUN_CONFIG_VERSION = "1.0.0"

#: Hard cap on free-text notes carried on one run config.
MAX_NOTES = 2000


@dataclass(frozen=True)
class EvaluationRunConfig:
    """The pinned configuration of one proposed evaluation run."""

    manifest_digest: str
    case_count: int
    label_counts: dict[str, int]
    synthetic_case_count: int
    model_name: str
    model_version: str
    #: Digest of the model artifact the run would evaluate (M14 WS-J). The
    #: pre-evaluation plan lists the artifact digest among the identifiers
    #: a run must record; a *name* and a *version* do not pin a binary.
    #: Empty means "not pinned yet" -- the honest value, not a fabricated
    #: default, and never an authorization.
    model_artifact_digest: str = ""
    #: ``None`` when the run is not bound to a split (no authorised split
    #: exists): absent is the honest value, not a fabricated default.
    split_digest: str | None = None
    #: From :func:`~malguard.eval.manifest.duplicate_analysis_refs`: the
    #: derived-duplicate reality of the case set, reported not resolved.
    duplicate_analysis_ref_count: int = 0
    duplicate_label_contradictions: dict[str, tuple[str, ...]] = field(
        default_factory=dict
    )
    evidence_digest: str = ""
    notes: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "run_config_version": EVAL_RUN_CONFIG_VERSION,
            "manifest_digest": self.manifest_digest,
            "case_count": self.case_count,
            "label_counts": dict(self.label_counts),
            "synthetic_case_count": self.synthetic_case_count,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "model_artifact_digest": self.model_artifact_digest,
            "split_digest": self.split_digest,
            "duplicate_analysis_ref_count": self.duplicate_analysis_ref_count,
            "duplicate_label_contradictions": {
                key: list(value)
                for key, value in self.duplicate_label_contradictions.items()
            },
            "notes": self.notes[:MAX_NOTES],
            "self_digest": self._self_digest(),
        }

    def _self_digest(self) -> str:
        payload = json.dumps(
            {
                "manifest_digest": self.manifest_digest,
                "case_count": self.case_count,
                "label_counts": self.label_counts,
                "synthetic_case_count": self.synthetic_case_count,
                "model_name": self.model_name,
                "model_version": self.model_version,
                "model_artifact_digest": self.model_artifact_digest,
                "split_digest": self.split_digest,
                "duplicate_analysis_ref_count": self.duplicate_analysis_ref_count,
                "duplicate_label_contradictions": {
                    key: list(value)
                    for key, value in self.duplicate_label_contradictions.items()
                },
                "notes": self.notes[:MAX_NOTES],
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


def build_run_config(
    cases: list[Any],
    *,
    model_name: str,
    model_version: str,
    model_artifact_digest: str = "",
    split_digest: str | None = None,
    notes: str = "",
) -> EvaluationRunConfig:
    """Pin the configuration implied by a validated manifest's cases.

    ``cases`` are ``LabeledCase`` objects as returned by
    :func:`~malguard.eval.manifest.validate_manifest`; validation already
    happened there and is not repeated beyond cheap assertions. Refuses to
    pin an empty manifest or an unnamed model: an unpinned identifier would
    read as "any model", and configuration capture exists to prevent that.

    ``model_artifact_digest`` pins the *binary* the run would evaluate
    (M14 WS-J). It is optional here because a configuration may be
    captured before the artifact is chosen; an empty value means "not
    pinned", never "any artifact", and a configuration digest is never an
    authorization.
    """
    from malguard.eval.manifest import duplicate_analysis_refs, manifest_digest

    if not cases:
        raise ValueError("refusing to capture a run config for zero cases")
    if not model_name or not model_name.strip():
        raise ValueError("model_name must name the artifact under evaluation")
    if not model_version or not model_version.strip():
        raise ValueError("model_version must pin the artifact version")

    label_counts: dict[str, int] = {}
    synthetic_count = 0
    for case in cases:
        label_counts[case.label] = label_counts.get(case.label, 0) + 1
        if case.synthetic:
            synthetic_count += 1
    duplicates = duplicate_analysis_refs(list(cases))
    return EvaluationRunConfig(
        manifest_digest=manifest_digest(list(cases)),
        case_count=len(cases),
        label_counts=label_counts,
        synthetic_case_count=synthetic_count,
        model_name=model_name.strip(),
        model_version=model_version.strip(),
        model_artifact_digest=model_artifact_digest.strip(),
        split_digest=split_digest,
        duplicate_analysis_ref_count=len(duplicates.groups),
        duplicate_label_contradictions=dict(duplicates.label_contradictions),
        notes=notes,
    )
