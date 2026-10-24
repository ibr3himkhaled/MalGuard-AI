"""Dataset admission metadata for MalGuard AI evaluations (M31).

This module records provenance, intended evaluation mode, authorization
status and compatibility evidence for real-world labeled datasets. It does
**not** authorize a dataset, nor does it grant any production permission;
it captures the operator's declaration and the repository's own readiness
check (which is enforced upstream by ``malguard.eval.authorization``).

Admission statuses are explicit workflow states, not permissions:

* ``not_assessed``        — no decision recorded yet.
* ``assessed_incompatible`` — candidate was reviewed; incompatible with the
  current model/feature contract (Mode A or Mode B).
* ``awaiting_access``     — needs registration/approval or download access.
* ``available_unauthorized`` — accessible but not authorized for evaluation.
* ``authorized_for_use``   — declared for an explicitly permitted use. This is
  **not** equivalent to bypassing ``authorization.py``; it is held in sync
  with the existing authorization mechanism and must be resolved by the
  real-data path before evaluation executes.
* ``rejected``             — declined after review.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal


@dataclass(frozen=True)
class DatasetCandidate:
    """A concise, machine-readable entry for a candidate real-world dataset."""

    dataset_id: str
    name: str
    source: str
    representation: Literal["raw_files", "precomputed_features"] = "raw_files"
    label_schema: dict[str, str] = field(default_factory=dict)
    file_types_supported: list[str] = field(default_factory=list)
    root_locator: str = ""
    version: str = ""
    size_desc: str = ""
    feature_contract_compat: bool = False
    manifest_type: str = "data"
    license_ref: str = ""
    attribution: str = ""
    intended_mode: Literal["A", "B"] | None = None
    compatibility_evidence: list[str] = field(default_factory=list)
    known_limitations: list[str] = field(default_factory=list)
    prerequisites: list[str] = field(default_factory=list)
    admission_status: Literal[
        "not_assessed",
        "assessed_incompatible",
        "awaiting_access",
        "available_unauthorized",
        "authorized_for_use",
        "rejected",
    ] = "not_assessed"

    def is_mode_a(self) -> bool:
        return self.intended_mode == "A" or self.representation == "raw_files"

    def to_dict(self) -> dict:
        return {
            "dataset_id": self.dataset_id,
            "name": self.name,
            "source": self.source,
            "representation": self.representation,
            "label_schema": self.label_schema,
            "file_types_supported": self.file_types_supported,
            "root_locator": self.root_locator,
            "version": self.version,
            "size_desc": self.size_desc,
            "feature_contract_compat": self.feature_contract_compat,
            "manifest_type": self.manifest_type,
            "license_ref": self.license_ref,
            "attribution": self.attribution,
            "intended_mode": self.intended_mode,
            "compatibility_evidence": self.compatibility_evidence,
            "known_limitations": self.known_limitations,
            "prerequisites": self.prerequisites,
            "admission_status": self.admission_status,
        }


# Registry of assessed candidates. Real evaluation remains blocked until an
# admitted dataset reaches ``authorized_for_use`` *and* the repository-side
# authorization prerequisites are met by the real-data manifest. The registry
# itself never authorizes.
CANDIDATE_REGISTRY: list[DatasetCandidate] = [
    DatasetCandidate(
        dataset_id="embER",
        name="EMBER / EMBER2024",
        source="endpoint.io / Kaggle",
        representation="raw_files",
        label_schema={"malicious": "malicious", "benign": "benign"},
        file_types_supported=[".pe"],
        feature_contract_compat=False,
        license_ref="research / source-terms",
        attribution="EMBER paper citation; endpoint.io terms",
        intended_mode="A",
        compatibility_evidence=[
            "raw binaries available for both classes; Mode A supported",
            "Mode B rejected: feature schema not matched to current contract",
        ],
        known_limitations=[
            "family-level duplicates across splits; time window required",
            "redistribution restricted by source terms",
        ],
        prerequisites=[
            "registration/download access",
            "authorization_reference",
            "label_provenance",
            "origin_source",
            "structural_evidence",
            "split_digest",
            "model_artifact_digest",
            "external_approval",
        ],
        admission_status="available_unauthorized",
    ),
    DatasetCandidate(
        dataset_id="bodmas",
        name="BODMAS",
        source="Bytecode Corpus",
        representation="raw_files",
        label_schema={"malicious": "malicious", "benign": "benign"},
        file_types_supported=[".pe"],
        feature_contract_compat=False,
        license_ref="research / academic terms",
        attribution="dataset announcement; Bytecode Corpus",
        intended_mode="A",
        compatibility_evidence=[
            "Mode A possible with original binaries",
            "Mode B rejected: different static-feature schema",
        ],
        known_limitations=[
            "no standardized feature matrix mapping to MalGuard contract",
        ],
        prerequisites=[
            "download access / request",
            "authorization_reference",
            "label_provenance",
            "origin_source",
            "structural_evidence",
            "split_digest",
            "model_artifact_digest",
            "external_approval",
        ],
        admission_status="available_unauthorized",
    ),
    DatasetCandidate(
        dataset_id="sorel20m",
        name="SOREL-20M",
        source="Sophos Research",
        representation="raw_files",
        label_schema={"malicious": "malicious", "benign": "benign"},
        file_types_supported=[".pe", ".mz"],
        feature_contract_compat=False,
        license_ref="research dataset; strict usage terms",
        attribution="Sophos attribution policy",
        intended_mode=None,
        compatibility_evidence=[
            "binary availability uncertain; evaluation risk high",
            "Mode B unsupported: proprietary format",
        ],
        known_limitations=[
            "registration + approval required; binaries often unavailable",
        ],
        prerequisites=[
            "registration/approval from Sophos",
            "authorization_reference",
            "label_provenance",
            "origin_source",
            "structural_evidence",
            "split_digest",
            "model_artifact_digest",
            "external_approval",
        ],
        admission_status="awaiting_access",
    ),
]


@dataclass(frozen=True)
class AdmissionRecord:
    """An approved-for-real-evaluation reference for an admitted dataset."""

    dataset_id: str
    dataset_candidate_id: str
    representaiton: Literal["raw_files", "precomputed_features"]
    intended_mode: Literal["A", "B"]
    external_approval: str
    model_artifact_digest: str
    label_provenance: str
    origin_source: str
    structural_evidence: str
    split_digest: str
    authorizing_operator: str = ""

    def to_dict(self) -> dict:
        return {
            "dataset_id": self.dataset_id,
            "dataset_candidate_id": self.dataset_candidate_id,
            "representation": self.representaiton,
            "intended_mode": self.intended_mode,
            "external_approval": self.external_approval,
            "model_artifact_digest": self.model_artifact_digest,
            "label_provenance": self.label_provenance,
            "origin_source": self.origin_source,
            "structural_evidence": self.structural_evidence,
            "split_digest": self.split_digest,
            "authorizing_operator": self.authorizing_operator,
        }


def enumerate_candidates() -> list[DatasetCandidate]:
    return list(CANDIDATE_REGISTRY)


def admission_status_is_active(
    record: "AdmissionRecord | None",
) -> bool:
    """Active real-evaluation eligibility requires an admitted record with
    authorization prerequisites that ``authorization.py`` would actually pass."""
    if not record or not record.external_approval:
        return False
    if record.external_approval == "":
        return False
    for required in (
        "model_artifact_digest",
        "split_digest",
        "label_provenance",
        "origin_source",
        "structural_evidence",
    ):
        if getattr(record, required, "") == "":
            return False
    return True
