"""Reproducible offline evaluation runner (M30) — synthetic + controlled.

The runner only executes when the authorization gate permits, uses the
validated manifest, captures verdict records, and produces a structured
artifact with provenance. It never writes to production storage, never
enables unauthorized real-data evaluation, and never reports synthetic
fixture results as malware-detection accuracy.

A real-world labeled evaluation requires an authorized dataset (see
``malguard.eval.authorization``). This runner refuses silently when that
dataset is absent rather than inventing measurements.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from malguard.eval.authorization import assess_authorization_readiness
from malguard.eval.manifest import manifest_digest, validate_manifest
from malguard.eval.metrics import CaseRecord, bench_summary


@dataclass
class EvaluationArtifact:
    """Structured evaluation result with full provenance."""

    manifest_digest: str
    case_count: int
    evaluation_type: str  # "synthetic" or "authorized_real"
    authorization_state: str
    results: dict[str, Any] = field(default_factory=dict)
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "manifest_digest": self.manifest_digest,
            "case_count": self.case_count,
            "evaluation_type": self.evaluation_type,
            "authorization_state": self.authorization_state,
            "results": self.results,
            "notes": self.notes,
        }


def run_evaluation(
    manifest_raw: dict[str, Any],
    inference_fn: Any,
    model_name: str = "current",
    model_version: str = "current",
    model_artifact_digest: str = "",
    evaluation_type: str = "synthetic",
    output_path: Path | None = None,
) -> EvaluationArtifact:
    """Run a controlled evaluation using a validated manifest.

    The inference function must accept a sample identifier and return a
    verdict record with at least a ``verdict`` field (one of the four
    contract states). Failures become ``failed`` observations — never
    silent benign predictions.
    """
    # Integrity checks
    validated = validate_manifest(manifest_raw)
    digest = manifest_digest(validated)

    # Authorization: refuse unauthorized configurations clearly
    auth_state = "not_applicable_synthetic"
    if evaluation_type == "authorized_real":
        from malguard.eval.readiness import DatasetCase
        dataset_cases = [
            DatasetCase(
                case_id=c.case_id,
                file_format="unknown",
                synthetic=False,
                authorization_ref="",
                origin_source="",
                structural_status="unknown",
                ground_truth=c.label,
            )
            for c in validated
        ]
        auth = assess_authorization_readiness(dataset_cases)
        auth_state = auth.state
        if not auth.authorized:
            return EvaluationArtifact(
                manifest_digest=digest,
                case_count=len(validated),
                evaluation_type="refused_unauthorized",
                authorization_state=auth_state,
                notes=(
                    f"Refused: authorization_state={auth_state}; "
                    f"prerequisites={auth.prerequisites}"
                ),
            )
    else:
        auth_state = f"synthetic_{digest[:16]}"

    records: list[CaseRecord] = []
    unresolved = 0
    for case in validated:
        try:
            captured = inference_fn(case.analysis_ref)
            observed = captured.get("verdict", "failed")
            if observed not in ("malicious", "benign", "inconclusive", "failed"):
                observed = "failed"
        except Exception:
            observed = "failed"
        records.append(
            CaseRecord(
                case_id=case.case_id,
                label=case.label,
                observed=observed,
                note=f"analysis_ref={case.analysis_ref}",
            )
        )
        if observed in ("inconclusive", "failed"):
            unresolved += 1

    result = bench_summary(records)
    artifact = EvaluationArtifact(
        manifest_digest=digest,
        case_count=len(validated),
        evaluation_type=evaluation_type,
        authorization_state=auth_state,
        results=result.summary(),
        notes=f"Synthetic={evaluation_type=='synthetic'}; unresolved={unresolved}",
    )

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(artifact.to_dict(), indent=2))

    return artifact
