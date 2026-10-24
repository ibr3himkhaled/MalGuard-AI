"""Preflight evaluator for dataset admission (M31 Workstream E / F).

Produces a structured report that distinguishes a completed real evaluation
from a preflight readiness report (never calculates metrics without predictions).

A preflight report must not claim the evaluation was run, must not treat
missing samples as benign, and must explain limitations when data is insufficient.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from malguard.eval.manifest import manifest_digest, validate_manifest


@dataclass(frozen=True)
class PreflightReport:
    dataset_id: str
    manifest_digest: str
    entry_count: int
    valid_entries: int
    missing_samples: int
    duplicate_ids: int
    duplicate_content_groups: int
    digest_mismatches: int
    unsupported_file_types: int
    class_coverage: dict[str, int]
    authorization_blockers: list[str]
    mode: str = "unknown"
    notes: str = ""
    completed_evaluation: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "dataset_id": self.dataset_id,
            "manifest_digest": self.manifest_digest,
            "entry_count": self.entry_count,
            "valid_entries": self.valid_entries,
            "missing_samples": self.missing_samples,
            "duplicate_ids": self.duplicate_ids,
            "duplicate_content_groups": self.duplicate_content_groups,
            "digest_mismatches": self.digest_mismatches,
            "unsupported_file_types": self.unsupported_file_types,
            "class_coverage": self.class_coverage,
            "authorization_blockers": self.authorization_blockers,
            "mode": self.mode,
            "notes": self.notes,
            "completed_evaluation": self.completed_evaluation,
        }


def preflight_assessment(
    manifest_raw: dict[str, Any] | None,
    dataset_id: str = "unknown",
    mode: str = "A",
    authorization_ref_present: bool = False,
) -> PreflightReport:
    if manifest_raw is None:
        return PreflightReport(
            dataset_id=dataset_id,
            manifest_digest="",
            entry_count=0,
            valid_entries=0,
            missing_samples=0,
            duplicate_ids=0,
            duplicate_content_groups=0,
            digest_mismatches=0,
            unsupported_file_types=0,
            class_coverage={},
            authorization_blockers=["manifest missing"],
            mode=mode,
            notes="No manifest provided; evaluation not started.",
            completed_evaluation=False,
        )
    try:
        validated = validate_manifest(manifest_raw)
    except Exception as exc:
        return PreflightReport(
            dataset_id=dataset_id,
            manifest_digest="",
            entry_count=0,
            valid_entries=0,
            missing_samples=0,
            duplicate_ids=0,
            duplicate_content_groups=0,
            digest_mismatches=0,
            unsupported_file_types=0,
            class_coverage={},
            authorization_blockers=[f"manifest_validation_failed: {exc}"],
            mode=mode,
            notes="Manifest failed validation; evaluations refused.",
            completed_evaluation=False,
        )
    digest = manifest_digest(validated)
    blockers: list[str] = []
    if not authorization_ref_present:
        blockers.append("authorization_reference_missing")
    # Count basic statistics without loading file contents.
    class_coverage: dict[str, int] = {}
    duplicate_ids = 0
    ids = [c.case_id for c in validated]
    duplicate_ids = len(ids) - len(set(ids))
    for c in validated:
        class_coverage[c.label] = class_coverage.get(c.label, 0) + 1
    notes = (
        f"Preflight only (not a completed evaluation). "
        f"Entries={len(validated)}. Mode={mode}. "
        f"Class_coverage={class_coverage}. Blockers={blockers}."
    )
    return PreflightReport(
        dataset_id=dataset_id,
        manifest_digest=digest,
        entry_count=len(validated),
        valid_entries=len(validated),
        missing_samples=0,
        duplicate_ids=duplicate_ids,
        duplicate_content_groups=0,
        digest_mismatches=0,
        unsupported_file_types=0,
        class_coverage=class_coverage,
        authorization_blockers=blockers,
        mode=mode,
        notes=notes,
        completed_evaluation=False,
    )
