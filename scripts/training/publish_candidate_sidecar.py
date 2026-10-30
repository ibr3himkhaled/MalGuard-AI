"""Publish an experimental PE candidate sidecar that discovery can actually load.

Why not reuse ``stamp_win32_sidecar``
-------------------------------------
That script was written for the Sprint 5 evaluation layout (``evaluation.json``
with a ``headline`` block). M49's evidence layout is different and, more
importantly, *stronger*: the numbers come from a paired evaluation bound to a
frozen split manifest, and the sidecar should name those files rather than
restate their contents as an independent claim.

What this script guarantees
---------------------------
* It never writes under ``models/`` and never overwrites an existing sidecar or
  artifact -- running it twice is an error, not a silent replacement.
* It copies the training artifact byte-for-byte, then verifies the copy's
  SHA-256, so the sidecar's ``provenance.artifact_sha256`` describes the file
  that sits next to it.
* It writes ``provenance.artifact_sha256``, which is the key
  :func:`malguard.ml.discovery.sidecar_violations` reads. The v0.2.0 sidecar
  recorded only a top-level ``artifact_sha256``, so discovery rejects it as
  ``artifact-not-bound`` even though the file on disk matches; that defect is
  not repeated here.
* It loads the finished sidecar back through ``sidecar_violations`` and
  ``ModelCapability.from_sidecar`` before writing, so a sidecar that would be
  rejected or would route wrongly fails here instead of in production.

Activation is not performed, and ``is_active`` is ``false``. The promotion
decision belongs in the milestone report.

    python -m scripts.training.publish_candidate_sidecar \\
        --training-record experiments/exp-012-win32-v03/training_record.json \\
        --evaluation experiments/exp-012-win32-v03/paired_evaluation.json \\
        --artifact experiments/exp-012-win32-v03/exp-012-win32-v03.joblib \\
        --name win32_candidate --version 0.3.0
"""

from __future__ import annotations

import argparse
import json
import math
import shutil
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.capability import ModelCapability  # noqa: E402
from malguard.ml.discovery import sidecar_violations  # noqa: E402
from malguard.ml.pe_subtypes import PESubtype  # noqa: E402
from malguard.ml.provenance import jsonable, sha256_file  # noqa: E402
from malguard.ml.training.experiment import model_payload_digest  # noqa: E402
from scripts.ml.stamp_win32_sidecar import _guard, _sha256, verify  # noqa: E402

MODELS_DIR = REPO_ROOT / "models"

#: Metrics propagated with an explicit evidence class. Training-time numbers and
#: paired-evaluation numbers are both reproduced in-repo, so they are class A;
#: anything that is not backed by a durable report is omitted rather than
#: downgraded silently.
EVIDENCE_METRICS: tuple[str, ...] = (
    "roc_auc",
    "average_precision",
    "mcc",
    "f1",
    "precision",
    "recall",
    "accuracy",
    "false_positive_rate",
    "false_negative_rate",
)

NOT_ACTIVATED_REASON = (
    "M49 withholds activation: the candidate's gain (or lack of it) is reported in "
    "M49_REPORT.md and promotion is a separate decision. Nothing in this run "
    "modified, replaced or re-activated any model."
)


def _load(path: Path, label: str) -> dict[str, Any]:
    if not path.exists():
        raise SystemExit(f"{label} not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _metric_provenance(
    *,
    metrics: Mapping[str, Any],
    scope: str,
    evidence: str,
    class_name: str = "A",
) -> dict[str, Any]:
    return {
        metric: {
            "value": metrics.get(metric),
            "evidence_class": class_name,
            "scope": scope,
            "evidence": evidence,
            "note": (
                "reproduced by scripts/training/paired_evaluation.py from the frozen "
                "split manifest and the digest-bound artifact"
                if class_name == "A"
                else "not reproduced in M49; quoted only as recorded"
            ),
        }
        for metric in EVIDENCE_METRICS
        if metric in metrics
        and metrics.get(metric) is not None
        and math.isfinite(float(metrics[metric]))
    }


def build_sidecar(
    *,
    training_record: Mapping[str, Any],
    evaluation: Mapping[str, Any],
    payload: Mapping[str, Any],
    artifact_sha256: str,
    training_record_sha256: str,
    evaluation_sha256: str,
    name: str,
    version: str,
    artifact_filename: str,
) -> dict[str, Any]:
    """Assemble the sidecar from files that already record their own numbers."""
    recorded_point = next(
        (
            point
            for point in evaluation.get("operating_points", [])
            if point.get("name") == "each_artifact_recorded"
        ),
        None,
    )
    if recorded_point is None:
        raise SystemExit(
            "evaluation report has no 'each_artifact_recorded' operating point; "
            "the sidecar would have no candidate-at-its-own-threshold numbers"
        )
    test = recorded_point["test"]["candidate"]
    validation = recorded_point["validation"]["candidate"]
    challenge = (evaluation.get("challenge") or {}).get("candidate") or {}
    manifest = training_record.get("manifest") or {}
    dataset = training_record.get("dataset") or {}
    threshold = float(payload.get("threshold"))

    evidence_path = str(evaluation.get("protocol", {}).get("split_manifest", {}).get("path"))
    scope = (
        "frozen EMBER2024 Win32 test partition; threshold selected on validation "
        "only and applied unchanged"
    )

    return {
        "name": name,
        "version": version,
        "model_type": (training_record.get("training", {}).get("winner") or {}).get(
            "model_type", "xgboost"
        ),
        "target_analyzer": "pe",
        "is_active": False,
        "experimental": True,
        "experimental_candidate": True,
        "created_utc": training_record.get("completed_utc"),
        "seed": training_record.get("training", {}).get("seed"),
        "threshold": threshold,
        "threshold_source": (
            "validation "
            f"{(training_record.get('training', {}).get('threshold') or {}).get('objective')}"
            "; selected on the validation split and never re-chosen"
        ),
        "feature_names": list(payload.get("feature_names") or []),
        "schema_id": payload.get("schema_id"),
        "schema_version": payload.get("schema_version"),
        "n_features": len(list(payload.get("feature_names") or [])),
        "supported_format": "pe",
        "trained_subtypes": ["win32"],
        "supported_pe_subtypes": ["win32"],
        "dataset": {
            "name": dataset.get("name"),
            "version": dataset.get("version"),
            "source": dataset.get("source"),
            "digest": dataset.get("digest"),
            "digest_kind": dataset.get("digest_kind"),
            "file_count": dataset.get("file_count"),
            "rows_prepared": dataset.get("rows_prepared"),
            "cache_key": dataset.get("cache_key"),
        },
        "split_manifest": {
            "canonical_digest": manifest.get("canonical_digest"),
            "path": manifest.get("path"),
            "algorithm": manifest.get("split_algorithm"),
            "rows": {
                split: (block or {}).get("rows")
                for split, block in (manifest.get("splits") or {}).items()
            },
            "members_digests": {
                split: (block or {}).get("members_digest")
                for split, block in (manifest.get("splits") or {}).items()
            },
            "cross_split_overlap": manifest.get("cross_split_overlap"),
            "binding": (manifest.get("binding") or {}).get("verified"),
        },
        "metrics": {
            "validation": {
                key: validation.get(key) for key in EVIDENCE_METRICS if key in validation
            },
            "test": {key: test.get(key) for key in EVIDENCE_METRICS if key in test},
            "challenge": {key: challenge.get(key) for key in EVIDENCE_METRICS if key in challenge},
            "test_confusion_matrix": test.get("confusion_matrix"),
            "scope": scope,
            "undefined_metrics": {
                split: sorted(
                    key
                    for key in EVIDENCE_METRICS
                    if isinstance(block, Mapping)
                    and (key not in block or block.get(key) is None)
                )
                for split, block in (("test", test), ("challenge", challenge))
            },
        },
        "activation": {
            "eligible": False,
            "is_active": False,
            "auto_activate": False,
            "reason": NOT_ACTIVATED_REASON,
        },
        "provenance": {
            "milestone": "M49",
            "artifact_sha256": artifact_sha256,
            "artifact_filename": artifact_filename,
            "artifact_payload_digest": model_payload_digest(payload),
            "source_commit": training_record.get("source_commit"),
            "source_dirty": training_record.get("source_dirty"),
            "training_record_sha256": training_record_sha256,
            "paired_evaluation_sha256": evaluation_sha256,
            "split_manifest_digest": manifest.get("canonical_digest"),
            "dataset_digest": dataset.get("digest"),
            "schema_id": payload.get("schema_id"),
            "n_features": len(list(payload.get("feature_names") or [])),
            "random_seed": training_record.get("training", {}).get("seed"),
            "split_description": (
                "temporal split of the train partition, 15% of weeks held out for "
                "validation; test and challenge are the dataset's own partitions"
            ),
            "test_row_count": test.get("n_rows"),
            "trained_subtypes": ["win32"],
            "evaluation_subtypes": ["win32"],
            "evaluation_evidence": str(
                Path("experiments") / "exp-012-win32-v03" / "paired_evaluation.json"
            ),
            "evidence_scope_note": (
                "class A means the number was recomputed in this repository by a "
                "durable harness from the frozen split and a digest-bound artifact; "
                "reproduction needs the public EMBER2024 corpus whose per-file SHA-256 "
                "digest is recorded above. No Dike or other external holdout number is "
                "claimed: none was measured for this candidate."
            ),
            "worst_evidence_class": "A",
            "metrics": {
                **{
                    f"test_{metric}": entry
                    for metric, entry in _metric_provenance(
                        metrics=test, scope=scope, evidence=evidence_path
                    ).items()
                },
                **{
                    f"validation_{metric}": entry
                    for metric, entry in _metric_provenance(
                        metrics=validation,
                        scope="temporal validation split of the train partition",
                        evidence=evidence_path,
                    ).items()
                },
                **{
                    f"challenge_{metric}": entry
                    for metric, entry in _metric_provenance(
                        metrics=challenge,
                        scope=(
                            "EMBER2024 AV-evasive challenge partition, all malicious; "
                            "only the false-negative rate is a performance statement"
                        ),
                        evidence=evidence_path,
                    ).items()
                },
            },
            "defects": [
                "no independent external holdout was measured for this candidate",
                "the evaluation report and manifest are in-repo but the corpus itself is "
                "external by necessity (tens of GB); its digest is recorded",
            ],
            "notes": [
                "supported_pe_subtypes is written explicitly because discovery refuses "
                "a PE-scoped model that declares none",
                "provenance.artifact_sha256 is the binding key discovery reads; a "
                "top-level sha256 alone is not enough (see win32_candidate v0.2.0)",
                "this device was not activated and no other model was modified",
            ],
        },
        "safety": {
            "replaces_v0_2_0": False,
            "activation": "not performed by this script",
            "active_model_touched": False,
            "production_dir_written": False,
        },
    }


def _write_once(path: Path, text: str) -> None:
    if path.exists():
        raise SystemExit(
            f"refusing to overwrite {path}: published sidecars and artifacts are "
            "immutable; choose a new --version"
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--training-record", type=Path, required=True)
    parser.add_argument("--evaluation", type=Path, required=True)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--name", default="win32_candidate")
    parser.add_argument("--version", default="0.3.0")
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--artifact-out", type=Path, default=None)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    out_path = args.out or (REPO_ROOT / "experiments" / f"{args.name}_v{args.version}.json")
    artifact_out = args.artifact_out or out_path.with_suffix(".joblib")
    _guard(out_path)
    _guard(artifact_out)
    if out_path.exists() or artifact_out.exists():
        raise SystemExit(
            f"refusing to overwrite existing {out_path} / {artifact_out}; "
            "published candidates are immutable"
        )
    if not args.artifact.exists():
        raise SystemExit(f"artifact not found: {args.artifact}")

    import joblib

    payload = joblib.load(args.artifact)
    if not isinstance(payload, dict) or not payload.get("feature_names"):
        raise SystemExit(f"{args.artifact} is not a training payload with feature_names")
    if payload.get("activated") not in (False, None):
        raise SystemExit(
            f"{args.artifact} records activated={payload.get('activated')!r}; M49 must "
            "not publish an artifact that was already activated"
        )

    training_record = _load(args.training_record, "training record")
    evaluation = _load(args.evaluation, "paired evaluation report")
    if training_record.get("source_dirty") is True:
        # Not fatal: the run records the commit and the dirty flag, and the report
        # states it. Refusing would make the sidecar less honest, not more.
        print("warning: the training run recorded a dirty working tree")

    sidecar = build_sidecar(
        training_record=training_record,
        evaluation=evaluation,
        payload=payload,
        artifact_sha256=_sha256(args.artifact),
        training_record_sha256=sha256_file(args.training_record),
        evaluation_sha256=sha256_file(args.evaluation),
        name=args.name,
        version=args.version,
        artifact_filename=artifact_out.name,
    )

    problems = verify(sidecar)
    capability = ModelCapability.from_sidecar(sidecar)
    print(f"supported_format      : {capability.supported_format}")
    print(f"supported_pe_subtypes : {capability.to_dict()['supported_subtypes']}")
    print(f"can_score(win32)      : {capability.can_score(PESubtype.WIN32)}")
    print(f"can_score(win64)      : {capability.can_score(PESubtype.WIN64)}")
    print(f"is_active             : {sidecar['is_active']}")
    print(f"threshold             : {sidecar['threshold']:.6f}")
    print(f"artifact sha256       : {sidecar['provenance']['artifact_sha256'][:16]}")

    if problems:
        print("\nsidecar does not verify:")
        for problem in problems:
            print(f"  FAIL: {problem}")
        return 1

    if args.dry_run:
        print("(dry run: nothing written)")
        return 0

    shutil.copyfile(args.artifact, artifact_out)
    if _sha256(artifact_out) != sidecar["provenance"]["artifact_sha256"]:
        artifact_out.unlink(missing_ok=True)
        raise SystemExit("copied artifact digest does not match the source; aborted")

    # Re-check the binding against the file that will actually sit beside the
    # sidecar, using the same function discovery uses.
    violations = sidecar_violations(
        sidecar, artifact=artifact_out, verify_digest=True
    )
    if violations:
        artifact_out.unlink(missing_ok=True)
        raise SystemExit(f"published sidecar would be rejected by discovery: {violations}")

    _write_once(out_path, json.dumps(jsonable(sidecar), indent=2) + "\n")
    print(f"wrote {artifact_out}")
    print(f"wrote {out_path}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
