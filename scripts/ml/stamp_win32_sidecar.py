"""Write the experimental Win32 model's sidecar -- outside the production models dir.

Why this is not ``stamp_provenance``
------------------------------------
``scripts.ml.stamp_provenance`` writes into ``models/*.json``, which is production
state. The Sprint 5 candidate is experimental and must never be written there, so
this script has a different output root, a different set of fields, and a guard
that refuses to write anywhere under the production models directory rather than
merely defaulting away from it.

What the sidecar declares
-------------------------
Two fields carry the Sprint 5 contract, and both are written explicitly instead of
being derived, so a reader can see the claim without reconstructing it:

``supported_format``
    ``"pe"``. Checked against ``target_analyzer`` on the way out: the two must
    agree, because :class:`malguard.ml.capability.ModelCapability` derives
    ``supported_format`` from ``target_analyzer`` and a sidecar that said
    ``"pe"`` in one place and something else in the other would have the routing
    gate reading the other one.
``trained_subtypes``
    ``["win32"]``. The corpus this model was fitted on was filtered by the
    production subtype detector, so the claim describes the training data and not
    an aspiration.

``supported_pe_subtypes`` is written alongside them because that is the key
:meth:`ModelCapability.from_sidecar` actually reads; omitting it would produce a
sidecar that looks complete and reads back as "declares nothing".

Activation
----------
``is_active`` is ``false`` and an ``activation`` block records that the model is
not eligible for automatic activation. Nothing in this repository activates it;
that decision belongs to a later sprint with its own authority.

    python -m scripts.ml.stamp_win32_sidecar \\
        --experiment experiments/exp-004-win32-model \\
        --evaluation experiments/exp-004-win32-model/evaluation.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

from malguard.ml.capability import ModelCapability
from malguard.ml.pe_subtypes import PESubtype

REPO_ROOT = Path(__file__).resolve().parents[2]
MODELS_DIR = REPO_ROOT / "models"

SUPPORTED_FORMAT = "pe"
TRAINED_SUBTYPES: tuple[str, ...] = ("win32",)

#: Why the model is not activated, recorded rather than implied. The Sprint 5
#: brief withholds activation authority, and a sidecar whose ``is_active`` is
#: simply ``false`` with no reason reads like an oversight rather than a decision.
NOT_ACTIVATED_REASON = (
    "PE Sprint 5 withholds activation authority. The model is trained, evaluated "
    "and recorded here; promoting it to production is a separate decision with "
    "its own review, its own threshold policy and its own rollback plan."
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _guard(output: Path) -> None:
    """Refuse to write under the production models directory.

    Defaulting to the right directory is not enough. A caller passing
    ``--out models/win32_v1.json`` would otherwise succeed, and the resulting
    file would sit beside the active model looking exactly like a shipped one.
    """
    try:
        inside = output.resolve().is_relative_to(MODELS_DIR.resolve())
    except (OSError, ValueError):
        inside = False
    if inside:
        raise SystemExit(
            f"refusing to write {output}: it is under the production models "
            f"directory {MODELS_DIR}. The Sprint 5 candidate is experimental and "
            "must not be written into production state."
        )


def _load(path: Path | None, label: str) -> dict[str, Any]:
    if path is None:
        return {}
    if not path.exists():
        raise SystemExit(f"{label} not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


#: The metric keys carried from the evaluation report into the sidecar. Only the
#: headline discrimination and operating-point figures; calibration bins stay in
#: the evaluation report, which is the record of the measurement.
_METRIC_KEYS: tuple[str, ...] = (
    "n_rows",
    "n_distinct_samples",
    "threshold",
    "roc_auc",
    "average_precision",
    "precision",
    "recall",
    "f1",
    "mcc",
    "accuracy",
    "false_positive_rate",
    "false_negative_rate",
    "specificity",
    "balanced_accuracy",
    "brier",
    "ece",
)


def _manifest_digest(manifest: dict[str, Any], section: str) -> str:
    """Read a digest out of the curated manifest, in either layout.

    The manifest nests them under ``curated`` and ``source``; an earlier flat
    layout used ``curated_digest``/``source_digest``. Accepting both means the
    sidecar records the digest rather than an empty string because a key moved.
    """
    if not manifest:
        return ""
    if isinstance(manifest.get(section), dict):
        value = manifest[section].get("digest_sha256")
        if value:
            return str(value)
    value = manifest.get(f"{section}_digest") or manifest.get(f"{section}_digest_sha256")
    return str(value or "")


def build_sidecar(
    *,
    artifact: Path,
    payload: dict[str, Any],
    evaluation: dict[str, Any],
    metrics: dict[str, Any],
    dataset_manifest: dict[str, Any],
    name: str,
    version: str,
) -> dict[str, Any]:
    """Assemble the sidecar from artifacts that already record their own numbers.

    Nothing here is measured. Training configuration comes from the artifact
    payload, which is the authority for its own threshold, seed and column list;
    metrics come from the evaluation report; corpus identity from the dataset
    manifest. The sidecar can therefore be checked against the files it names
    rather than being a second, independent claim about the same run.
    """
    headline_test = evaluation.get("headline", {}).get("test", {})
    headline_val = evaluation.get("headline", {}).get("validation", {})
    pool = evaluation.get("per_subtype", {}).get("evaluation_pool", {})
    protocol = evaluation.get("protocol", {})

    declared_subtypes = sorted(TRAINED_SUBTYPES)
    # ``evaluation_subtypes`` is the *capability* evidence: the subtypes whose
    # numbers back the claim. The evaluation pool is measured too, but on
    # subtypes this model does not claim, so it is recorded separately as
    # coverage -- folding it in would let "measured on Win64" read as "validated
    # for Win64", which is the exact conflation this sidecar exists to prevent.
    coverage_subtypes = sorted(pool.get("by_subtype", {}) or {})

    sidecar: dict[str, Any] = {
        "name": name,
        "version": version,
        "model_type": (
            (metrics.get("winner") or {}).get("model_type")
            or metrics.get("model_type")
            or "xgboost"
        ),
        "target_analyzer": SUPPORTED_FORMAT,
        "is_active": False,
        "experimental": True,
        # The two Sprint 5 contract fields, written explicitly.
        "supported_format": SUPPORTED_FORMAT,
        "trained_subtypes": declared_subtypes,
        # The key ModelCapability.from_sidecar actually reads.
        "supported_pe_subtypes": declared_subtypes,
        "feature_names": list(payload.get("feature_names") or []),
        "threshold": payload.get("threshold"),
        "threshold_objective": payload.get("threshold_objective"),
        "metrics": {
            "validation": {k: headline_val.get(k) for k in _METRIC_KEYS if k in headline_val},
            "test": {k: headline_test.get(k) for k in _METRIC_KEYS if k in headline_test},
            "scope": (
                "frozen EMBER2024 Win32 test partition; threshold selected on "
                "validation only and applied here unchanged"
            ),
        },
        "activation": {
            "eligible": False,
            "is_active": False,
            "auto_activate": False,
            "reason": NOT_ACTIVATED_REASON,
        },
        "provenance": {
            "sprint": "PE Sprint 5",
            "dataset": payload.get("dataset_digest"),
            "dataset_manifest": _manifest_digest(dataset_manifest, "curated"),
            "source_dataset_digest": _manifest_digest(dataset_manifest, "source"),
            "split_strategy": protocol.get("split_strategy"),
            "split": protocol.get("split"),
            "random_seed": payload.get("seed"),
            "schema_id": payload.get("schema_id"),
            "schema_version": payload.get("schema_version"),
            "n_features": len(list(payload.get("feature_names") or [])),
            "trained_at": payload.get("trained_at"),
            "artifact_sha256": _sha256(artifact),
            "training_datasets": [_manifest_digest(dataset_manifest, "source") or "unrecorded"],
            "evaluation_evidence": "evaluation.json",
            "evaluation_subtypes": declared_subtypes,
            "coverage_measured_subtypes": coverage_subtypes,
            "coverage_note": (
                "measured on the evaluation pool for coverage reporting only; these "
                "subtypes are NOT claimed as supported and can_score() is False for "
                "each of them"
            ),
            "worst_evidence_class": "B",
            "notes": [
                "trained on the frozen curated Win32 corpus; the evaluation pool "
                "was excluded from training by curation and never used for "
                "selection",
                "supported_format and trained_subtypes are written explicitly and "
                "checked against target_analyzer and ModelCapability on load",
            ],
        },
    }
    return sidecar


def verify(sidecar: dict[str, Any]) -> list[str]:
    """Load the sidecar back through the real capability reader and check it.

    Reading it back rather than trusting the dict is the whole point: the routing
    gate does not see ``supported_format`` as a literal, it derives it from
    ``target_analyzer`` through :meth:`ModelCapability.from_sidecar`. A sidecar
    that passes a dict comparison but reads back differently would route wrongly
    while looking correct.
    """
    problems: list[str] = []

    if sidecar.get("target_analyzer") != SUPPORTED_FORMAT:
        problems.append(
            f"target_analyzer={sidecar.get('target_analyzer')!r} != {SUPPORTED_FORMAT!r}"
        )
    if sidecar.get("supported_format") != SUPPORTED_FORMAT:
        problems.append(
            f"supported_format={sidecar.get('supported_format')!r} != {SUPPORTED_FORMAT!r}"
        )
    if sorted(sidecar.get("trained_subtypes") or []) != sorted(TRAINED_SUBTYPES):
        problems.append(
            f"trained_subtypes={sidecar.get('trained_subtypes')!r} != "
            f"{sorted(TRAINED_SUBTYPES)!r}"
        )
    if sidecar.get("is_active") is not False:
        problems.append("is_active must be false; the model is experimental")
    if (sidecar.get("activation") or {}).get("auto_activate") is not False:
        problems.append("activation.auto_activate must be false")

    capability = ModelCapability.from_sidecar(sidecar)
    if not capability.is_pe_scoped:
        problems.append(
            f"capability reads supported_format={capability.supported_format!r}; "
            "routing would treat this model as non-PE"
        )
    if not capability.can_score(PESubtype.WIN32):
        problems.append(
            "capability.can_score(WIN32) is False: the sidecar does not read back "
            "as validated for win32, so the routing gate would abstain"
        )
    if capability.can_score(PESubtype.WIN64):
        problems.append(
            "capability.can_score(WIN64) is True, but this model was never trained "
            "or evaluated on Win64"
        )
    if capability.unevaluated_claims():
        problems.append(
            f"claims subtypes never evaluated: {capability.unevaluated_claims()}"
        )
    if capability.supported_subtypes_state.value != "validated":
        problems.append(
            f"supported_subtypes_state={capability.supported_subtypes_state.value}"
        )
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--experiment", type=Path, required=True, help="experiment directory")
    parser.add_argument("--evaluation", type=Path, default=None, help="evaluation.json")
    parser.add_argument("--metrics", type=Path, default=None, help="metrics.json of the run")
    parser.add_argument("--dataset-manifest", type=Path, default=None)
    parser.add_argument("--artifact", type=Path, default=None)
    parser.add_argument("--name", default="win32_candidate")
    parser.add_argument("--version", default="0.1.0")
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    evaluation_path = args.evaluation or (args.experiment / "evaluation.json")
    metrics_path = args.metrics or (args.experiment / "metrics.json")
    manifest_path = args.dataset_manifest or (args.experiment / "dataset_manifest.json")
    artifact_path = args.artifact or (args.experiment / f"{args.experiment.name}.joblib")
    out_path = args.out or (args.experiment / f"{args.name}.sidecar.json")

    _guard(out_path)

    evaluation = _load(evaluation_path, "evaluation report")
    metrics = _load(metrics_path, "metrics report")
    manifest = _load(manifest_path, "dataset manifest")

    if not _manifest_digest(manifest, "curated") or not _manifest_digest(manifest, "source"):
        raise SystemExit(
            f"{manifest_path} records neither a curated nor a source digest; a "
            "sidecar that cannot name the corpus it was fitted on cannot be "
            "verified against it afterwards"
        )

    if not artifact_path.exists():
        raise SystemExit(f"artifact not found: {artifact_path}")

    import joblib

    payload = joblib.load(artifact_path)
    if not isinstance(payload, dict) or not payload.get("feature_names"):
        raise SystemExit(
            f"{artifact_path} is not a training payload with feature_names; the "
            "sidecar cannot declare a column list it did not read"
        )

    sidecar = build_sidecar(
        artifact=artifact_path,
        payload=payload,
        evaluation=evaluation,
        metrics=metrics,
        dataset_manifest=manifest,
        name=args.name,
        version=args.version,
    )

    problems = verify(sidecar)
    capability = ModelCapability.from_sidecar(sidecar)
    print(f"supported_format      : {capability.supported_format}")
    print(f"trained_subtypes      : {sidecar['trained_subtypes']}")
    print(f"capability read-back  : {capability.to_dict()['supported_subtypes']} "
          f"({capability.supported_subtypes_state.value})")
    print(f"can_score(win32)      : {capability.can_score(PESubtype.WIN32)}")
    print(f"can_score(win64)      : {capability.can_score(PESubtype.WIN64)}")
    print(f"unevaluated_claims    : {capability.unevaluated_claims()}")
    print(f"is_active             : {sidecar['is_active']}")
    print(f"artifact sha256       : {sidecar['provenance']['artifact_sha256'][:16]}")

    if problems:
        print("\nsidecar does not verify:")
        for problem in problems:
            print(f"  FAIL: {problem}")
        return 1
    print("\nsidecar verifies against ModelCapability")

    if args.dry_run:
        print("(dry run: not written)")
        return 0

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sidecar, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
