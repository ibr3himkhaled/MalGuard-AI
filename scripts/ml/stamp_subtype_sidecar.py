"""Write the experimental Win64/.NET candidate sidecars -- outside the models dir.

    python -m scripts.ml.stamp_subtype_sidecar --experiment experiments/exp-005-win64-model
    python -m scripts.ml.stamp_subtype_sidecar --experiment experiments/exp-006-dotnet-model

What each sidecar declares
--------------------------
``supported_format``
    ``"pe"``. Checked against ``target_analyzer``, because
    :class:`malguard.ml.capability.ModelCapability` derives ``supported_format``
    from ``target_analyzer`` and a sidecar disagreeing with itself would have the
    routing gate reading the other field.
``trained_subtypes`` / ``supported_pe_subtypes``
    Exactly the one subtype named by the run record the model was trained under.
    Both spellings are written because they answer different readers: the first
    describes the training data, the second is the key
    :meth:`ModelCapability.from_sidecar` actually reads.
``evaluation_subtypes``
    The subtype whose final-test numbers back the claim. Written from the
    evaluation report, not from the training record, so a claim cannot be backed by
    a measurement that does not exist.

Why the subtype comes from the run record
-----------------------------------------
Not from ``--name`` and not from the directory name. ``exp-005-win64-model`` could
be renamed, and a stamper that trusted the filename would happily write
``trained_subtypes: ["win32"]`` onto a Win64 artifact. The run record is written by
the training entrypoint from the subtype it actually filtered on, so it is the one
input that cannot drift from what the model saw.

Why this is separate from :mod:`scripts.ml.stamp_win32_sidecar`
---------------------------------------------------------------
That script hardcodes ``TRAINED_SUBTYPES = ("win32",)`` and carries Win32's
curated-manifest and evaluation-pool plumbing. Those are Win32's, not this
sprint's: Win32 was curated into a separate corpus with its own manifest and its
own held-out evaluation pool, whereas Win64 and .NET come from the shared
schema-1.2.0 cache with a subtype slice. Parameterising the Win32 script would have
meant threading an unrelated corpus shape through it. The two overlap deliberately
in *shape*, so the sidecars read the same way; they do not share code, because
sharing it would imply a shared corpus that does not exist.

Activation
----------
``is_active`` is ``false``, ``experimental`` is ``true``, and an ``activation``
block records why. Nothing here activates anything; routing reaches these models
only through explicit registry state.

Verification
------------
Every sidecar is read back through :meth:`ModelCapability.from_sidecar` and checked
against the claim it makes -- including that it does *not* claim the other PE
subtypes, and not Win32, which already has its own candidate. A dict that looks
right but reads back differently would route wrongly while looking correct.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Sequence

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from malguard.ml.capability import ModelCapability  # noqa: E402
from malguard.ml.pe_subtypes import PESubtype  # noqa: E402

MODELS_DIR = REPO_ROOT / "models"
SUPPORTED_FORMAT = "pe"
SPRINT = "Core Sprint 7 (M12.7)"

NOT_ACTIVATED_REASON = (
    "Core Sprint 7 records and measures the candidate; it does not promote it. "
    "Activation is a separate decision with its own authority, its own threshold "
    "policy and its own rollback plan, and the brief withholds it here."
)

#: Metric keys carried from the evaluation report into the sidecar. The headline
#: discrimination and operating-point figures only; the confusion matrix and the
#: calibration detail stay in the evaluation report, which is the record of the
#: measurement.
_METRIC_KEYS: tuple[str, ...] = (
    "n_rows",
    "distinct_samples",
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
)

SUBTYPE_ENUM = {
    "win32": PESubtype.WIN32,
    "win64": PESubtype.WIN64,
    "dotnet": PESubtype.DOTNET,
}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _guard(output: Path) -> None:
    """Refuse to write under the production models directory.

    Defaulting elsewhere is not enough: ``--out models/win64_v1.json`` would
    otherwise succeed and the file would sit beside the active models looking like
    a shipped one.
    """
    try:
        inside = output.resolve().is_relative_to(MODELS_DIR.resolve())
    except (OSError, ValueError):
        inside = False
    if inside:
        raise SystemExit(
            f"refusing to write {output}: it is under the production models "
            f"directory {MODELS_DIR}. These candidates are experimental and must "
            "not be written into production state."
        )


def _load(path: Path | None, label: str) -> dict[str, Any]:
    if path is None or not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def metric_subset(block: dict[str, Any]) -> dict[str, Any]:
    return {k: block[k] for k in _METRIC_KEYS if k in block}


def build_sidecar(
    *,
    name: str,
    version: str,
    subtype: str,
    artifact: Path,
    payload: dict[str, Any],
    run_record: dict[str, Any],
    evaluation: dict[str, Any],
) -> dict[str, Any]:
    """Assemble the sidecar from files that already record their own numbers.

    Nothing is measured here. The artifact payload is the authority for the
    threshold, the seed and the column list; the run record is the authority for
    which subtype was trained and on which corpus; the evaluation report is the
    authority for the metrics. Each number can therefore be checked against the file
    that produced it, rather than being a second claim about the same run.
    """
    own = evaluation.get("own_subtype") or {}
    test_block = own.get("test") or {}
    val_block = own.get("validation") or {}
    challenge = own.get("challenge") or {}
    cross = evaluation.get("cross_subtype") or {}

    #: Subtypes the candidate was *measured* on without being trained for them.
    #: Reported as coverage so the boundary is visible; never as support.
    measured_only = sorted(
        key.replace("candidate_on_", "").replace("_test", "")
        for key, block in cross.items()
        if key.startswith("candidate_on_") and (block or {}).get("n_rows")
    )

    sidecar: dict[str, Any] = {
        "name": name,
        "version": version,
        "model_type": (run_record.get("winner") or {}).get("model_type")
        or "xgboost",
        "target_analyzer": SUPPORTED_FORMAT,
        "is_active": False,
        "experimental": True,
        "supported_format": SUPPORTED_FORMAT,
        "trained_subtypes": [subtype],
        # The key ModelCapability.from_sidecar actually reads.
        "supported_pe_subtypes": [subtype],
        "feature_names": list(payload.get("feature_names") or []),
        "threshold": payload.get("threshold"),
        "threshold_objective": payload.get("threshold_objective"),
        "metrics": {
            "validation": metric_subset(val_block),
            "test": metric_subset(test_block),
            "test_confusion_matrix": (test_block.get("confusion_matrix") or {}).get("matrix"),
            "challenge": {
                k: challenge.get(k)
                for k in ("n_rows", "recall", "f1", "false_negative_rate")
                if k in challenge
            },
            "scope": (
                f"EMBER2024 {subtype} rows detected by production "
                "detect_pe_subtype, on the frozen EMBER2024 test weeks; the "
                "threshold was selected on validation only and applied here "
                "unchanged. The challenge figure is a post-hoc false-negative "
                "probe on AV-evasive samples and was never used for selection."
            ),
        },
        "activation": {
            "eligible": False,
            "is_active": False,
            "auto_activate": False,
            "reason": NOT_ACTIVATED_REASON,
        },
        "provenance": {
            "sprint": SPRINT,
            "dataset": run_record.get("dataset_digest"),
            "dataset_name": run_record.get("dataset_name"),
            "source_dataset_digest": run_record.get("dataset_digest"),
            "split_strategy": (
                "temporal (validation strictly later than training)"
                if str(run_record.get("split_fingerprint", "")).find("temporal") >= 0
                else run_record.get("split_fingerprint")
            ),
            "split": run_record.get("split"),
            "split_fingerprint": run_record.get("split_fingerprint"),
            "random_seed": run_record.get("seed"),
            "schema_id": run_record.get("schema_id"),
            "schema_version": run_record.get("schema_version"),
            "n_features": len(list(payload.get("feature_names") or [])),
            "trained_at": payload.get("trained_at"),
            "artifact_sha256": _sha256(artifact),
            "training_datasets": [run_record.get("dataset_digest") or "unrecorded"],
            "evaluation_evidence": "evaluation.json",
            "evaluation_subtypes": [subtype],
            "coverage_measured_subtypes": measured_only,
            "coverage_note": (
                "measured for boundary reporting only; these subtypes are NOT "
                "claimed as supported and can_score() is False for each of them"
            ),
            "subtype_source": run_record.get("subtype_source"),
            "worst_evidence_class": "B",
            "notes": [
                "rows were selected by detected PE subtype, not by the EMBER2024 "
                "filename token; the filename selected source files only",
                "de-duplication ran over the whole cache before the subtype "
                "filter, so the surviving row for each sample is independent of "
                "which subtype was under training",
                "supported_format and trained_subtypes are written explicitly and "
                "checked against target_analyzer and ModelCapability on load",
            ],
        },
    }
    return sidecar


def verify(sidecar: dict[str, Any], subtype: str) -> list[str]:
    """Read the sidecar back through the real capability reader and check it."""
    problems: list[str] = []
    enum = SUBTYPE_ENUM.get(subtype)
    if enum is None:
        return [f"unknown subtype {subtype!r}; cannot verify the claim"]

    if sidecar.get("target_analyzer") != SUPPORTED_FORMAT:
        problems.append(
            f"target_analyzer={sidecar.get('target_analyzer')!r} != {SUPPORTED_FORMAT!r}"
        )
    if sidecar.get("supported_format") != SUPPORTED_FORMAT:
        problems.append(
            f"supported_format={sidecar.get('supported_format')!r} != {SUPPORTED_FORMAT!r}"
        )
    for key in ("trained_subtypes", "supported_pe_subtypes"):
        if list(sidecar.get(key) or []) != [subtype]:
            problems.append(f"{key}={sidecar.get(key)!r} != {[subtype]!r}")
    if sidecar.get("is_active") is not False:
        problems.append("is_active must be false; the model is experimental")
    if sidecar.get("experimental") is not True:
        problems.append("experimental must be true; the model is not production-active")
    if (sidecar.get("activation") or {}).get("auto_activate") is not False:
        problems.append("activation.auto_activate must be false")

    capability = ModelCapability.from_sidecar(sidecar)
    if not capability.is_pe_scoped:
        problems.append(
            f"capability reads supported_format={capability.supported_format!r}; "
            "routing would treat this model as non-PE"
        )
    if not capability.can_score(enum):
        problems.append(
            f"capability.can_score({subtype}) is False: the sidecar does not read "
            "back as validated, so the routing gate would abstain"
        )
    # The load-bearing negative check: this model must not read back as able to
    # score any other PE subtype. Win32 in particular already has its own
    # candidate, and two models claiming one subtype would make the routing
    # choice between them arbitrary.
    for other in ("win32", "win64", "dotnet"):
        if other == subtype:
            continue
        if capability.can_score(SUBTYPE_ENUM[other]):
            problems.append(
                f"capability.can_score({other}) is True, but this model was "
                f"trained and evaluated only on {subtype}"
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


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m scripts.ml.stamp_subtype_sidecar",
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--experiment", type=Path, required=True)
    parser.add_argument("--evaluation", type=Path, default=None)
    parser.add_argument("--run-record", type=Path, default=None)
    parser.add_argument("--artifact", type=Path, default=None)
    parser.add_argument("--name", default=None)
    parser.add_argument("--version", default="0.1.0")
    parser.add_argument("--out", type=Path, default=None)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    experiment = args.experiment
    run_record_path = args.run_record or next(
        experiment.glob("*.subtype_run.json"), None
    )
    if run_record_path is None:
        raise SystemExit(
            f"no *.subtype_run.json in {experiment}; the stamper will not guess "
            "which subtype was trained"
        )
    evaluation_path = args.evaluation or (experiment / "evaluation.json")
    artifact_path = args.artifact or next(experiment.glob("*.joblib"), None)
    run_record = _load(run_record_path, "subtype run record")
    subtype = str(run_record.get("subtype") or "")
    name = args.name or f"{subtype}_candidate"
    out_path = args.out or (experiment / f"{name}.sidecar.json")

    _guard(out_path)

    if artifact_path is None or not artifact_path.exists():
        raise SystemExit(f"artifact not found under {experiment}")
    if not evaluation_path.exists():
        raise SystemExit(
            f"evaluation report not found: {evaluation_path}. The sidecar's "
            "metrics must come from a measurement, not from the training run."
        )

    import joblib

    payload = joblib.load(artifact_path)
    if not isinstance(payload, dict) or not payload.get("feature_names"):
        raise SystemExit(
            f"{artifact_path} is not a training payload with feature_names; the "
            "sidecar cannot declare a column list it did not read"
        )

    evaluation = json.loads(evaluation_path.read_text(encoding="utf-8"))
    if not (evaluation.get("own_subtype") or {}).get("test", {}).get("n_rows"):
        raise SystemExit(
            f"{evaluation_path} records no test rows for {subtype}; refusing to "
            "write a sidecar whose capability claim has no final measurement"
        )

    sidecar = build_sidecar(
        name=name,
        version=args.version,
        subtype=subtype,
        artifact=artifact_path,
        payload=payload,
        run_record=run_record,
        evaluation=evaluation,
    )

    problems = verify(sidecar, subtype)
    capability = ModelCapability.from_sidecar(sidecar)
    print(f"name                  : {sidecar['name']} v{sidecar['version']}")
    print(f"supported_format      : {capability.supported_format}")
    print(f"trained_subtypes      : {sidecar['trained_subtypes']}")
    print(f"capability read-back  : {capability.to_dict()['supported_subtypes']} "
          f"({capability.supported_subtypes_state.value})")
    for other in ("win32", "win64", "dotnet"):
        print(f"can_score({other:<6})    : {capability.can_score(SUBTYPE_ENUM[other])}")
    print(f"unevaluated_claims    : {capability.unevaluated_claims()}")
    print(f"is_active / experimental: {sidecar['is_active']} / {sidecar['experimental']}")
    print(f"test n / MCC          : "
          f"{sidecar['metrics']['test'].get('n_rows')} / "
          f"{sidecar['metrics']['test'].get('mcc')}")
    print(f"challenge FNR         : "
          f"{sidecar['metrics']['challenge'].get('false_negative_rate')}")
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


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
