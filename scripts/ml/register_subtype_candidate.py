"""Register a trained Win64/.NET candidate into ``experiments/`` as an inactive model.

    python -m scripts.ml.register_subtype_candidate --experiment experiments/exp-005-win64-model
    python -m scripts.ml.register_subtype_candidate --experiment experiments/exp-006-dotnet-model

Why a script and not a call from the training entrypoint
-------------------------------------------------------
:meth:`ModelRegistry.register_experimental` exists precisely so an experiment cannot
be *served*: the artifact lands outside the directory inference reads and
``is_active`` is false. Registration is therefore a separate, deliberate step, run
from the stamped sidecar so the registry copy carries the same capability
declaration, metrics and provenance as the record -- the two cannot drift, because
one is derived from the other.

Why the model family is resolved rather than assumed
---------------------------------------------------
:mod:`scripts.ml.register_win32_candidate` hardcodes ``XGBClassifier`` because
Win32's winner happened to be one. Both of this sprint's winners are
``LGBMClassifier``. Guessing the wrapper from the sidecar's ``model_type`` and
*verifying it against the estimator actually in the bundle* is the difference
between a registry entry that loads and one that raises at first inference; so the
check is against the object, not the declaration.

The feature order is copied verbatim
------------------------------------
:meth:`LightGBMModel.get_feature_importance` zips importances against
``_feature_names``, and a wrapper with an empty list returns ``{}`` -- which would
silently drop the per-subtype explanation rather than mislabel it. So the order
comes from the bundle and is asserted non-empty before the wrapper is built.

What this refuses to do
-----------------------
* Never writes to the production model directory; ``experiments/`` is a sibling of
  ``models/`` and only the parent is used.
* Never activates anything.
* Refuses to re-register over an existing pair unless the artifact digest is
  unchanged, so a retrained model gets a new version rather than replacing the one
  a reader may already have audited.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import joblib

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from config.settings import settings  # noqa: E402
from malguard.ml.models.lightgbm_model import LightGBMModel  # noqa: E402
from malguard.ml.models.xgboost_model import XGBoostModel  # noqa: E402
from malguard.ml.provenance import sha256_file, verify_binding  # noqa: E402
from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402
from scripts.ml.stamp_subtype_sidecar import SUPPORTED_FORMAT  # noqa: E402

#: Estimator class name -> wrapper, per the family the training grid can select.
WRAPPERS: dict[str, type[Any]] = {
    "XGBClassifier": XGBoostModel,
    "LGBMClassifier": LightGBMModel,
}


def wrapper_for(bundle: dict[str, Any]) -> Any:
    """Wrap the bundle's estimator in the interface the ML engine calls."""
    estimator = bundle["estimator"]
    feature_names = list(bundle.get("feature_names") or [])
    if not feature_names:
        raise SystemExit(
            "the training bundle carries no feature_names; a wrapper built "
            "without them returns an empty feature-importance map and silently "
            "drops every explanation"
        )
    cls = estimator.__class__.__name__
    wrapper_cls = WRAPPERS.get(cls)
    if wrapper_cls is None:
        raise SystemExit(
            f"the bundle holds {cls}, which this script has no wrapper for; "
            f"known families are {sorted(WRAPPERS)}. It will not guess, because a "
            "wrapper of the wrong family would either fail on load or, worse, "
            "appear to work."
        )
    wrapper = wrapper_cls()
    wrapper.model = estimator
    wrapper._feature_names = feature_names
    return wrapper


def register(experiment_dir: Path, *, model_dir: Path | None = None) -> dict[str, Any]:
    exp = experiment_dir.resolve()
    run_record_path = next(exp.glob("*.subtype_run.json"), None)
    if run_record_path is None:
        raise SystemExit(f"no *.subtype_run.json in {exp}; nothing names the subtype")
    run_record = json.loads(run_record_path.read_text(encoding="utf-8"))
    subtype = str(run_record["subtype"])
    name = f"{subtype}_candidate"

    sidecar_path = exp / f"{name}.sidecar.json"
    artifact_path = next(exp.glob("*.joblib"), None)
    if not sidecar_path.exists():
        raise SystemExit(f"no stamped sidecar at {sidecar_path}")
    if artifact_path is None or not artifact_path.exists():
        raise SystemExit(f"no training artifact under {exp}")

    meta = json.loads(sidecar_path.read_text(encoding="utf-8"))
    bundle = joblib.load(str(artifact_path))

    trained_at = (meta.get("provenance") or {}).get("trained_at")
    trained_at_iso = (
        trained_at.replace("+00:00", "Z") if isinstance(trained_at, str) else None
    )
    if not trained_at_iso:
        raise SystemExit(
            "the stamped sidecar records no provenance.trained_at; the artifact's "
            "mtime is not an acceptable substitute for a training timestamp"
        )

    version, target_analyzer = meta["version"], meta["target_analyzer"]
    if target_analyzer != "pe":
        raise SystemExit(
            f"target_analyzer={target_analyzer!r}; this script registers PE "
            "subtype candidates only"
        )
    target = Path(model_dir) if model_dir else Path(settings.model_dir).parent
    reg = ModelRegistry(target)
    exp_root = reg.model_dir.parent / "experiments"
    pair = (exp_root / f"{name}_v{version}.json", exp_root / f"{name}_v{version}.joblib")

    declared = list(meta.get("trained_subtypes") or ())
    if sorted(declared) != sorted(meta.get("supported_pe_subtypes") or ()):
        raise SystemExit(
            f"sidecar disagrees with itself: trained_subtypes={declared} vs "
            f"supported_pe_subtypes={meta.get('supported_pe_subtypes')}"
        )
    if declared != [subtype]:
        raise SystemExit(
            f"the sidecar declares {declared} but the run record says it was "
            f"trained on [{subtype!r}]; refusing to register a capability claim "
            "that contradicts the training run"
        )
    if meta.get("is_active") is not False:
        raise SystemExit("the sidecar claims to be active; this script registers inactive models")
    if not (meta.get("provenance") or {}).get("evaluation_subtypes"):
        raise SystemExit(
            "the sidecar records no evaluation_subtypes; a capability claim with "
            "no measurement behind it must not be registered"
        )

    if pair[0].exists() and pair[1].exists():
        bound, detail = verify_binding(pair[0], pair[1])
        if bound and detail == sha256_file(artifact_path):
            return {
                "status": "already-registered",
                "sidecar": str(pair[0]),
                "artifact": str(pair[1]),
                "artifact_sha256": detail,
                "supported_pe_subtypes": declared,
                "is_active": False,
            }
        raise SystemExit(
            f"{pair[0].name} already exists and is not bound to the training "
            f"artifact ({detail}). Refusing to overwrite it: a retrained model "
            "gets a new version, not a replacement."
        )

    wrapper = wrapper_for(bundle)
    prov = dict(meta["provenance"])
    # Three identifiers that must not be conflated, each under its own key:
    #
    # ``schema_id``               the registry's own digest of the feature *name list*
    # ``contract_schema_id``      the feature-schema *contract* id (names + version
    #                             + required/optional split) -- the identifier the
    #                             runtime compares a vector against
    # ``source_artifact_sha256``  the training bundle this wrapper came from
    #
    # The stamped sidecar's ``schema_id`` is the contract id and its
    # ``artifact_sha256`` names the *source* bundle, so both are moved rather than
    # left to collide with the registry's own value.
    prov["contract_schema_id"] = prov.pop("schema_id", None)
    prov["feature_contract_id"] = prov["contract_schema_id"]
    prov["source_artifact_sha256"] = prov.pop("artifact_sha256", None)
    prov["split_description"] = (
        f"temporal split over detected {subtype} rows; train "
        f"{prov['split']['train']:,} / validation {prov['split']['validation']:,} / "
        f"test {prov['split']['test']:,} / challenge {prov['split']['challenge']:,} "
        "rows; see evaluation.json"
    )
    prov["evaluation_report"] = prov.get("evaluation_evidence", "evaluation.json")
    prov["source_training_artifact_sha256"] = sha256_file(artifact_path)
    prov["threshold"] = meta.get("threshold")
    prov["threshold_objective"] = meta.get("threshold_objective")

    # ``ModelRegistry.register`` writes its own fixed key set, so the stamped
    # sidecar's top-level ``activation`` block would otherwise be dropped from the
    # registry copy. That block is the *stated reason* the model is not active; a
    # record that says ``is_active: false`` with no reason reads like an oversight
    # rather than a decision, and the registry copy is what discovery and the audit
    # entry point read. Carried under ``provenance`` because that is the one
    # passthrough the registry forwards verbatim.
    prov["activation"] = dict(meta["activation"])
    prov["trained_subtypes"] = declared
    prov["supported_format"] = SUPPORTED_FORMAT

    record = reg.register_experimental(
        wrapper,
        name=name,
        version=version,
        model_type=meta["model_type"],
        target_analyzer=target_analyzer,
        feature_names=list(meta["feature_names"]),
        metrics=meta.get("metrics") or {},
        provenance=prov,
        supported_pe_subtypes=declared,
    )
    return {
        "status": "registered",
        "sidecar": str(pair[0]),
        "artifact": str(pair[1]),
        "artifact_sha256": sha256_file(pair[1]),
        "is_active": False,
        "model_type": meta["model_type"],
        "target_analyzer": record.target_analyzer,
        "supported_pe_subtypes": list(record.supported_pe_subtypes),
        "n_features": len(record.feature_names),
        "feature_importance_entries": len(wrapper.get_feature_importance()),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--experiment", required=True, help="the training run directory")
    ap.add_argument(
        "--model-dir",
        default=None,
        help="production models dir; only its PARENT is used (experiments/ is a "
        "sibling of models/)",
    )
    args = ap.parse_args(argv)
    out = register(
        Path(args.experiment),
        model_dir=Path(args.model_dir) if args.model_dir else None,
    )
    for key, value in out.items():
        print(f"{key:26}: {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
