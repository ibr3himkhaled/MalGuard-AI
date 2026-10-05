"""Register the trained Win32 candidate into ``experiments/`` as an inactive model.

Why a script and not a call from the training entrypoint
------------------------------------------------------
:meth:`ModelRegistry.register_experimental` exists precisely so that an
experiment cannot be *served*: the artifact lands outside the directory the
inference service reads and ``is_active`` is false. Registration is therefore a
separate, deliberate step. Running it here, from the recorded sidecar, means the
registry copy carries the same capability declaration, metrics and provenance
block as the record written by :mod:`scripts.ml.stamp_win32_sidecar` -- the two
cannot drift, because one is derived from the other.

What this refuses to do
-----------------------
* It never writes to the production model directory.
* It never activates anything.
* It refuses to re-register over an existing pair unless the artifact digest is
  unchanged, so a retrained model gets a new version rather than replacing the
  one a reader may already have audited.

A note on ``provenance.schema_id``
----------------------------------
:func:`ModelRegistry.register` computes ``provenance.schema_id`` as a digest of
the feature *name list*, which is a different quantity from the feature-schema
*contract id* (``4e90a866324b0758``) recorded by the training run and by the
stamped sidecar. Both are kept under their own keys -- ``schema_id`` for the
name-list digest the registry computes, ``contract_schema_id`` for the contract
id -- so neither overwrites the other, and neither has to be inferred from the
other. At inference the value that decides which contract a prediction was made
under comes from ``MLEngine._schema_for``, which resolves by feature names
against the registered schemas -- so runtime behaviour follows the contract id,
not the name-list digest. The same applies to ``artifact_sha256``: it names the
file beside the sidecar, and the source bundle's digest is recorded as
``source_artifact_sha256``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import joblib

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from config.settings import settings  # noqa: E402
from malguard.ml.models.xgboost_model import XGBoostModel  # noqa: E402
from malguard.ml.provenance import sha256_file, verify_binding  # noqa: E402
from malguard.ml.registry.model_registry import (  # noqa: E402
    ModelRegistry,
)


def _wrapper_for(bundle: dict[str, Any]) -> XGBoostModel:
    """Wrap a trained estimator in the interface the ML engine calls.

    The training run persists a *bundle* (estimator + feature order + threshold +
    digests), because the threshold and the schema id are part of what has to be
    reproduced. The inference path expects the repository's model wrapper. This
    is the one place the two meet, and it copies the feature order across
    verbatim: :meth:`XGBoostModel.get_feature_importance` zips importances
    against ``_feature_names``, and a wrapper with an empty list returns ``{}``,
    which would silently drop the explanation rather than mislabel it.
    """
    estimator = bundle["estimator"]
    feature_names = list(bundle["feature_names"])
    if estimator.__class__.__name__ != "XGBClassifier":
        raise SystemExit(
            f"expected an XGBClassifier in the bundle, found "
            f"{estimator.__class__.__name__}; this script does not know how to "
            f"wrap it and will not guess"
        )
    wrapper = XGBoostModel()
    wrapper.model = estimator
    wrapper._feature_names = feature_names
    return wrapper


def register(
    experiment_dir: Path,
    *,
    model_dir: Path | None = None,
    artifact: Path | None = None,
    sidecar: Path | None = None,
) -> dict[str, Any]:
    exp = experiment_dir.resolve()
    sidecar_path = sidecar or exp / "win32_candidate.sidecar.json"
    artifact_path = artifact or exp / f"{exp.name}.joblib"
    if not sidecar_path.exists():
        raise SystemExit(f"no stamped sidecar at {sidecar_path}")
    if not artifact_path.exists():
        raise SystemExit(f"no training artifact at {artifact_path}")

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
    version = meta["version"]
    name = meta["name"]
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
    if not declared:
        raise SystemExit(
            "the sidecar declares no trained_subtypes; refusing to register a PE "
            "model whose coverage is unstated"
        )

    if pair[0].exists() and pair[1].exists():
        bound, detail = verify_binding(pair[0], pair[1])
        if bound and detail == sha256_file(artifact_path):
            return {
                "status": "already-registered",
                "sidecar": str(pair[0]),
                "artifact": str(pair[1]),
                "artifact_sha256": detail,
            }
        raise SystemExit(
            f"{pair[0].name} already exists and is not bound to the training "
            f"artifact ({detail}). Refusing to overwrite it: a retrained model "
            f"gets a new version, not a replacement."
        )

    wrapper = _wrapper_for(bundle)
    prov = dict(meta["provenance"])
    # Three identifiers that must not be conflated, so each gets its own key:
    #
    # ``schema_id``              the registry's own digest of the feature *name list*
    # ``contract_schema_id``     the feature-schema *contract* id (names + version
    #                            + required/optional split + schema version) -- the
    #                            identifier the runtime compares a vector against
    # ``source_artifact_sha256`` the training bundle this wrapper was derived from
    #
    # The stamped sidecar's ``schema_id`` is the contract id, so it is moved rather
    # than left to collide with the registry's value. Its ``artifact_sha256`` names
    # the *source* bundle, and `register()` now refuses a provenance block whose
    # `artifact_sha256` disagrees with the file it just wrote -- so it is moved too.
    prov["contract_schema_id"] = prov.pop("schema_id", None)
    prov["feature_contract_id"] = prov["contract_schema_id"]
    prov["source_artifact_sha256"] = prov.pop("artifact_sha256", None)
    prov["split_description"] = (
        f"temporal split; train {prov['split']['train']:,} / validation "
        f"{prov['split']['validation']:,} / test {prov['split']['test']:,} rows; "
        f"see evaluation.json"
    )
    prov["evaluation_report"] = prov.get("evaluation_evidence", "evaluation.json")
    prov["source_training_artifact"] = str(artifact_path)
    prov["source_training_artifact_sha256"] = sha256_file(artifact_path)
    prov["threshold"] = meta.get("threshold")
    prov["threshold_objective"] = meta.get("threshold_objective")

    record = reg.register_experimental(
        wrapper,
        name=name,
        version=version,
        model_type=meta["model_type"],
        target_analyzer=meta["target_analyzer"],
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
        "target_analyzer": record.target_analyzer,
        "supported_pe_subtypes": list(record.supported_pe_subtypes),
        "n_features": len(record.feature_names),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Register the Win32 candidate as an inactive experimental model.",
    )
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
        print(f"{key:24}: {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
