"""Supported training entry point (M9.1).

Replaces the two unsafe behaviours in ``train_universal.py`` that M9 found:

1. **The feature schema was inferred from ``train_files[0]``** (line 198). With
   only APK and PDF on this machine that record carries 193 of the 231 contract
   keys, so re-running the legacy script produces a model the serving path
   cannot load. Here the schema is the versioned contract, and a candidate
   feature list is validated against it or refused.
2. **The output directory was hardcoded to ``D:/MalGuard/models``** and written
   with ``joblib.dump`` (lines 400/411), bypassing ``ModelRegistry`` entirely.
   Here the output goes to a separate, explicitly configured directory, and
   pointing it at the production model directory is refused.

Training is opt-in. ``--dry-run`` is the default, so the schema, the split and
the output layout are all checked without fitting anything. M9.1 did not train a
model and this milestone does not authorise one.

Usage::

    # check everything, write nothing  (default)
    python -m scripts.ml.train_universal_safe --format apk --data-dir D:/corpus

    # explicit output root
    python -m scripts.ml.train_universal_safe --format pdf \
        --output-root D:/scratch/experiments --run-name pdf-2026-09-28
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import cast

from malguard.ml.training_entrypoint import (
    TrainingSchemaContract,
    TrainingSchemaError,
    UnsafeOutputPathError,
    resolve_contract,
    resolve_feature_schema,
    resolve_output_dir,
)
from malguard.ml.universal_features import flatten_features

#: Where a run may read from. Default is the in-repo dataset root; the legacy
#: script's ``E:/EMBER2024`` is *not* the default because that drive is not
#: guaranteed to exist and nothing here should silently fall back to it.
DEFAULT_DATA_DIR = Path(__file__).resolve().parents[2] / "datasets" / "ember2024"

#: Production model directory this script refuses to write into by default.
DEFAULT_PRODUCTION_DIR = Path(__file__).resolve().parents[2] / "models"

FORMATS = ("apk", "pdf", "pe")


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="train_universal_safe",
        description=(
            "Schema-safe training entry point. Refuses an incompatible feature "
            "schema and refuses to write into the production model directory."
        ),
    )
    p.add_argument("--format", choices=FORMATS, required=True)
    p.add_argument("--data-dir", type=Path, default=DEFAULT_DATA_DIR)
    p.add_argument("--production-dir", type=Path, default=DEFAULT_PRODUCTION_DIR)
    p.add_argument(
        "--output-root",
        type=Path,
        default=None,
        help="Root for run output. Must be outside the production model dir.",
    )
    p.add_argument("--run-name", default=None)
    p.add_argument(
        "--contract-version",
        default=None,
        help="Refuse to run unless the implemented contract matches this version.",
    )
    p.add_argument(
        "--check-features",
        nargs="*",
        default=None,
        metavar="NAME",
        help=(
            "Feature names observed in the data, to validate against the "
            "contract. Omit to use the contract itself."
        ),
    )
    p.add_argument(
        "--max-rows",
        type=int,
        default=2000,
        help="Rows to inspect when probing the data. Only used in dry runs.",
    )
    p.add_argument(
        "--train",
        action="store_true",
        help=(
            "Actually fit a model. Off by default. M9.1 does not authorise a "
            "retrain; this flag exists so the entry point is complete and testable."
        ),
    )
    p.add_argument(
        "--allow-production-write",
        action="store_true",
        help=(
            "Permit output into the production model directory. Intended for a "
            "deliberate promotion of a validated candidate, not for training."
        ),
    )
    return p.parse_args(argv)


def _probe_data(data_dir: Path, fmt: str, max_rows: int) -> dict[str, object]:
    """Look at the first few records and report the features they expose.

    Reports what the data has; never uses it to *define* the schema. That
    inversion is the whole point: the contract defines the schema and the data
    is checked against it.

    Both the raw record keys and the *flattened* keys are reported. They differ
    by a lot -- a thrember record carries ~32 top-level keys that flatten to
    193 -- and comparing the raw count against the contract width would
    understate coverage by 5x.
    """
    raw = data_dir / fmt.lower() / "raw"
    if not raw.exists():
        return {
            "present": False,
            "root": str(raw),
            "note": "directory absent; nothing to inspect",
        }
    files = sorted(raw.glob(f"*_{fmt.upper()}_train.jsonl"))
    raw_keys: set[str] = set()
    flat_keys: set[str] = set()
    scanned = 0
    for fp in files:
        if scanned >= max_rows:
            break
        try:
            with open(fp, "r", encoding="utf-8") as fh:
                for line in fh:
                    if scanned >= max_rows:
                        break
                    if not line.strip():
                        continue
                    row = json.loads(line)
                    raw_keys.update(row.keys())
                    try:
                        flat_keys.update(flatten_features(row).keys())
                    except Exception:  # noqa: BLE001 - malformed record, skip
                        pass
                    scanned += 1
        except (OSError, json.JSONDecodeError):
            continue
    return {
        "present": bool(files),
        "root": str(raw),
        "files": len(files),
        "rows_inspected": scanned,
        "raw_record_key_count": len(raw_keys),
        "flattened_feature_key_count": len(flat_keys),
    }


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)

    try:
        contract: TrainingSchemaContract = resolve_contract(args.contract_version)
    except TrainingSchemaError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2

    try:
        schema = resolve_feature_schema(args.check_features, contract)
    except TrainingSchemaError as exc:
        print("REFUSED: feature schema does not satisfy the contract", file=sys.stderr)
        for p in exc.problems:
            print(f"  - {p}", file=sys.stderr)
        return 3

    run_name = args.run_name or f"{args.format}-{contract.version}"
    try:
        out_dir = resolve_output_dir(
            production_dir=args.production_dir,
            run_name=run_name,
            allow_production=args.allow_production_write,
            output_root=args.output_root,
        )
    except UnsafeOutputPathError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 4

    probe = _probe_data(args.data_dir, args.format, args.max_rows)

    report = {
        "mode": "train" if args.train else "dry-run",
        "format": args.format,
        "contract_version": contract.version,
        "schema_id": contract.schema_id,
        "names_id": contract.names_id,
        "n_features": len(schema.feature_names),
        "output_dir": str(out_dir),
        "production_dir": str(args.production_dir.resolve()),
        "wrote_to_production": args.allow_production_write,
        "data_probe": probe,
    }

    print(json.dumps(report, indent=2))

    # `is not None` narrows the dict[str, object] value to object, not to int, so
    # int() needs the explicit cast. The value comes from _probe_data, which only
    # ever puts a len() in that key.
    raw_count = probe.get("flattened_feature_key_count")
    if probe.get("present") and raw_count is not None:
        seen = int(cast("int", raw_count))
        if seen < contract.n_features:
            # Not an error: APK/PDF legitimately expose fewer keys and the
            # contract zero-fills the rest. Reporting it stops the 193-vs-231
            # surprise from recurring unnoticed.
            print(
                f"\nNOTE: the data flattens to {seen} feature keys; the contract "
                f"has {contract.n_features}. The {contract.n_features - seen} "
                "absent keys are zero-filled per the documented missing-value "
                "policy. The vector width is still the contract width, because "
                "it is the contract that defines it, not the first record.",
                file=sys.stderr,
            )

    if not args.train:
        print("\ndry run: nothing was written and nothing was fitted.", file=sys.stderr)
        return 0

    print(
        f"\nTRAINING REQUESTED -> {out_dir}\n"
        "M9.1 does not authorise a retrain. If you are proceeding deliberately, "
        "register the candidate through ModelRegistry.register_experimental() "
        "rather than writing into the production directory.",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
