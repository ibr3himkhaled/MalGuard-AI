"""Reproducible route × three-algorithm training and comparison workflow.

Usage (from the project root)::

    python scripts/train_all_routes.py --output-dir models
    python scripts/train_all_routes.py --route pdf --algorithm XGBoost
    python scripts/train_all_routes.py --force  # only when intentionally retraining

Every route is isolated: a failure in one candidate or dataset cannot corrupt
another. Existing artifacts are skipped unless ``--force`` is given, so a run
can be resumed after interruption. Experiment manifests are written under
``experiments/three_algorithm_coverage/`` and never overwrite datasets.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from malguard.ml.model_selection import ModelSelectionManager
from malguard.ml.training.route_datasets import (
    DATA_BLOCKERS,
    discover_trainable_routes,
    dataset_readiness,
    load_dataset_for_route,
)
from malguard.ml.training.unified_route_trainer import (
    PRIMARY_ALGORITHMS,
    train_route_candidates,
)


def _parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--output-dir", type=Path, default=Path("models"))
    parser.add_argument("--route", action="append", help="train only this route (repeatable)")
    parser.add_argument(
        "--algorithm",
        action="append",
        choices=list(PRIMARY_ALGORITHMS),
        help="train only this algorithm (repeatable)",
    )
    parser.add_argument("--force", action="store_true", help="retrain existing artifacts")
    parser.add_argument(
        "--report-dir",
        type=Path,
        default=Path("experiments/three_algorithm_coverage"),
    )
    return parser.parse_args()


def main() -> int:
    args = _parse_args()
    root = args.root.resolve()
    available = discover_trainable_routes(root)
    all_routes = ModelSelectionManager().discover_routes()
    selected = [r for r in all_routes if r in available]
    if args.route:
        unknown = set(args.route) - set(all_routes)
        if unknown:
            raise SystemExit(f"unknown production routes: {sorted(unknown)}")
        selected = [r for r in selected if r in args.route]
    algorithms = tuple(args.algorithm) if args.algorithm else PRIMARY_ALGORITHMS

    reports: list[dict] = []
    for route in selected:
        source = available[route]
        print(f"[train] {route}: {source}")
        try:
            dataset = load_dataset_for_route(route, source)
            report = train_route_candidates(
                route=route,
                dataset=dataset,
                output_dir=args.output_dir.resolve(),
                algorithms=algorithms,
                force=args.force,
            )
            reports.append(report.as_dict())
            for cell in report.cells:
                print(
                    f"    {cell.algorithm:<14} {cell.training_status:<16} "
                    f"{cell.error or cell.artifact_sha256[:12]}"
                )
        except Exception as exc:  # failure isolation across routes
            print(f"    DATASET FAILED: {type(exc).__name__}: {exc}")
            reports.append(
                {
                    "route": route,
                    "cells": [
                        {
                            "algorithm": algo,
                            "training_status": "INSUFFICIENT_DATA",
                            "error": f"{type(exc).__name__}: {exc}",
                        }
                        for algo in algorithms
                    ],
                }
            )

    blocked = [
        {"route": route, "reason": DATA_BLOCKERS.get(route, "No feature dataset.")}
        for route in all_routes
        if route not in available
    ]
    manifest = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "selection_policy_version": "2.0.0",
        "primary_algorithms": list(PRIMARY_ALGORITHMS),
        "routes": reports,
        "blocked_routes": blocked,
    }
    args.report_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = args.report_dir / f"run_{stamp}.json"
    path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"[manifest] {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
