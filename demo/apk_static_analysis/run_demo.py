#!/usr/bin/env python3
"""Graduation demonstration entry point for MalGuard APK static analysis.

Usage:
    python run_demo.py path/to/sample.apk [--json report.json]

Analyzes a single APK with experimental candidate v0.3.0 and prints a
human-readable result. Optionally exports a JSON report.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Ensure the repo root is importable when run as a script.
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from src.mobile.apk_inference import (  # noqa: E402
    RESULT_INCONCLUSIVE,
    RESULT_LIKELY_BENIGN,
    RESULT_SUSPICIOUS,
    ApkInferenceService,
)


def _category_label(category: str) -> str:
    """Return a user-facing label for a result category."""
    if category == RESULT_SUSPICIOUS:
        return "Suspicious"
    if category == RESULT_LIKELY_BENIGN:
        return "Likely Benign"
    return "Inconclusive"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="MalGuard APK static analysis demo (experimental v0.3.0)"
    )
    parser.add_argument("apk", help="Path to the APK file to analyze")
    parser.add_argument(
        "--json",
        metavar="PATH",
        help="Write a machine-readable JSON report to this path",
    )
    args = parser.parse_args(argv)

    apk_path = Path(args.apk)
    if not apk_path.is_file():
        print(f"ERROR: APK file not found: {apk_path}", file=sys.stderr)
        return 2

    print("=== MalGuard APK Static Analysis Demo (v0.3.0) ===")
    print()

    service = ApkInferenceService()
    result = service.analyze(apk_path)

    print(f"File: {result.file_name}")
    print(f"SHA-256: {result.sha256}")
    if result.package_name:
        print(f"Package: {result.package_name}")
        if result.version_name:
            print(f"Version: {result.version_name} (code {result.version_code})")
    print(f"Model: {result.model} v{result.model_version} (experimental, inactive)")
    print(f"Analysis: {result.analysis_type}")
    print(f"Features: {result.feature_count:,} (active: {result.active_features:,})")
    print(f"Threshold: {result.threshold:.6f}")
    print(f"Probability: {result.probability:.6f}")
    print(f"Prediction: {_category_label(result.prediction)}")
    print(f"Status: {result.status}")
    print()

    if result.error:
        print(f"Error: {result.error}")
        print()
    if result.ml_error:
        print(f"ML error: {result.ml_error}")
        print()

    print("--- Disclaimer ---")
    print(result.disclaimer)
    print()

    if result.extraction_metadata:
        print("--- Extraction metadata ---")
        for key, value in result.extraction_metadata.items():
            print(f"  {key}: {value}")
        print()

    # JSON export
    if args.json:
        report_path = Path(args.json)
        report_path.write_text(
            json.dumps(result.as_dict(), indent=2), encoding="utf-8"
        )
        print(f"JSON report written to: {report_path}")
        print()

    # Exit code
    if result.status != "completed" or result.prediction == RESULT_INCONCLUSIVE:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
