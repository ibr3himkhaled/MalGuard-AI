"""Reproducible performance baseline for the Win64 candidate.

This is standalone tooling: it does not import the API, start a worker pool, or
write to any model directory. It reads the real artifact through the real
``ModelRegistry`` (which verifies the sidecar's ``provenance.artifact_sha256``)
and measures five stages separately:

1. model load (fresh registry, hash verification + deserialisation);
2. PE read/validation/parse (structural validation and one byte snapshot);
3. EMBER2024 PE feature extraction (2,568 columns);
4. raw model inference (``predict`` + ``predict_proba``) at several batch sizes;
5. end-to-end analysis (``PEAnalyzer.extract_features`` + ``MLEngine.predict``).

Every stage is reported separately on purpose. A single "latency" number hides
which stage regressed and is not an API request latency.

Usage
-----
    .\\.venv\\Scripts\\python.exe tools\\benchmarks\\benchmark_win64_candidate.py

Optional:
    --reps 5 --inference-reps 200 --warmup 1
    --batch-sizes 1,8,32,128
    --fixtures C:\\Windows\\System32\\notepad.exe,...
    --output-dir reports\\win64_operational_readiness

Outputs land under a new ``run-<UTC timestamp>`` directory; existing runs are
never overwritten. The model and its threshold are never modified.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sys
import time
import tracemalloc
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import numpy as np  # noqa: E402

from malguard.analyzers.pe.analyzer import PEAnalyzer  # noqa: E402
from malguard.analyzers.pe.context import PEExtractionContext  # noqa: E402
from malguard.analyzers.pe.validator import validate_pe  # noqa: E402
from malguard.ml.ember_pe_features import extract_ember_pe_features  # noqa: E402
from malguard.ml.ember_pe_schema import EMBER_PE_SCHEMA  # noqa: E402
from malguard.ml.engine import MLEngine  # noqa: E402
from malguard.ml.pe_subtypes import PESubtype, detect_pe_subtype  # noqa: E402
from malguard.ml.registry.model_registry import ModelRegistry  # noqa: E402

MODEL_NAME = "win64_candidate"
MODEL_VERSION = "0.3.0"

DEFAULT_FIXTURES = (
    Path(r"C:\Windows\System32\notepad.exe"),
    Path(r"C:\Windows\System32\kernel32.dll"),
    Path(r"C:\Windows\System32\shell32.dll"),
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _percentile(samples: list[float], q: float) -> float:
    return float(np.percentile(np.asarray(samples, dtype=np.float64), q))


def _summarise(wall_ms: list[float], cpu_ms: list[float]) -> dict[str, Any]:
    n = len(wall_ms)
    ordered = sorted(wall_ms)
    return {
        "samples": n,
        "median_ms": float(np.median(ordered)),
        "mean_ms": float(np.mean(ordered)),
        "p90_ms": _percentile(ordered, 90),
        "p95_ms": _percentile(ordered, 95),
        # P99 needs enough samples to mean anything. With n < 100 the value is
        # reported as null rather than as a disguised maximum.
        "p99_ms": _percentile(ordered, 99) if n >= 100 else None,
        "p99_sufficient_samples": n >= 100,
        "min_ms": ordered[0],
        "max_ms": ordered[-1],
        "stdev_ms": float(np.std(ordered, ddof=1)) if n > 1 else 0.0,
        "cpu_median_ms": float(np.median(cpu_ms)) if cpu_ms else None,
    }


def _measure(
    fn: Callable[[], Any], *, reps: int, warmup: int
) -> dict[str, Any]:
    for _ in range(warmup):
        fn()
    wall: list[float] = []
    cpu: list[float] = []
    for _ in range(reps):
        cpu_start = time.process_time_ns()
        wall_start = time.perf_counter_ns()
        fn()
        wall.append((time.perf_counter_ns() - wall_start) / 1_000_000)
        cpu.append((time.process_time_ns() - cpu_start) / 1_000_000)
    result = _summarise(wall, cpu)
    result["repetitions"] = reps
    result["warmup"] = warmup
    return result


def _memory(fn: Callable[[], Any]) -> dict[str, Any]:
    """Process and tracemalloc deltas around one call.

    ``tracemalloc`` only sees Python allocations. XGBoost's native buffers and
    mmapped pages are outside it, so RSS is reported separately and both are
    labelled as indicators rather than precise peak memory.
    """
    import psutil

    process = psutil.Process()
    rss_before = process.memory_info().rss
    tracemalloc.start()
    fn()
    _current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rss_after = process.memory_info().rss
    return {
        "rss_before_bytes": int(rss_before),
        "rss_after_bytes": int(rss_after),
        "rss_delta_bytes": int(rss_after - rss_before),
        "tracemalloc_peak_bytes": int(peak),
        "tracemalloc_scope": "Python allocations only; native library buffers excluded",
    }


def _package_version(name: str) -> str | None:
    try:
        from importlib.metadata import version

        return version(name)
    except Exception:
        return None


def _environment() -> dict[str, Any]:
    import psutil

    import xgboost

    return {
        "platform": platform.platform(),
        "os": platform.system(),
        "os_release": platform.release(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "cpu_logical_count": os.cpu_count(),
        "ram_total_bytes": int(psutil.virtual_memory().total),
        "xgboost_version": xgboost.__version__,
        "numpy_version": np.__version__,
        "thrember_version": _package_version("thrember"),
        "psutil_version": psutil.__version__,
    }


def _fixture_info(path: Path, features: dict[str, float]) -> dict[str, Any]:
    detection = detect_pe_subtype(features)
    return {
        "path": str(path),
        "size_bytes": path.stat().st_size,
        "sha256": _sha256(path),
        "subtype": detection.subtype.value,
        "machine": detection.machine,
        "clr_header_size": detection.clr_header_size,
    }


@dataclass
class ModelUnderTest:
    artifact: Path
    sidecar: Path
    registry_dir: Path
    record: Any


def _load_model(registry_dir: Path, name: str, version: str) -> Any:
    registry = ModelRegistry(registry_dir, production=False)
    record = registry.load(name, version)
    if record is None:
        raise SystemExit(
            f"{name} v{version} is not loadable from {registry_dir}; "
            "check the artifact and sidecar"
        )
    return record


def _render_markdown(results: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# Win64 candidate benchmark run")
    lines.append("")
    lines.append(f"Generated: {results['generated_at_utc']}")
    lines.append("")
    lines.append("## Model")
    lines.append("")
    model = results["model"]
    lines.append(f"- Artifact: `{model['artifact']}`")
    lines.append(f"- Artifact SHA-256: `{model['artifact_sha256']}`")
    lines.append(f"- Sidecar SHA-256: `{model['sidecar_sha256']}`")
    lines.append(f"- Model: `{model['name']} v{model['version']}`")
    lines.append(f"- Feature schema ID: `{model['feature_schema_id']}`")
    lines.append(f"- Contract schema ID: `{model['contract_schema_id']}`")
    lines.append(f"- Feature count: {model['feature_count']}")
    lines.append(f"- Declared threshold: {model['threshold']}")
    lines.append("")
    lines.append("## Configuration")
    lines.append("")
    config = results["configuration"]
    lines.append(f"- Repetitions: {config['repetitions']}")
    lines.append(f"- Inference repetitions per batch: {config['inference_repetitions']}")
    lines.append(f"- Warm-up calls: {config['warmup']}")
    lines.append(f"- Batch sizes: {config['batch_sizes']}")
    lines.append("")
    lines.append("## Stage results (milliseconds)")
    lines.append("")
    lines.append(
        "| Stage | n | median | p90 | p95 | p99 | min | max | CPU median |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for stage, payload in results["stages"].items():
        if "median_ms" in payload:
            lines.append(_row(stage, payload))
            continue
        for label, stats in payload.items():
            lines.append(_row(f"{stage} / {label}", stats))
    lines.append("")
    lines.append("`p99` is `n/a` when fewer than 100 samples were collected.")
    lines.append("")
    lines.append("## Memory indicators")
    lines.append("")
    for label, payload in results["memory"].items():
        lines.append(
            f"- **{label}**: RSS delta {payload['rss_delta_bytes']:,} B; "
            f"tracemalloc peak {payload['tracemalloc_peak_bytes']:,} B"
        )
    lines.append("")
    lines.append("## Limitations")
    lines.append("")
    for item in results["limitations"]:
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)


def _fmt(value: Any) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.3f}"
    return str(value)


def _row(label: str, stats: dict[str, Any]) -> str:
    return (
        f"| {label} | {stats['samples']} | {_fmt(stats['median_ms'])} | "
        f"{_fmt(stats['p90_ms'])} | {_fmt(stats['p95_ms'])} | "
        f"{_fmt(stats['p99_ms'])} | {_fmt(stats['min_ms'])} | "
        f"{_fmt(stats['max_ms'])} | {_fmt(stats['cpu_median_ms'])} |"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--artifact",
        type=Path,
        default=REPO_ROOT / "experiments" / f"{MODEL_NAME}_v{MODEL_VERSION}.joblib",
    )
    parser.add_argument(
        "--sidecar",
        type=Path,
        default=REPO_ROOT / "experiments" / f"{MODEL_NAME}_v{MODEL_VERSION}.json",
    )
    parser.add_argument(
        "--registry-dir",
        type=Path,
        default=REPO_ROOT / "experiments",
        help="Read-only registry directory used to load the model.",
    )
    parser.add_argument("--name", default=MODEL_NAME)
    parser.add_argument("--version", default=MODEL_VERSION)
    parser.add_argument("--reps", type=int, default=5)
    parser.add_argument("--inference-reps", type=int, default=200)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument(
        "--batch-sizes", default="1,8,32,128", help="Comma-separated batch sizes."
    )
    parser.add_argument(
        "--fixtures",
        default=",".join(str(p) for p in DEFAULT_FIXTURES),
        help="Comma-separated benign PE paths.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=REPO_ROOT / "reports" / "win64_operational_readiness",
    )
    args = parser.parse_args(argv)

    batch_sizes = [int(item) for item in args.batch_sizes.split(",") if item.strip()]
    fixture_paths = [Path(item) for item in args.fixtures.split(",") if item.strip()]

    if not args.artifact.is_file() or not args.sidecar.is_file():
        raise SystemExit("artifact or sidecar is missing; nothing was measured")
    artifact_sha_before = _sha256(args.artifact)
    sidecar_sha = _sha256(args.sidecar)
    sidecar = json.loads(args.sidecar.read_text(encoding="utf-8-sig"))

    expected_sha = (sidecar.get("provenance") or {}).get("artifact_sha256")
    if expected_sha != artifact_sha_before:
        raise SystemExit(
            "artifact digest does not match the sidecar's provenance.artifact_sha256; "
            "refusing to benchmark an unbound artifact"
        )

    # -- model load ---------------------------------------------------------
    first_record = _load_model(args.registry_dir, args.name, args.version)
    if float(getattr(first_record.model, "threshold", 0.5)) != float(
        sidecar.get("threshold", 0.5)
    ):
        raise SystemExit("served threshold differs from the sidecar declaration")

    load_stage = _measure(
        lambda: _load_model(args.registry_dir, args.name, args.version),
        reps=args.reps,
        warmup=args.warmup,
    )
    load_memory = _memory(
        lambda: _load_model(args.registry_dir, args.name, args.version)
    )

    # -- fixtures -----------------------------------------------------------
    analyser = PEAnalyzer()
    fixtures: list[tuple[Path, dict[str, float]]] = []
    skipped: list[str] = []
    for path in fixture_paths:
        if not path.is_file():
            skipped.append(f"{path}: file not found")
            continue
        features = analyser.extract_features(path)
        detection = detect_pe_subtype(features)
        if detection.subtype is not PESubtype.WIN64:
            skipped.append(
                f"{path}: subtype is {detection.subtype.value}, not win64"
            )
            continue
        fixtures.append((path, features))
    if not fixtures:
        raise SystemExit("no WIN64 fixtures available; nothing was measured")

    pe_parse_stage: dict[str, Any] = {}
    ember_stage: dict[str, Any] = {}
    end_to_end_stage: dict[str, Any] = {}
    fixture_info: list[dict[str, Any]] = []
    largest: tuple[Path, bytes, dict[str, float]] | None = None

    for path, features in fixtures:
        label = f"{path.name} ({path.stat().st_size} B)"
        fixture_info.append(_fixture_info(path, features))
        data = path.read_bytes()
        if largest is None or len(data) > len(largest[1]):
            largest = (path, data, features)

        def parse_once(p: Path = path) -> None:
            result = validate_pe(p)
            if not result.valid:
                raise RuntimeError(f"fixture failed validation: {result.error}")
            context = PEExtractionContext.from_file(p)
            if not context.data:
                raise RuntimeError("empty byte snapshot")

        pe_parse_stage[label] = _measure(
            parse_once, reps=args.reps, warmup=args.warmup
        )

        ember_stage[label] = _measure(
            lambda d=data: extract_ember_pe_features(d),
            reps=args.reps,
            warmup=args.warmup,
        )

        engine = MLEngine(
            ModelRegistry(args.registry_dir, production=False)
        )
        end_to_end_stage[label] = _measure(
            lambda p=path, e=engine: e.predict(
                analyser.extract_features(p),
                model_name=args.name,
                model_version=args.version,
            ),
            reps=args.reps,
            warmup=args.warmup,
        )

    if largest is None:
        raise SystemExit("no fixture bytes available; nothing was measured")
    largest_path, largest_bytes, largest_features = largest
    ember_memory = _memory(lambda: extract_ember_pe_features(largest_bytes))

    # -- raw inference ------------------------------------------------------
    feature_names = list(first_record.feature_names)
    vector = np.asarray(
        [float(largest_features[name]) for name in feature_names], dtype=np.float32
    ).reshape(1, -1)
    if vector.shape[1] != len(feature_names):
        raise SystemExit("fixture vector width does not match the model contract")

    inference_stage: dict[str, Any] = {}
    for batch_size in batch_sizes:
        batch = np.tile(vector, (batch_size, 1))

        def infer(matrix: np.ndarray = batch) -> None:
            first_record.model.predict(matrix)
            first_record.model.predict_proba(matrix)

        inference_stage[f"batch_{batch_size}"] = _measure(
            infer, reps=args.inference_reps, warmup=args.warmup
        )

    # -- post-run integrity -------------------------------------------------
    artifact_sha_after = _sha256(args.artifact)
    if artifact_sha_after != artifact_sha_before:
        raise SystemExit("artifact changed during the benchmark")

    generated = datetime.now(timezone.utc)
    results: dict[str, Any] = {
        "schema": "malguard.win64_benchmark/1",
        "generated_at_utc": generated.isoformat(),
        "environment": _environment(),
        "model": {
            "name": first_record.name,
            "version": first_record.version,
            "target_analyzer": first_record.target_analyzer,
            "artifact": str(args.artifact),
            "artifact_sha256": artifact_sha_before,
            "sidecar": str(args.sidecar),
            "sidecar_sha256": sidecar_sha,
            "feature_schema_id": (first_record.provenance or {}).get("schema_id"),
            "contract_schema_id": EMBER_PE_SCHEMA.schema_id,
            "schema_version": EMBER_PE_SCHEMA.schema_version,
            "feature_count": len(feature_names),
            "threshold": float(getattr(first_record.model, "threshold", 0.5)),
            "threshold_source": sidecar.get("threshold_source"),
        },
        "configuration": {
            "repetitions": args.reps,
            "inference_repetitions": args.inference_reps,
            "warmup": args.warmup,
            "batch_sizes": batch_sizes,
            "fixtures": fixture_info,
            "skipped_fixtures": skipped,
        },
        "stages": {
            "model_load": load_stage,
            "pe_parse_and_validate": pe_parse_stage,
            "ember_pe_extraction": ember_stage,
            "raw_model_inference_predict_plus_proba": inference_stage,
            "end_to_end_analyzer_plus_engine_predict": end_to_end_stage,
        },
        "memory": {
            "model_load": load_memory,
            f"ember_pe_extraction[{largest_path.name}]": ember_memory,
        },
        "limitations": [
            "Local single-process measurement; not an API or worker-pool "
            "throughput result.",
            "Batch inference reuses one feature vector and measures model "
            "compute only; it is not request concurrency.",
            "tracemalloc excludes native XGBoost allocations; RSS deltas are "
            "indicators, not precise peaks.",
            "End-to-end covers analyzer + schema + model + explainability in "
            "process; HTTP upload, worker IPC, persistence and reporting are "
            "not included.",
            "Fixtures are benign local system binaries; no malware or "
            "downloaded sample was used.",
            "No threshold, hyper-parameter or model was tuned by this tool.",
            f"p99 is null where fewer than 100 samples were collected.",
        ],
    }

    run_dir = args.output_dir / generated.strftime("run-%Y%m%dT%H%M%SZ")
    if run_dir.exists():
        index = 1
        while True:
            candidate = run_dir.with_name(f"{run_dir.name}-{index}")
            if not candidate.exists():
                run_dir = candidate
                break
            index += 1
    run_dir.mkdir(parents=True, exist_ok=False)

    json_path = run_dir / "benchmark.json"
    md_path = run_dir / "benchmark.md"
    json_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    md_path.write_text(_render_markdown(results), encoding="utf-8")

    print(f"Artifact SHA-256: {artifact_sha_before}")
    print(f"Model: {first_record.name} v{first_record.version}")
    print(f"Results: {json_path}")
    print(f"Summary: {md_path}")
    print("")
    for stage, payload in results["stages"].items():
        if "median_ms" in payload:
            print(
                f"{stage}: median {_fmt(payload['median_ms'])} ms "
                f"(p95 {_fmt(payload['p95_ms'])}, n={payload['samples']})"
            )
            continue
        for label, stats in payload.items():
            print(
                f"{stage} / {label}: median {_fmt(stats['median_ms'])} ms "
                f"(p95 {_fmt(stats['p95_ms'])}, n={stats['samples']})"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
