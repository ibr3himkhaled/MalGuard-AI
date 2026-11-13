"""Application-level metrics and monitoring for MalGuard.

This module provides a lightweight, dependency-free metrics collection system
for operational observability. It uses only Python standard library and
existing MalGuard components.

Metrics Collected
-----------------
- Analysis requests (total, by file type)
- Analysis completion/failure counts
- Analysis duration (histogram buckets)
- Feature extraction duration (histogram buckets)
- Model inference duration (histogram buckets)
- Model identity/version used
- Prediction errors
- Model loading/registry refresh failures
- Win64/Win32/ELF routing counts
- Refresh generation changes

Design Principles
-----------------
- No external dependencies (no Prometheus client, no StatsD, no OpenTelemetry)
- Minimal overhead: atomic counters, lock-free where possible
- Structured logging integration for audit trail
- Thread-safe using threading.Lock
- Configurable retention and flush intervals
- No secrets, tokens, or sensitive data in metrics
- Metrics collection failures never break inference

Thread Safety
-------------
All counters use threading.Lock for thread safety. Histogram buckets use
thread-local storage where possible to reduce contention.
"""

from __future__ import annotations

import functools
import logging
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Optional

logger = logging.getLogger(__name__)

# Histogram bucket boundaries for duration measurements (in seconds)
DURATION_BUCKETS = (
    0.001,
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
    float("inf"),
)


def _never_fatal(func):
    """Decorator: a metrics write must never fail the operation it observes.

    Telemetry is secondary to detection. If a counter is broken, exhausted or
    monkeypatched by a fault-injection test, the analysis that was being
    measured still has to complete; the failure is logged and swallowed here
    rather than surfaced to the caller. Reads (``get_metrics_snapshot``) are
    not wrapped: an operator asking for a snapshot should hear that it failed.
    """

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except Exception:  # noqa: BLE001 - telemetry must not break detection
            logger.exception(
                "metrics recording failed in %s; continuing without it",
                func.__name__,
            )
            return None

    return wrapper


@dataclass
class Histogram:
    """Thread-safe histogram with fixed bucket boundaries."""

    buckets: list[float] = field(default_factory=lambda: list(DURATION_BUCKETS))
    counts: list[int] = field(default_factory=lambda: [0] * len(DURATION_BUCKETS))
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)

    def observe(self, value: float) -> None:
        with self._lock:
            for i, bound in enumerate(self.buckets):
                if value <= bound:
                    self.counts[i] += 1
                    break

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return {f"le_{bound:.3f}": count for bound, count in zip(self.buckets, self.counts)}

    def reset(self) -> None:
        with self._lock:
            self.counts = [0] * len(self.buckets)


class Counter:
    """Thread-safe counter with optional labels."""

    def __init__(self):
        self._value = 0
        self._lock = threading.Lock()

    def inc(self, value: int = 1) -> None:
        with self._lock:
            self._value += value

    def get(self) -> int:
        with self._lock:
            return self._value

    def reset(self) -> None:
        with self._lock:
            self._value = 0


class LabeledCounter:
    """Thread-safe counter with string labels."""

    def __init__(self):
        self._counts: dict[str, int] = defaultdict(int)
        self._lock = threading.Lock()

    def inc(self, label: str, value: int = 1) -> None:
        with self._lock:
            self._counts[label] += value

    def get(self, label: str) -> int:
        with self._lock:
            return self._counts.get(label, 0)

    def all(self) -> dict[str, int]:
        with self._lock:
            return dict(self._counts)

    def reset(self) -> None:
        with self._lock:
            self._counts.clear()


class MetricsCollector:
    """Central metrics collector for application-level observability.

    Collects aggregate metrics for operational observability without
    external dependencies. All metrics are in-memory; a separate
    exporter (e.g., structured log emitter) can be added to persist
    or forward metrics.
    """

    def __init__(self):
        # Analysis request counters
        self.analysis_requests_total = Counter()
        self.analysis_requests_by_type = LabeledCounter()

        # Analysis outcome counters
        self.analysis_completed_total = Counter()
        self.analysis_failed_total = Counter()
        self.analysis_failed_by_kind = LabeledCounter()

        # Analysis duration
        self.analysis_duration = Histogram()

        # Feature extraction duration
        self.feature_extraction_duration = Histogram()

        # Model inference duration
        self.model_inference_duration = Histogram()

        # Model identity/version used
        self.model_identity_used = LabeledCounter()

        # Prediction errors
        self.prediction_errors_total = Counter()
        self.prediction_errors_by_type = LabeledCounter()

        # Model loading/registry refresh failures
        self.model_load_failures_total = Counter()
        self.registry_refresh_failures_total = Counter()

        # Routing counts by model
        self.win64_routing_total = Counter()
        self.win32_routing_total = Counter()
        self.elf_routing_total = Counter()
        self.universal_routing_total = Counter()
        self.dotnet_routing_total = Counter()
        self.unknown_routing_total = Counter()

        # Refresh generation changes
        self.refresh_generation_changes = Counter()
        self.refresh_generation_current = 0

        # Lock for compound operations
        self._lock = threading.Lock()

    # --- Analysis request/outcome recording ---

    def record_analysis_request(self, file_type: str) -> None:
        self.analysis_requests_total.inc()
        self.analysis_requests_by_type.inc(file_type)

    def record_analysis_completed(self, duration_seconds: float) -> None:
        self.analysis_completed_total.inc()
        self.analysis_duration.observe(duration_seconds)

    def record_analysis_failed(self, error_kind: str) -> None:
        self.analysis_failed_total.inc()
        self.analysis_failed_by_kind.inc(error_kind)

    # --- Feature extraction timing ---

    def record_feature_extraction_duration(self, duration_seconds: float) -> None:
        self.feature_extraction_duration.observe(duration_seconds)

    # --- Model inference timing ---

    def record_model_inference_duration(
        self, duration_seconds: float, model_name: str, model_version: str
    ) -> None:
        self.model_inference_duration.observe(duration_seconds)
        self.model_identity_used.inc(f"{model_name}:{model_version}")

    # --- Model identity/version tracking ---

    def record_model_identity(self, model_name: str, model_version: str) -> None:
        self.model_identity_used.inc(f"{model_name}:{model_version}")

    # --- Prediction errors ---

    def record_prediction_error(self, error_type: str) -> None:
        self.prediction_errors_total.inc()
        self.prediction_errors_by_type.inc(error_type)

    # --- Model loading/refresh failures ---

    def record_model_load_failure(self) -> None:
        self.model_load_failures_total.inc()

    def record_registry_refresh_failure(self) -> None:
        self.registry_refresh_failures_total.inc()

    # --- Routing counts ---

    def record_routing(self, model_family: str) -> None:
        """Record a routing decision by model family."""
        if "win64" in model_family.lower():
            self.win64_routing_total.inc()
        elif "win32" in model_family.lower():
            self.win32_routing_total.inc()
        elif "elf" in model_family.lower():
            self.elf_routing_total.inc()
        elif (
            "universal" in model_family.lower()
            or "xgboost" in model_family.lower()
            or "lightgbm" in model_family.lower()
            or "random_forest" in model_family.lower()
        ):
            self.universal_routing_total.inc()
        elif "dotnet" in model_family.lower():
            self.dotnet_routing_total.inc()
        elif "unknown" in model_family.lower():
            self.unknown_routing_total.inc()

    # --- Refresh generation tracking ---

    def record_refresh_generation_change(self, new_generation: int) -> None:
        with self._lock:
            self.refresh_generation_changes.inc()
            self.refresh_generation_current = new_generation

    # --- Snapshotting ---

    def snapshot(self) -> dict[str, Any]:
        """Return a snapshot of all current metrics."""
        with self._lock:
            return {
                "timestamp": time.time(),
                "analysis_requests": {
                    "total": self.analysis_requests_total.get(),
                    "by_type": self.analysis_requests_by_type.all(),
                },
                "analysis_outcomes": {
                    "completed": self.analysis_completed_total.get(),
                    "failed": self.analysis_failed_total.get(),
                    "failed_by_kind": self.analysis_failed_by_kind.all(),
                },
                "durations": {
                    "analysis_seconds": self.analysis_duration.snapshot(),
                    "feature_extraction_seconds": self.feature_extraction_duration.snapshot(),
                    "model_inference_seconds": self.model_inference_duration.snapshot(),
                },
                "model_identity_used": self.model_identity_used.all(),
                "prediction_errors": {
                    "total": self.prediction_errors_total.get(),
                    "by_type": self.prediction_errors_by_type.all(),
                },
                "model_failures": {
                    "model_load_failures": self.model_load_failures_total.get(),
                    "registry_refresh_failures": self.registry_refresh_failures_total.get(),
                },
                "routing": {
                    "win64": self.win64_routing_total.get(),
                    "win32": self.win32_routing_total.get(),
                    "elf": self.elf_routing_total.get(),
                    "universal": self.universal_routing_total.get(),
                    "dotnet": self.dotnet_routing_total.get(),
                    "unknown": self.unknown_routing_total.get(),
                },
                "refresh": {
                    "generation_changes": self.refresh_generation_changes.get(),
                    "current_generation": self.refresh_generation_current,
                },
            }

    def reset(self) -> None:
        """Reset all counters (for testing)."""
        with self._lock:
            self.analysis_requests_total.reset()
            self.analysis_requests_by_type.reset()
            self.analysis_completed_total.reset()
            self.analysis_failed_total.reset()
            self.analysis_failed_by_kind.reset()
            self.analysis_duration.reset()
            self.feature_extraction_duration.reset()
            self.model_inference_duration.reset()
            self.model_identity_used.reset()
            self.prediction_errors_total.reset()
            self.prediction_errors_by_type.reset()
            self.model_load_failures_total.reset()
            self.registry_refresh_failures_total.reset()
            self.win64_routing_total.reset()
            self.win32_routing_total.reset()
            self.elf_routing_total.reset()
            self.universal_routing_total.reset()
            self.dotnet_routing_total.reset()
            self.unknown_routing_total.reset()
            self.refresh_generation_changes.reset()
            self.refresh_generation_current = 0


# Global metrics collector instance
_metrics_collector: Optional["MetricsCollector"] = None
_metrics_lock = threading.Lock()


def get_metrics_collector() -> "MetricsCollector":
    """Get the global metrics collector instance (singleton)."""
    global _metrics_collector
    with _metrics_lock:
        if _metrics_collector is None:
            _metrics_collector = MetricsCollector()
        return _metrics_collector


def reset_metrics_collector() -> None:
    """Reset the global metrics collector (for testing)."""
    global _metrics_collector
    with _metrics_lock:
        _metrics_collector = None


# Convenience functions for common operations


@_never_fatal
def record_analysis_request(file_type: str) -> None:
    get_metrics_collector().record_analysis_request(file_type)


@_never_fatal
def record_analysis_completed(duration_seconds: float) -> None:
    get_metrics_collector().record_analysis_completed(duration_seconds)


@_never_fatal
def record_analysis_failed(error_kind: str) -> None:
    get_metrics_collector().record_analysis_failed(error_kind)


@_never_fatal
def record_feature_extraction_duration(duration_seconds: float) -> None:
    get_metrics_collector().record_feature_extraction_duration(duration_seconds)


@_never_fatal
def record_model_inference_duration(
    duration_seconds: float, model_name: str, model_version: str
) -> None:
    get_metrics_collector().record_model_inference_duration(
        duration_seconds, model_name, model_version
    )


@_never_fatal
def record_model_identity(model_name: str, model_version: str) -> None:
    get_metrics_collector().record_model_identity(model_name, model_version)


@_never_fatal
def record_prediction_error(error_type: str) -> None:
    get_metrics_collector().record_prediction_error(error_type)


@_never_fatal
def record_model_load_failure() -> None:
    get_metrics_collector().record_model_load_failure()


@_never_fatal
def record_registry_refresh_failure() -> None:
    get_metrics_collector().record_registry_refresh_failure()


@_never_fatal
def record_routing(model_family: str) -> None:
    get_metrics_collector().record_routing(model_family)


@_never_fatal
def record_refresh_generation_change(new_generation: int) -> None:
    get_metrics_collector().record_refresh_generation_change(new_generation)


def get_metrics_snapshot() -> dict[str, Any]:
    """Get a snapshot of all current metrics."""
    return get_metrics_collector().snapshot()


def reset_metrics() -> None:
    """Reset all metrics (for testing)."""
    get_metrics_collector().reset()


# Structured log emitter for metrics (can be called periodically)
def emit_metrics_log() -> None:
    """Emit current metrics as a structured log entry."""
    snapshot = get_metrics_snapshot()
    logger.info("malguard_metrics", extra=snapshot)
