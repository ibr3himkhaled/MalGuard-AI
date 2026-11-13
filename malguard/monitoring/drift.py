"""Model drift detection for MalGuard.

This module implements distribution drift detection for model input features
and prediction scores. It uses the Population Stability Index (PSI) as the
primary metric, with configurable thresholds and minimum sample requirements.

Drift Detection Approach
------------------------
- Input feature drift: PSI on selected stable features
- Prediction score drift: PSI on prediction confidence distributions
- Minimum sample size enforcement to avoid false alarms
- Configurable thresholds per feature/model

Reference Distribution
----------------------
The reference distribution is derived from the model's training data statistics,
recorded in the model sidecar's provenance. For Win64 v0.3.0, the reference
statistics are stored in the sidecar's provenance under ``drift_reference``.

If no valid reference distribution exists, drift detection is disabled for
that model and a warning is logged.

Implementation Notes
--------------------
- Uses streaming statistics (Welford's algorithm) for memory efficiency
- Aggregate statistics only; no raw feature vectors persisted
- Minimum sample size enforced before drift calculation
- Results reported via structured logs and metrics
"""

from __future__ import annotations

import json
import logging
import math
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from malguard.ml.registry.model_registry import ModelRegistry

logger = logging.getLogger(__name__)

# Minimum samples required before drift calculation
MIN_SAMPLES_FOR_DRIFT = 100

# Default PSI thresholds
DEFAULT_PSI_WARNING = 0.1
DEFAULT_PSI_ALERT = 0.2

# Maximum number of stored samples per feature (memory management)
MAX_SAMPLES_PER_FEATURE = 10000


@dataclass
class DriftResult:
    """Result of a drift detection check."""

    feature_name: str
    psi_value: float
    sample_count: int
    reference_stats: dict[str, float]
    current_stats: dict[str, float]
    drift_level: str  # "none", "warning", "alert"
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "feature_name": self.feature_name,
            "psi_value": self.psi_value,
            "sample_count": self.sample_count,
            "reference_stats": self.reference_stats,
            "current_stats": self.current_stats,
            "drift_level": self.drift_level,
            "timestamp": self.timestamp,
        }


class StreamingStats:
    """Welford's online algorithm for streaming mean/variance."""

    def __init__(self):
        self.count = 0
        self.mean = 0.0
        self.m2 = 0.0  # Sum of squared differences from the mean

    def update(self, value: float) -> None:
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        self.m2 += delta * (value - self.mean)

    def update_batch(self, values: list[float]) -> None:
        for v in values:
            self.update(v)

    @property
    def variance(self) -> float:
        if self.count < 2:
            return 0.0
        return self.m2 / (self.count - 1)

    @property
    def std(self) -> float:
        return math.sqrt(self.variance)

    def to_dict(self) -> dict[str, float]:
        return {
            "count": self.count,
            "mean": self.mean,
            "variance": self.variance,
            "std": self.std,
        }

    @classmethod
    def from_dict(cls, data: dict[str, float]) -> "StreamingStats":
        obj = cls()
        obj.count = int(data["count"])
        obj.mean = data["mean"]
        # Reconstruct M2 from variance
        if obj.count > 1:
            obj.m2 = data["variance"] * (obj.count - 1)
        else:
            obj.m2 = 0.0
        return obj


class DriftDetector:
    """Drift detector for model input features and prediction scores."""

    def __init__(
        self,
        model_name: str,
        model_version: str,
        registry: ModelRegistry,
        warning_threshold: float = DEFAULT_PSI_WARNING,
        alert_threshold: float = DEFAULT_PSI_ALERT,
        min_samples: int = MIN_SAMPLES_FOR_DRIFT,
    ):
        self.model_name = model_name
        self.model_version = model_version
        self.registry = registry
        self.warning_threshold = warning_threshold
        self.alert_threshold = alert_threshold
        self.min_samples = min_samples

        # Feature streaming stats (feature_name -> StreamingStats)
        self._feature_stats: dict[str, StreamingStats] = defaultdict(StreamingStats)
        self._lock = threading.Lock()

        # Prediction score stats
        self._prediction_stats = StreamingStats()

        # Reference distributions loaded from model sidecar
        self._reference_stats: dict[str, dict[str, float]] = {}
        self._reference_loaded = False

        # Drift history
        self._drift_history: list[DriftResult] = []

    def _load_reference_distribution(self) -> bool:
        """Load the reference distribution from the model's sidecar.

        Reads the JSON sidecar directly rather than through
        :meth:`ModelRegistry.load`: loading a record deserializes the artifact,
        and the production random forest is 1.4 GB. Drift reference statistics
        are metadata and must never cost a model load.

        A sidecar with no ``provenance.drift_reference`` leaves drift detection
        disabled. That is the honest outcome: without a training-derived
        reference there is nothing to compare against, and inventing one would
        turn "no baseline" into a fabricated stability claim.
        """
        if self._reference_loaded:
            return True

        sidecar = self.registry.model_dir / f"{self.model_name}_v{self.model_version}.json"
        try:
            metadata = json.loads(sidecar.read_text(encoding="utf-8-sig"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            logger.warning(
                "No readable sidecar for %s v%s (%s); drift detection disabled",
                self.model_name,
                self.model_version,
                exc,
            )
            return False

        provenance = metadata.get("provenance") or {}
        drift_ref = provenance.get("drift_reference") or {}
        features = drift_ref.get("features") or {}

        loaded: dict[str, dict[str, float]] = {}
        for feature_name, stats in features.items():
            try:
                normalised = StreamingStats.from_dict(stats).to_dict()
            except (KeyError, TypeError, ValueError) as exc:
                logger.warning(
                    "Invalid drift reference for %s v%s feature %r: %s",
                    self.model_name,
                    self.model_version,
                    feature_name,
                    exc,
                )
                continue
            if normalised["count"] <= 0:
                continue
            loaded[str(feature_name)] = normalised

        if "prediction_score" in drift_ref:
            try:
                loaded["prediction_score"] = StreamingStats.from_dict(
                    drift_ref["prediction_score"]
                ).to_dict()
            except (KeyError, TypeError, ValueError) as exc:
                logger.warning(
                    "Invalid drift reference for %s v%s prediction_score: %s",
                    self.model_name,
                    self.model_version,
                    exc,
                )

        if not loaded:
            logger.warning(
                "No usable drift_reference in sidecar for %s v%s; drift detection disabled",
                self.model_name,
                self.model_version,
            )
            return False

        self._reference_stats.update(loaded)
        self._reference_loaded = True
        logger.info(
            "Loaded drift reference for %s v%s with %d features",
            self.model_name,
            self.model_version,
            len(loaded),
        )
        return True

    def observe_feature(self, feature_name: str, value: float) -> None:
        """Record an observed feature value for drift detection."""
        with self._lock:
            self._feature_stats[feature_name].update(value)

    def observe_prediction_score(self, score: float) -> None:
        """Record a prediction confidence score for drift detection."""
        with self._lock:
            self._prediction_stats.update(score)

    def observe_batch(
        self, features: dict[str, float], prediction_score: Optional[float] = None
    ) -> None:
        """Record a batch of feature values and optional prediction score."""
        with self._lock:
            for name, value in features.items():
                self._feature_stats[name].update(value)
            if prediction_score is not None:
                self._prediction_stats.update(prediction_score)

    def check_drift(self, force: bool = False) -> list[DriftResult]:
        """Check for drift in observed features and prediction scores.

        Returns a list of DriftResult for features with drift above thresholds.
        """
        if not self._load_reference_distribution():
            return []

        with self._lock:
            results = []

            # Check feature drift. Features are gated individually: one sparse
            # feature must not suppress a well-populated one, and a feature with
            # no reference has nothing to compare against.
            for feature_name, ref in self._reference_stats.items():
                if feature_name == "prediction_score":
                    continue
                stats = self._feature_stats.get(feature_name)
                if stats is None:
                    continue
                if not force and stats.count < self.min_samples:
                    continue

                psi = self._calculate_psi(ref, stats.to_dict())
                drift_level = self._classify_drift(psi)

                if drift_level != "none":
                    result = DriftResult(
                        feature_name=feature_name,
                        psi_value=psi,
                        sample_count=stats.count,
                        reference_stats=ref,
                        current_stats=stats.to_dict(),
                        drift_level=drift_level,
                    )
                    results.append(result)

            # Check prediction score drift
            if "prediction_score" in self._reference_stats and (
                force or self._prediction_stats.count >= self.min_samples
            ):
                ref = self._reference_stats["prediction_score"]
                psi = self._calculate_psi(ref, self._prediction_stats.to_dict())
                drift_level = self._classify_drift(psi)

                if drift_level != "none":
                    result = DriftResult(
                        feature_name="prediction_score",
                        psi_value=psi,
                        sample_count=self._prediction_stats.count,
                        reference_stats=ref,
                        current_stats=self._prediction_stats.to_dict(),
                        drift_level=drift_level,
                    )
                    results.append(result)

            # Record in history
            self._drift_history.extend(results)

            # Log and emit metrics
            for result in results:
                logger.warning(
                    "Drift detected for %s v%s: %s (PSI=%.4f, level=%s)",
                    self.model_name,
                    self.model_version,
                    result.feature_name,
                    result.psi_value,
                    result.drift_level,
                )
                from malguard.monitoring.metrics import record_prediction_error

                record_prediction_error("drift_detected")

            return results

    def _calculate_psi(self, ref: dict[str, float], cur: dict[str, float]) -> float:
        """Calculate Population Stability Index (PSI) between two distributions.

        Uses the Gaussian approximation for continuous variables.
        PSI = (mean_cur - mean_ref)² / var_ref + (var_cur/var_ref - 1 - ln(var_cur/var_ref))
        """
        mean_ref = ref.get("mean", 0.0)
        var_ref = ref.get("variance", 1.0)
        mean_cur = cur.get("mean", 0.0)
        var_cur = cur.get("variance", 1.0)

        if var_ref <= 0:
            var_ref = 1.0
        if var_cur <= 0:
            var_cur = 1.0

        # Gaussian PSI formula
        psi = ((mean_cur - mean_ref) ** 2) / var_ref + (
            var_cur / var_ref - 1 - math.log(var_cur / var_ref)
        )
        return max(0.0, psi)

    def _classify_drift(self, psi: float) -> str:
        if psi >= self.alert_threshold:
            return "alert"
        if psi >= self.warning_threshold:
            return "warning"
        return "none"

    def get_status(self) -> dict[str, Any]:
        """Get current drift detector status."""
        with self._lock:
            return {
                "model": f"{self.model_name} v{self.model_version}",
                "reference_loaded": self._reference_loaded,
                "features_tracked": len(self._feature_stats),
                "prediction_samples": self._prediction_stats.count,
                "min_samples": self.min_samples,
                "warning_threshold": self.warning_threshold,
                "alert_threshold": self.alert_threshold,
                "recent_drift": [r.to_dict() for r in self._drift_history[-10:]],
            }


# Global registry of drift detectors
_detectors: dict[str, DriftDetector] = {}
_detectors_lock = threading.Lock()


def get_drift_detector(
    model_name: str,
    model_version: str,
    registry: ModelRegistry,
    warning_threshold: float = DEFAULT_PSI_WARNING,
    alert_threshold: float = DEFAULT_PSI_ALERT,
    min_samples: int = MIN_SAMPLES_FOR_DRIFT,
) -> DriftDetector:
    """Get or create a drift detector for a model."""
    key = f"{model_name}:{model_version}"
    with _detectors_lock:
        if key not in _detectors:
            _detectors[key] = DriftDetector(
                model_name,
                model_version,
                registry,
                warning_threshold=warning_threshold,
                alert_threshold=alert_threshold,
                min_samples=min_samples,
            )
        return _detectors[key]


def record_feature_observation(
    model_name: str, model_version: str, features: dict[str, float]
) -> None:
    """Record observed features for drift detection."""
    from config.settings import settings
    from malguard.ml.registry.model_registry import ModelRegistry

    registry = ModelRegistry(Path(settings.model_dir), production=True)
    detector = get_drift_detector(model_name, model_version, registry)
    for name, value in features.items():
        detector.observe_feature(name, value)


def record_prediction_score(model_name: str, model_version: str, score: float) -> None:
    """Record a prediction confidence score for drift detection."""
    from config.settings import settings
    from malguard.ml.registry.model_registry import ModelRegistry

    registry = ModelRegistry(Path(settings.model_dir), production=True)
    detector = get_drift_detector(model_name, model_version, registry)
    detector.observe_prediction_score(score)


def check_model_drift(model_name: str, model_version: str) -> list[dict[str, Any]]:
    """Check for drift in a specific model.

    Calls :meth:`DriftDetector.check_drift` exactly once. Calling it twice
    duplicated every result and every emitted metric for a single check.
    """
    from config.settings import settings
    from malguard.ml.registry.model_registry import ModelRegistry

    registry = ModelRegistry(Path(settings.model_dir), production=True)
    detector = get_drift_detector(model_name, model_version, registry)
    return [r.to_dict() for r in detector.check_drift()]


def get_drift_status(model_name: str, model_version: str) -> dict[str, Any]:
    """Get drift detector status for a model."""
    from config.settings import settings
    from malguard.ml.registry.model_registry import ModelRegistry

    registry = ModelRegistry(Path(settings.model_dir), production=True)
    detector = get_drift_detector(model_name, model_version, registry)
    return detector.get_status()


def reset_drift_detectors() -> None:
    """Drop all cached detectors (used by tests to isolate state)."""
    with _detectors_lock:
        _detectors.clear()
