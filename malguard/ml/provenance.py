"""Metric provenance: what class of evidence backs each published number.

M8 exists because the project published one number per model with no way to
tell whether it had been measured, on what, or whether it could be reproduced.
This module makes that explicit and machine-readable.

Evidence classes
----------------

===== ================================================================
Class  Meaning
===== ================================================================
``A``  Independently reproduced in-repo. A committed, re-runnable harness
       produced the number, the harness records the artifact digest it
       ran against, and the result is stored in the repository.
``B``  Reproduced on the original held-out split, but the evidence is
       not durable in-repo (script or output lived outside version
       control, or the split definition is not recorded).
``C``  Recorded at training time and not reproduced since. The value is
       a genuine historical record; it is simply unverified.
``D``  Unsupported or actively misleading. Includes numbers whose *label*
       misdescribes what was measured, and numbers invalidated by a
       known methodological defect.
===== ================================================================

Two things are deliberately **not** implied by a class:

* A high class does not mean the metric is *good*, only that we know what it
  is. A reproduced 0.879 accuracy is an ``A`` fact about a mediocre model.
* A ``C`` metric is not "wrong". It is a record of what training reported.

Binding
-------

:class:`ProvenanceRecord` carries the SHA-256 of both the model artifact and
the sidecar that quotes the metrics. Without that binding, a sidecar can
outlive the artifact it describes and nobody can tell. :func:`verify_binding`
detects exactly that drift.
"""

from __future__ import annotations

import hashlib
import json
import math
import numbers
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

__all__ = [
    "MetricClass",
    "MetricProvenance",
    "ProvenanceRecord",
    "jsonable",
    "sha256_file",
    "sha256_bytes",
    "verify_binding",
    "load_record",
    "load_all_records",
]


def jsonable(value: Any) -> Any:
    """Return a strict-JSON view of ``value``.

    A metric can legitimately be undefined -- FPR on an all-malicious challenge
    set has no true-negative column, so the honest value is ``NaN``. ``NaN`` is
    not valid JSON, and serialising it produces ``NaN`` tokens that strict
    parsers reject (``json.loads`` accepts them, many readers do not). Undefined
    numbers are therefore written as ``null`` rather than dropped or replaced
    with a misleading zero.
    """
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(v) for v in value]
    if value is None or isinstance(value, (str, bool)):
        return value
    if isinstance(value, numbers.Integral):
        return int(value)
    if isinstance(value, numbers.Real):
        number = float(value)
        return number if math.isfinite(number) else None
    item = getattr(value, "item", None)
    if callable(item):
        return jsonable(item())
    return str(value)


class MetricClass(str, Enum):
    """Evidence class for a single metric. See the module docstring."""

    A = "A"
    B = "B"
    C = "C"
    D = "D"

    @property
    def label(self) -> str:
        return {
            "A": "independently reproduced (in-repo harness)",
            "B": "reproduced on original held-out split (evidence not durable)",
            "C": "recorded at training time, not reproduced",
            "D": "unsupported or mislabelled",
        }[self.value]


@dataclass(frozen=True)
class MetricProvenance:
    """Provenance for one metric value."""

    metric: str
    value: float | int | None
    evidence_class: MetricClass
    scope: str
    evidence: str | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["evidence_class"] = self.evidence_class.value
        d["evidence_class_label"] = self.evidence_class.label
        return d


@dataclass
class ProvenanceRecord:
    """Provenance for a whole model sidecar."""

    name: str
    version: str
    model_type: str
    target_analyzer: str
    artifact_sha256: str | None = None
    sidecar_sha256: str | None = None
    artifact_filename: str | None = None
    schema_id: str | None = None
    n_features: int | None = None
    feature_schema_sha256: str | None = None
    trained_at: str | None = None
    random_seed: int | None = None
    split_description: str | None = None
    test_row_count: int | None = None
    metrics: list[MetricProvenance] = field(default_factory=list)
    #: Methodological defects that bias the recorded numbers.
    defects: list[str] = field(default_factory=list)
    #: What would raise a metric's class.
    to_reach_a: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def worst_class(self) -> MetricClass:
        """The weakest class present. A record is only as strong as its worst number."""
        if not self.metrics:
            return MetricClass.D
        order = [MetricClass.D, MetricClass.C, MetricClass.B, MetricClass.A]
        return min(
            (m.evidence_class for m in self.metrics),
            key=order.index,
        )

    def class_counts(self) -> dict[str, int]:
        counts = {c.value: 0 for c in MetricClass}
        for m in self.metrics:
            counts[m.evidence_class.value] += 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "model_type": self.model_type,
            "target_analyzer": self.target_analyzer,
            "artifact_filename": self.artifact_filename,
            "artifact_sha256": self.artifact_sha256,
            "sidecar_sha256": self.sidecar_sha256,
            "schema_id": self.schema_id,
            "n_features": self.n_features,
            "feature_schema_sha256": self.feature_schema_sha256,
            "trained_at": self.trained_at,
            "random_seed": self.random_seed,
            "split_description": self.split_description,
            "test_row_count": self.test_row_count,
            "worst_evidence_class": self.worst_class().value,
            "class_counts": self.class_counts(),
            "metrics": [m.to_dict() for m in self.metrics],
            "defects": list(self.defects),
            "to_reach_a": list(self.to_reach_a),
            "notes": list(self.notes),
        }

    def to_sidecar(self) -> dict[str, Any]:
        """The subset safe to embed in ``models/*.json``.

        Each metric entry carries its own ``value`` as well as its class. That
        matters for metrics that exist *only* as provenance: the per-format
        reproduced figures are deliberately kept out of the sidecar's historical
        ``metrics`` block, so without the value here they would be recorded
        evidence that nothing downstream could read back.
        """
        return {
            "provenance": {
                "artifact_sha256": self.artifact_sha256,
                "schema_id": self.schema_id,
                "n_features": self.n_features,
                "feature_schema_sha256": self.feature_schema_sha256,
                "trained_at": self.trained_at,
                "random_seed": self.random_seed,
                "split_description": self.split_description,
                "test_row_count": self.test_row_count,
                "worst_evidence_class": self.worst_class().value,
                "defects": list(self.defects),
                "to_reach_a": list(self.to_reach_a),
                "metrics": {
                    m.metric: {
                        "value": m.value,
                        "evidence_class": m.evidence_class.value,
                        "scope": m.scope,
                        "evidence": m.evidence,
                        "note": m.note,
                    }
                    for m in self.metrics
                },
            }
        }


# ---------------------------------------------------------------------------
# hashing / binding
# ---------------------------------------------------------------------------


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_binding(
    sidecar_path: Path, artifact_path: Path
) -> tuple[bool, str]:
    """Check that a sidecar's recorded artifact digest matches the artifact.

    Returns ``(ok, detail)``. A sidecar with no ``provenance`` block is
    *unbound*, not *valid* — reported as ``False`` with an explicit reason so it
    is never mistaken for a verified pair.
    """
    if not sidecar_path.exists():
        return False, f"sidecar missing: {sidecar_path.name}"
    if not artifact_path.exists():
        return False, f"artifact missing: {artifact_path.name}"

    data = json.loads(sidecar_path.read_text(encoding="utf-8"))
    recorded = (data.get("provenance") or {}).get("artifact_sha256")
    actual = sha256_file(artifact_path)
    if not recorded:
        return False, (
            f"{sidecar_path.name} has no provenance.artifact_sha256; "
            f"actual artifact digest is {actual[:16]}..."
        )
    if recorded != actual:
        return False, (
            f"artifact digest drift: sidecar records {recorded[:16]}..., "
            f"artifact is {actual[:16]}..."
        )
    return True, f"artifact digest matches ({actual[:16]}...)"


def load_record(sidecar_path: Path) -> ProvenanceRecord:
    """Read a sidecar's embedded provenance into a typed record.

    Tolerates a sidecar with no provenance block by returning a record whose
    metrics are all class ``C`` and whose notes say so, rather than raising.
    """
    data = json.loads(sidecar_path.read_text(encoding="utf-8"))
    prov = data.get("provenance") or {}
    per_metric = prov.get("metrics") or {}
    metrics_block = data.get("metrics") or {}

    # Union, not intersection. Provenance may describe metrics that the
    # sidecar's historical ``metrics`` block does not carry -- the reproduced
    # per-format figures are exactly that case -- and iterating only the
    # historical block would silently drop them.
    names = list(metrics_block)
    names.extend(k for k in per_metric if k not in metrics_block)

    metrics: list[MetricProvenance] = []
    for key in names:
        entry = per_metric.get(key) or {}
        value = metrics_block.get(key, entry.get("value"))
        try:
            cls = MetricClass(entry.get("evidence_class", MetricClass.C.value))
        except ValueError:
            cls = MetricClass.C
        metrics.append(
            MetricProvenance(
                metric=key,
                value=value,
                evidence_class=cls,
                scope=entry.get("scope", "unrecorded"),
                evidence=entry.get("evidence"),
                note=entry.get("note", ""),
            )
        )

    if not prov:
        prov_note = (
            "sidecar carries no provenance block; every metric defaults to class C"
        )
        prov = {"_synthetic": prov_note}

    return ProvenanceRecord(
        name=data.get("name", sidecar_path.stem),
        version=str(data.get("version", "")),
        model_type=data.get("model_type", ""),
        target_analyzer=data.get("target_analyzer", ""),
        artifact_sha256=prov.get("artifact_sha256"),
        sidecar_sha256=sha256_file(sidecar_path),
        artifact_filename=prov.get("artifact_filename"),
        schema_id=prov.get("schema_id"),
        n_features=prov.get("n_features") or len(data.get("feature_names") or []),
        feature_schema_sha256=prov.get("feature_schema_sha256"),
        trained_at=prov.get("trained_at"),
        random_seed=prov.get("random_seed"),
        split_description=prov.get("split_description"),
        test_row_count=prov.get("test_row_count"),
        metrics=metrics,
        defects=list(prov.get("defects") or []),
        to_reach_a=list(prov.get("to_reach_a") or []),
        notes=[n for n in [prov.get("_synthetic")] if n],
    )


def load_all_records(model_dir: Path) -> list[ProvenanceRecord]:
    from malguard.ml.discovery import is_sidecar_name

    return [load_record(p) for p in sorted(model_dir.glob("*.json")) if is_sidecar_name(p)]
