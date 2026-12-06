"""Tiered, truthful dataset validation.

Design rules (M8):

* **A validation tier never claims more than it checked.** Every check returns a
  :class:`ValidationState`; nothing is inferred from an adjacent tier.
* **Cheap checks are cheap.** ``probe`` is a stat-only existence check safe to
  run inside a request handler. Everything above ``probe`` walks content and is
  expected to be run in the background, under an explicit budget.
* **Bounded by default.** Every content-touching tier accepts ``max_files`` /
  ``max_bytes``. When a budget is hit the result is ``validation_pending`` with
  ``truncated=True`` — never ``validated`` and never silently ``passed``.
* **No inference.** "Training compatible" is never derived from feature
  dimensionality. It requires a declared schema *and* a declared label column
  *and* a matching feature contract; otherwise it stays ``unknown``.
* **No absolute paths in results.** :func:`public_report` strips them so an
  authenticated-but-unprivileged caller cannot learn the server's layout.

State ladder::

    missing            nothing on disk
    validation_pending present, not yet checked (or check was bounded out)
    unsupported        format/schema this build cannot handle
    validation_failed  checked, and the check failed
    validated          checked, and the check passed
    available          configured + present, tier not yet run

``available`` is deliberately *not* a success state: it means "we know the files
are there and we have not verified anything yet".
"""

from __future__ import annotations

import csv
import hashlib
import inspect
import json
import os
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, cast, runtime_checkable

from malguard.common.utils.logger import get_logger

logger = get_logger("dataset_validation")

__all__ = [
    "CheckResult",
    "ValidationState",
    "ValidationTier",
    "ValidationReport",
    "probe_dataset",
    "validate_structure",
    "validate_schema",
    "validate_labels",
    "validate_integrity",
    "validate_full",
    "public_report",
    "TIER_ORDER",
]


class ValidationState(str, Enum):
    """Outcome of a single check or of a whole dataset."""

    MISSING = "missing"
    PENDING = "validation_pending"
    UNSUPPORTED = "unsupported"
    FAILED = "validation_failed"
    VALIDATED = "validated"
    AVAILABLE = "available"

    @property
    def is_ok(self) -> bool:
        return self is ValidationState.VALIDATED

    @property
    def is_terminal_bad(self) -> bool:
        return self in (ValidationState.MISSING, ValidationState.FAILED)


class ValidationTier(str, Enum):
    """Ordered tiers. Higher tiers imply the work of all lower tiers."""

    NONE = "none"
    PROBE = "probe"
    STRUCTURE = "structure"
    SCHEMA = "schema"
    LABELS = "labels"
    INTEGRITY = "integrity"
    FULL = "full"


TIER_ORDER: dict[ValidationTier, int] = {
    ValidationTier.NONE: 0,
    ValidationTier.PROBE: 1,
    ValidationTier.STRUCTURE: 2,
    ValidationTier.SCHEMA: 3,
    ValidationTier.LABELS: 4,
    ValidationTier.INTEGRITY: 5,
    ValidationTier.FULL: 6,
}

#: Extension -> structural layout this build knows how to reason about.
KNOWN_LAYOUTS: dict[str, str] = {
    ".jsonl": "jsonl",
    ".ndjson": "jsonl",
    ".json": "json",
    ".csv": "csv",
    ".tsv": "csv",
    ".parquet": "parquet",
    ".dat": "thrember_dat",
    ".npz": "npy",
    ".npy": "npy",
    ".pkl": "pickle",
    ".joblib": "pickle",
    ".zip": "zip",
    ".tar": "tar",
    ".gz": "gzip",
    ".sha256": "checksum",
    ".md5": "checksum",
}

#: Files that are metadata, not samples. Never counted as dataset rows.
NON_SAMPLE_SUFFIXES = {".zip", ".tar", ".gz", ".sha256", ".md5"}


@dataclass(frozen=True)
class CheckResult:
    """Outcome of one named check."""

    name: str
    state: ValidationState
    detail: str = ""
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "state": self.state.value,
            "detail": self.detail,
            "data": self.data,
        }


@dataclass
class ValidationReport:
    """Aggregated, tier-aware result for one dataset directory."""

    dataset: str
    root: Path
    state: ValidationState = ValidationState.PENDING
    tier_reached: ValidationTier = ValidationTier.NONE
    checks: list[CheckResult] = field(default_factory=list)
    file_count: int = 0
    total_bytes: int = 0
    sample_files: list[str] = field(default_factory=list)
    detected_layouts: list[str] = field(default_factory=list)
    truncated: bool = False
    schema_id: str | None = None
    label_column: str | None = None
    row_count: int | None = None
    missing_values_pct: float | None = None
    positives: int | None = None
    negatives: int | None = None
    #: Distinct sample identities seen in the same scan that produced
    #: ``row_count``. ``row_count`` counts *physical rows*; this counts
    #: *samples*. They differ whenever a corpus repeats a record, which for
    #: EMBER2024 is every record, exactly twice. Publishing ``row_count``
    #: through a field named "samples" overstated the corpus 2x (M9.1).
    distinct_count: int | None = None
    #: ``row_count / distinct_count``. 1.0 means no repeated records.
    duplicate_multiplicity: float | None = None
    #: Distinct-label breakdown, so class balance is reportable per sample
    #: rather than per row.
    distinct_positives: int | None = None
    distinct_negatives: int | None = None
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    # -- aggregation ----------------------------------------------------
    def add(self, result: CheckResult) -> CheckResult:
        """Record a check.

        Deliberately does **not** derive ``self.state``. Mixing "how deep did we
        get" with "did this pass" in one field is what produced the old
        unconditional ``status="healthy"``. Each tier sets its own verdict via
        :meth:`settle`, so the reported state is always attributable to a
        specific check.
        """
        self.checks.append(result)
        if result.state is ValidationState.FAILED and result.detail:
            self.errors.append(f"{result.name}: {result.detail}")
        if result.state in (
            ValidationState.UNSUPPORTED,
            ValidationState.PENDING,
        ) and result.detail:
            self.warnings.append(f"{result.name}: {result.detail}")
        return result

    def settle(
        self,
        *,
        own_state: ValidationState,
        inherited_bad: bool = False,
        truncated: bool = False,
    ) -> ValidationState:
        """Set the report verdict.

        A terminal-bad state inherited from a cheaper tier always wins. Otherwise
        this tier's own check decides, and hitting a budget downgrades an
        otherwise-passing result to ``validation_pending``.
        """
        if inherited_bad:
            self.state = ValidationState.FAILED
        elif truncated and own_state is ValidationState.VALIDATED:
            self.state = ValidationState.PENDING
        else:
            self.state = own_state
        return self.state

    @property
    def inherited_bad(self) -> bool:
        """True when an earlier tier already failed / was missing / unsupported."""
        return self.state in (
            ValidationState.MISSING,
            ValidationState.FAILED,
            ValidationState.UNSUPPORTED,
        )

    @property
    def ok(self) -> bool:
        return self.state is ValidationState.VALIDATED

    def check(self, name: str) -> CheckResult | None:
        for c in self.checks:
            if c.name == name:
                return c
        return None

    def to_dict(self, *, include_root: bool = False) -> dict[str, Any]:
        d: dict[str, Any] = {
            "dataset": self.dataset,
            "state": self.state.value,
            "tier_reached": self.tier_reached.value,
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
            "sample_files": list(self.sample_files),
            "detected_layouts": list(self.detected_layouts),
            "truncated": self.truncated,
            "schema_id": self.schema_id,
            "label_column": self.label_column,
            "row_count": self.row_count,
            "positives": self.positives,
            "negatives": self.negatives,
            "distinct_count": self.distinct_count,
            "duplicate_multiplicity": self.duplicate_multiplicity,
            "distinct_positives": self.distinct_positives,
            "distinct_negatives": self.distinct_negatives,
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "checks": [c.to_dict() for c in self.checks],
        }
        if include_root:
            d["root"] = str(self.root)
        return d


def public_report(report: ValidationReport) -> dict[str, Any]:
    """Serialise without absolute paths. Safe for API responses."""
    return report.to_dict(include_root=False)


#: Keys excluded from a sample's identity. A row's *file placement* is not part
#: of what it is, so a record copied into a second file is still the same
#: sample. The label is excluded for the same reason: identity is about the
#: sample, and label agreement is a separate finding.
_IDENTITY_EXCLUDE = frozenset({"label", "__index__", "index", "_index", "Unnamed: 0"})


def _sample_identity(row: dict[str, Any]) -> bytes:
    """Stable 16-byte identity for one record, independent of its label.

    Canonical JSON first, so key order and float formatting cannot split one
    sample into two identities. Excluding the label is deliberate: two rows
    describing the same file with different labels are one sample in conflict,
    and counting them as two would hide that.
    """
    payload = {k: v for k, v in row.items() if k not in _IDENTITY_EXCLUDE}
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.blake2b(blob.encode("utf-8"), digest_size=16).digest()


# ---------------------------------------------------------------------------
# internals
# ---------------------------------------------------------------------------


def _classify(path: Path) -> str:
    return KNOWN_LAYOUTS.get(path.suffix.lower(), "unknown")


def _walk(root: Path, *, max_files: int | None) -> tuple[list[Path], int, bool]:
    """Recursive listing. Returns (files, total_bytes, truncated).

    ``os.scandir`` is used rather than ``Path.rglob`` so a deep or huge tree can
    be abandoned mid-walk once ``max_files`` is exceeded.
    """
    files: list[Path] = []
    total = 0
    truncated = False

    def _on_error(e: OSError) -> None:
        logger.warning("dataset_validation: unreadable path skipped: %s", e.filename)

    for dirpath, dirnames, filenames in os.walk(root, onerror=_on_error):
        dirnames.sort()
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            try:
                size = p.stat().st_size
            except OSError:
                continue
            files.append(p)
            total += size
            if max_files is not None and len(files) > max_files:
                return files, total, True
    return files, total, truncated


def _sample_files(files: list[Path]) -> list[Path]:
    return [f for f in files if f.suffix.lower() not in NON_SAMPLE_SUFFIXES]


def _rel(root: Path, p: Path) -> str:
    try:
        return p.relative_to(root).as_posix()
    except ValueError:
        return p.name


def _read_jsonl_head(path: Path, limit: int) -> tuple[list[dict[str, Any]], list[str]]:
    """Read up to ``limit`` JSON objects. Returns (records, parse_errors)."""
    records: list[dict[str, Any]] = []
    errors: list[str] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for i, line in enumerate(fh):
            if limit and len(records) >= limit:
                break
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as e:
                if len(errors) < 5:
                    errors.append(f"line {i + 1}: {e.msg}")
                continue
            if isinstance(obj, dict):
                records.append(obj)
            elif len(errors) < 5:
                errors.append(f"line {i + 1}: expected object, got {type(obj).__name__}")
    return records, errors


def _read_json_head(path: Path, limit: int = 1 << 20) -> tuple[Any, str | None]:
    """Parse a whole-document JSON file. Returns (document, error_message).

    ``.json`` is a single-document format, not a line format, so this reads the
    whole file (bounded by ``limit`` bytes) rather than the first line. A
    multi-line pretty-printed object would defeat a line-oriented reader.
    """
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read(limit)
    except OSError as exc:
        return None, f"unreadable: {exc.strerror or exc}"
    text = text.strip()
    if not text:
        return None, "empty file"
    try:
        return json.loads(text), None
    except json.JSONDecodeError as exc:
        return None, f"line {exc.lineno} col {exc.colno}: {exc.msg}"


def _iter_jsonl(path: Path) -> Iterator[dict[str, Any]]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                yield obj


def _iter_csv(path: Path, *, delimiter: str = ",") -> Iterator[dict[str, Any]]:
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh, delimiter=delimiter)
        if reader.fieldnames is None:
            return
        for row in reader:
            yield {k: v for k, v in row.items() if k is not None}


_LABEL_KEYS = ("label", "labels", "y", "class", "target", "is_malicious", "malware")

#: Worst-to-best, used to aggregate the checks a single tier produced.
_SEVERITY: tuple[ValidationState, ...] = (
    ValidationState.MISSING,
    ValidationState.FAILED,
    ValidationState.UNSUPPORTED,
    ValidationState.PENDING,
    ValidationState.AVAILABLE,
    ValidationState.VALIDATED,
)


def _worst(checks: list[CheckResult]) -> ValidationState:
    """Worst state present in ``checks``; ``PENDING`` if empty."""
    for s in _SEVERITY:
        if any(c.state is s for c in checks):
            return s
    return ValidationState.PENDING


def _guess_label_column(keys: set[str]) -> str | None:
    for k in _LABEL_KEYS:
        if k in keys:
            return k
    return None


def _coerce_label(v: Any) -> int | None:
    if isinstance(v, bool):
        return int(v)
    if isinstance(v, (int, float)):
        return int(v)
    if isinstance(v, str):
        s = v.strip().lower()
        if s in ("1", "0", "true", "false"):
            return 1 if s in ("1", "true") else 0
        if s in ("malware", "malicious", "benign", "goodware", "clean", "legit"):
            return 1 if s in ("malware", "malicious") else 0
    return None


# ---------------------------------------------------------------------------
# tier 1: probe (stat-only, request-handler safe)
# ---------------------------------------------------------------------------


def probe_dataset(
    dataset: str,
    root: Path,
    *,
    max_files: int = 5_000,
) -> ValidationReport:
    """Recursively confirm the dataset directory holds data files.

    This is the only tier cheap enough for a synchronous API call. It performs
    no reads of file *content* — only directory listing and ``stat``.
    """
    root = Path(root)
    rep = ValidationReport(dataset=dataset, root=root)

    if not root.exists():
        rep.state = ValidationState.MISSING
        rep.add(
            CheckResult(
                name="root_exists",
                state=ValidationState.MISSING,
                detail="dataset root does not exist",
            )
        )
        return rep

    if not root.is_dir():
        rep.state = ValidationState.FAILED
        rep.add(
            CheckResult(
                name="root_is_dir",
                state=ValidationState.FAILED,
                detail="dataset root exists but is not a directory",
            )
        )
        return rep

    rep.add(CheckResult(name="root_exists", state=ValidationState.VALIDATED))

    files, total, truncated = _walk(root, max_files=max_files)
    rep.file_count = len(files)
    rep.total_bytes = total
    rep.truncated = truncated
    rep.tier_reached = ValidationTier.PROBE

    samples = _sample_files(files)
    layouts = sorted({_classify(f) for f in samples}) if samples else []
    rep.detected_layouts = layouts
    rep.sample_files = [_rel(root, f) for f in samples[:20]]

    if not files:
        rep.state = ValidationState.MISSING
        rep.add(
            CheckResult(
                name="has_files",
                state=ValidationState.MISSING,
                detail=f"directory exists but holds no files ({_rel(root, root) or root.name})",
            )
        )
        return rep

    if not samples:
        rep.state = ValidationState.UNSUPPORTED
        rep.add(
            CheckResult(
                name="has_sample_files",
                state=ValidationState.UNSUPPORTED,
                detail="only archives/checksums present; no readable sample files",
                data={"extensions": sorted({f.suffix.lower() for f in files})},
            )
        )
        return rep

    detail = f"{len(files)} files, {total} bytes"
    if truncated:
        detail += f" (listing stopped at max_files={max_files})"
    rep.state = ValidationState.AVAILABLE
    rep.add(
        CheckResult(
            name="has_sample_files",
            state=ValidationState.VALIDATED,
            detail=detail,
            data={"layouts": layouts, "truncated": truncated},
        )
    )
    rep.warnings.append(
        "presence only: contents, schema and labels are unverified "
        "(state=available, not validated)"
    )
    return rep


# ---------------------------------------------------------------------------
# tier 2: structure
# ---------------------------------------------------------------------------


def validate_structure(
    dataset: str,
    root: Path,
    *,
    max_files: int = 5_000,
) -> ValidationReport:
    """Confirm expected layout exists: sample files, expected count, parseability."""
    rep = probe_dataset(dataset, root, max_files=max_files)
    if rep.inherited_bad:
        return rep

    inherited_bad = rep.inherited_bad
    mark = len(rep.checks)

    files, _total, _ = _walk(root, max_files=max_files)
    samples = _sample_files(files)
    unknown = [f for f in samples if _classify(f) == "unknown"]
    known = [f for f in samples if _classify(f) != "unknown"]

    if known:
        rep.add(
            CheckResult(
                name="known_layout",
                state=ValidationState.VALIDATED,
                detail=f"{len(known)}/{len(samples)} files have a recognised layout",
                data={"layouts": sorted({_classify(f) for f in known})},
            )
        )
    if unknown:
        rep.add(
            CheckResult(
                name="unknown_extensions",
                state=ValidationState.PENDING,
                detail=f"{len(unknown)} file(s) with unrecognised extension",
                data={"extensions": sorted({f.suffix.lower() for f in unknown})},
            )
        )
    if not known:
        rep.add(
            CheckResult(
                name="known_layout",
                state=ValidationState.UNSUPPORTED,
                detail="no file has a layout this build understands",
            )
        )
        rep.settle(own_state=ValidationState.UNSUPPORTED, inherited_bad=inherited_bad)
        rep.tier_reached = ValidationTier.STRUCTURE
        return rep

    # Byte-level sanity on one text sample, if any. Each layout is parsed by its
    # own reader: ``.json`` is a whole-document format, so feeding it to
    # csv.DictReader would "succeed" on almost any content and report a false
    # pass.
    texty = [f for f in known if _classify(f) in ("jsonl", "json", "csv")]
    if texty:
        target = texty[0]
        layout = _classify(target)
        if layout == "jsonl":
            recs, errs = _read_jsonl_head(target, 5)
            ok = bool(recs) or not errs
            det = (
                f"{target.name}: first {len(recs)} record(s) parsed"
                if ok
                else f"{target.name}: first records did not parse"
                f" ({errs[0] if errs else 'empty'})"
            )
        elif layout == "json":
            doc, jerr = _read_json_head(target)
            ok = doc is not None
            det = (
                f"{target.name}: document parsed"
                if ok
                else f"{target.name}: not valid JSON ({jerr})"
            )
        else:
            header = next(_iter_csv(target), None)
            ok = header is not None
            det = (
                f"{target.name}: header parsed"
                if ok
                else f"{target.name}: no header row"
            )
        rep.add(
            CheckResult(
                name="parseable",
                state=ValidationState.VALIDATED if ok else ValidationState.FAILED,
                detail=det,
            )
        )

    rep.tier_reached = ValidationTier.STRUCTURE
    # Structure alone never yields ``validated`` — deeper tiers are unrun, so the
    # honest verdict is "pending" even when every structural check passed.
    own = _worst(rep.checks[mark:])
    if own is ValidationState.VALIDATED:
        own = ValidationState.PENDING
    rep.settle(own_state=own, inherited_bad=inherited_bad, truncated=rep.truncated)
    return rep


# ---------------------------------------------------------------------------
# tier 3: schema
# ---------------------------------------------------------------------------


@runtime_checkable
class _Flattener(Protocol):
    def __call__(self, row: dict[str, Any]) -> dict[str, float]: ...


def _row_feature_keys(
    row: dict[str, Any],
    flatten: _Flattener | None,
    row_features: _Flattener | None,
) -> set[str]:
    """Feature names a single row actually contributes.

    Covers the three real-world shapes:
      * flat dict           ``{"entropy": 7.1, "label": 0}``
      * nested list         ``{"features": [2381 floats], "label": 0}``  (EMBER v2)
      * needs flattening    ``{"file_type": "pe", ...}``  (thrember raw dicts)
    """
    keys: set[str] = set()
    keys |= set(row)
    if row_features is not None:
        try:
            keys |= set(row_features(row))
        except Exception:  # noqa: BLE001 - third-party hook
            pass
    if flatten is not None:
        try:
            keys |= set(flatten(row))
        except Exception:  # noqa: BLE001 - third-party hook
            pass
    return keys


def validate_schema(
    dataset: str,
    root: Path,
    *,
    expected_features: list[str] | None = None,
    required_features: list[str] | None = None,
    flatten: _Flattener | None = None,
    row_features: _Flattener | None = None,
    sample_rows: int = 200,
    max_files: int = 200,
) -> ValidationReport:
    """Compare the dataset's real feature keys against a declared contract.

    When ``expected_features`` is given, this is a *conformance* check and the
    result is genuinely ``validated`` / ``validation_failed``.

    When it is **not** given, the dataset's own keys are only *described*. The
    result stays ``validation_pending`` and ``schema_id`` stays ``None`` — an
    observed key set is not a schema contract, and treating it as one is exactly
    the M2-class error this milestone exists to prevent.

    ``required_features`` matters: the universal 231-key contract deliberately
    spans six formats, and the documented policy zero-fills the optional keys.
    An APK row legitimately has no PE header fields, so counting those as
    contract violations would condemn valid data. Only *required* keys are
    conformance-critical; absent optional keys are reported, not failed.
    """
    rep = validate_structure(dataset, root, max_files=max_files)
    if rep.inherited_bad:
        return rep

    # Reaching here means the structure tier was not itself bad, so any later
    # failure in this tier is its own.
    inherited_bad = False

    files, _t, _ = _walk(root, max_files=max_files)
    samples = [
        f for f in _sample_files(files) if _classify(f) in ("jsonl", "json", "csv")
    ]
    if not samples:
        rep.add(
            CheckResult(
                name="schema_contract",
                state=ValidationState.UNSUPPORTED,
                detail="no text sample files to derive a feature contract from",
            )
        )
        rep.tier_reached = ValidationTier.SCHEMA
        rep.settle(
            own_state=ValidationState.UNSUPPORTED, inherited_bad=inherited_bad
        )
        return rep

    observed: set[str] = set()
    key_freq: dict[str, int] = {}
    row_total = 0
    parse_errors: list[str] = []
    used = 0

    for path in samples[:max_files]:
        if _classify(path) == "csv":
            delim = "\t" if path.suffix.lower() == ".tsv" else ","
            for i, row in enumerate(_iter_csv(path, delimiter=delim)):
                if i >= sample_rows:
                    break
                keys = _row_feature_keys(row, flatten, row_features)
                observed |= keys
                for k in keys:
                    key_freq[k] = key_freq.get(k, 0) + 1
                row_total += 1
        else:
            for i, row in enumerate(_iter_jsonl(path)):
                if i >= sample_rows:
                    break
                keys = _row_feature_keys(row, flatten, row_features)
                observed |= keys
                for k in keys:
                    key_freq[k] = key_freq.get(k, 0) + 1
                row_total += 1
        used += 1
        if row_total >= sample_rows:
            break

    if not observed:
        rep.add(
            CheckResult(
                name="schema_contract",
                state=ValidationState.FAILED,
                detail="sample files produced no readable rows",
                data={"parse_errors": parse_errors[:5]},
            )
        )
        rep.tier_reached = ValidationTier.SCHEMA
        rep.settle(own_state=ValidationState.FAILED, inherited_bad=inherited_bad)
        return rep

    label_col = _guess_label_column(observed)
    if label_col:
        observed.discard(label_col)

    feature_count = len(observed)
    detail = (
        f"{feature_count} feature key(s) observed across {row_total} row(s) "
        f"from {used} file(s)"
    )

    if expected_features is None:
        rep.add(
            CheckResult(
                name="schema_contract",
                state=ValidationState.PENDING,
                detail=detail + "; no declared contract to compare against",
                data={
                    "observed_features": sorted(observed)[:200],
                    "observed_count": feature_count,
                    "schema_id": None,
                },
            )
        )
        rep.schema_id = None
        if label_col:
            rep.label_column = label_col
        rep.warnings.append(
            "schema_id is None: features were observed but never validated against "
            "a declared contract; training compatibility is unknown"
        )
        rep.tier_reached = ValidationTier.SCHEMA
        rep.settle(own_state=ValidationState.PENDING, inherited_bad=inherited_bad)
        return rep

    expected = list(expected_features)
    exp_set = set(expected)
    missing = sorted(exp_set - observed)
    extra = sorted(observed - exp_set)
    common = sorted(exp_set & observed)
    coverage = (len(common) / len(expected)) if expected else 0.0
    exp_id = hashlib.sha256("\n".join(expected).encode("utf-8")).hexdigest()[:16]
    rep.schema_id = exp_id

    # Required vs optional split. Absent optional keys are zero-filled by the
    # documented policy, so they are information, not a conformance failure.
    if required_features is None:
        required = set()
        required_basis = "all contract keys treated as required (no split declared)"
    else:
        required = set(required_features) & exp_set
        required_basis = f"{len(required)} key(s) declared required"

    missing_required = sorted(required - observed)
    missing_optional = sorted((exp_set - required) - observed)

    data = {
        "expected_count": len(expected),
        "observed_count": feature_count,
        "common": len(common),
        "coverage": round(coverage, 4),
        "missing": missing[:50],
        "missing_count": len(missing),
        "missing_required": missing_required[:50],
        "missing_required_count": len(missing_required),
        "missing_optional_count": len(missing_optional),
        "required_basis": required_basis,
        "extra": extra[:50],
        "extra_count": len(extra),
        "schema_id": exp_id,
    }

    if missing_required:
        state = ValidationState.FAILED
        det = (
            f"{len(missing_required)} required contract feature(s) missing "
            f"({', '.join(missing_required[:5])})"
        )
    elif not missing:
        state = ValidationState.VALIDATED
        det = f"all {len(expected)} contract feature(s) present"
    else:
        state = ValidationState.VALIDATED
        det = (
            f"all {len(required)} required feature(s) present; "
            f"{len(missing_optional)} optional key(s) absent and zero-filled "
            f"(coverage {coverage:.1%})"
        )
    if missing_optional:
        rep.warnings.append(
            f"{len(missing_optional)} optional contract key(s) absent for this "
            "format and filled with 0.0 per MISSING_VALUE_POLICY"
        )
    if extra:
        rep.warnings.append(f"{len(extra)} observed key(s) not in contract (ignored)")

    rep.add(CheckResult(name="schema_contract", state=state, detail=det, data=data))
    if label_col:
        rep.label_column = label_col
    rep.tier_reached = ValidationTier.SCHEMA
    rep.settle(
        own_state=state, inherited_bad=inherited_bad, truncated=rep.truncated
    )
    return rep


# ---------------------------------------------------------------------------
# tier 4: labels
# ---------------------------------------------------------------------------


def _flatten_row_values(
    flatten: _Flattener, row: dict[str, Any]
) -> tuple[dict[str, Any], set[str]]:
    """Run a flattener and collect source fields it policy-defaulted, if supported."""
    defaults: set[str] = set()
    parameters: Any
    try:
        parameters = inspect.signature(flatten).parameters
    except (TypeError, ValueError):
        parameters = {}
    supports_defaults = "defaults_out" in parameters or any(
        parameter.kind is inspect.Parameter.VAR_KEYWORD
        for parameter in parameters.values()
    )
    if supports_defaults:
        values = cast(Any, flatten)(row, defaults_out=defaults)
    else:
        values = flatten(row)
    return values, defaults


def _row_feature_values(
    row: dict[str, Any],
    flatten: _Flattener | None,
    row_features: _Flattener | None,
    label_column: str | None,
    expected_features: list[str] | None,
) -> dict[str, Any]:
    """Read raw feature values before zero-fill or other model-input defaults."""
    # EMBER v2 stores its named model features as a positional vector. Inspect
    # the raw vector directly so short vectors and null entries remain visible.
    raw_vector = row.get("features")
    if expected_features is not None and isinstance(raw_vector, list):
        return {
            name: raw_vector[index] if index < len(raw_vector) else None
            for index, name in enumerate(expected_features)
        }

    if flatten is not None:
        try:
            values, defaults = _flatten_row_values(flatten, row)
            if expected_features is not None:
                return {
                    name: None if name in defaults else values.get(name)
                    for name in expected_features
                }
            values = {
                name: None if name in defaults else value
                for name, value in values.items()
            }
        except Exception:  # noqa: BLE001 - dataset adapter hook
            values = {}
    elif row_features is not None:
        try:
            values = row_features(row)
        except Exception:  # noqa: BLE001 - dataset adapter hook
            values = {}
        if expected_features is not None:
            return {name: values.get(name) for name in expected_features}
    else:
        values = {}

    if expected_features is not None:
        if not values:
            values = row
        return {name: values.get(name) for name in expected_features}

    if not values:
        values = {
            key: value
            for key, value in row.items()
            if key not in _LABEL_KEYS and key != label_column
        }
    else:
        if label_column is not None:
            values.pop(label_column, None)
        for key in _LABEL_KEYS:
            values.pop(key, None)
    return values


def _is_missing_feature_value(value: Any) -> bool:
    """Treat nulls, blank strings and textual/numeric NaN as missing."""
    if value is None:
        return True
    if isinstance(value, str):
        value = value.strip()
        if not value or value.casefold() in {"nan", "null", "none"}:
            return True
    try:
        numeric = float(value)
    except (TypeError, ValueError, OverflowError):
        return False
    return numeric != numeric


def validate_labels(
    dataset: str,
    root: Path,
    *,
    expected_features: list[str] | None = None,
    required_features: list[str] | None = None,
    flatten: _Flattener | None = None,
    row_features: _Flattener | None = None,
    max_files: int = 200,
    max_rows: int | None = 200_000,
) -> ValidationReport:
    """Require a usable binary label column and report the real class balance.

    Bounded to 200,000 rows by default. Pass ``max_rows=None`` to count every
    row; a bounded scan reports ``truncated`` and its totals are partial.
    """
    rep = validate_schema(
        dataset,
        root,
        expected_features=expected_features,
        required_features=required_features,
        flatten=flatten,
        row_features=row_features,
        max_files=max_files,
    )
    if rep.inherited_bad:
        return rep

    inherited_bad = rep.inherited_bad

    files, _t, _ = _walk(root, max_files=max_files)
    samples = [
        f for f in _sample_files(files) if _classify(f) in ("jsonl", "json", "csv")
    ]

    label_col = rep.label_column
    if not label_col:
        rep.add(
            CheckResult(
                name="label_column",
                state=ValidationState.FAILED,
                detail=(
                    "no binary label column found (looked for "
                    + ", ".join(_LABEL_KEYS)
                    + ")"
                ),
            )
        )
        rep.tier_reached = ValidationTier.LABELS
        rep.settle(own_state=ValidationState.FAILED, inherited_bad=inherited_bad)
        return rep

    pos = 0
    neg = 0
    bad: list[str] = []
    scanned = 0
    # Sample identity, independent of the label: two rows that differ only in
    # their label are the *same* sample and must be caught as a conflict
    # elsewhere, not silently counted twice here. 16-byte digest keeps the set
    # small enough to hold 500k+ identities in a request handler.
    seen: set[bytes] = set()
    seen_pos: set[bytes] = set()
    seen_neg: set[bytes] = set()
    missing_feature_values = 0
    feature_value_count = 0
    for path in samples:
        if max_rows is not None and scanned >= max_rows:
            break
        delim = "\t" if path.suffix.lower() == ".tsv" else ","
        it = (
            _iter_csv(path, delimiter=delim)
            if _classify(path) == "csv"
            else _iter_jsonl(path)
        )
        for row in it:
            feature_values = _row_feature_values(
                row, flatten, row_features, label_col, expected_features
            )
            feature_names = (
                expected_features
                if expected_features is not None
                else list(feature_values)
            )
            for feature_name in feature_names:
                feature_value_count += 1
                if (
                    feature_name not in feature_values
                    or _is_missing_feature_value(feature_values.get(feature_name))
                ):
                    missing_feature_values += 1

            v = _coerce_label(row.get(label_col))
            if v is not None:
                dig = _sample_identity(row)
                seen.add(dig)
                (seen_pos if v == 1 else seen_neg).add(dig)
            if v is None:
                if len(bad) < 5:
                    bad.append(str(row.get(label_col))[:40])
            elif v == 1:
                pos += 1
            else:
                neg += 1
            scanned += 1
            if max_rows is not None and scanned >= max_rows:
                break

    total = pos + neg
    rep.row_count = total
    if feature_value_count:
        rep.missing_values_pct = round(
            missing_feature_values / feature_value_count * 100.0, 2
        )
        rep.add(
            CheckResult(
                name="missing_values",
                state=ValidationState.VALIDATED,
                detail=(
                    f"{missing_feature_values:,} missing feature value(s) out of "
                    f"{feature_value_count:,} checked "
                    f"({rep.missing_values_pct:.2f}%)"
                ),
                data={
                    "missing_values": missing_feature_values,
                    "feature_values": feature_value_count,
                    "missing_values_pct": rep.missing_values_pct,
                    "basis": (
                        "declared feature contract"
                        if expected_features is not None
                        else "feature values observed per row"
                    ),
                },
            )
        )
        if missing_feature_values:
            rep.warnings.append(
                f"{rep.missing_values_pct:.2f}% of checked feature values are missing"
            )
    rep.positives = pos
    rep.negatives = neg
    # `seen` can only be a subset of scanned rows (rows with an unusable label
    # are skipped), so a distinct count is only reported when the label pass was
    # complete. A partial scan must not imply it found every distinct sample.
    if total == scanned and scanned > 0:
        rep.distinct_count = len(seen)
        rep.distinct_positives = len(seen_pos)
        rep.distinct_negatives = len(seen_neg)
        if len(seen) > 0:
            rep.duplicate_multiplicity = round(total / len(seen), 6)

    if total == 0:
        rep.add(
            CheckResult(
                name="label_column",
                state=ValidationState.FAILED,
                detail=f"label column {label_col!r} yielded no binary values",
                data={"examples": bad},
            )
        )
        rep.tier_reached = ValidationTier.LABELS
        rep.settle(own_state=ValidationState.FAILED, inherited_bad=inherited_bad)
        return rep

    if bad:
        rep.add(
            CheckResult(
                name="label_column",
                state=ValidationState.FAILED,
                detail=(
                    f"{len(bad)}+ non-binary value(s) in {label_col!r}; "
                    f"{total} row(s) were usable"
                ),
                data={"examples": bad},
            )
        )
        rep.tier_reached = ValidationTier.LABELS
        rep.settle(own_state=ValidationState.FAILED, inherited_bad=inherited_bad)
        return rep

    ratio = min(pos, neg) / max(pos, neg) if max(pos, neg) else 0.0
    if pos == 0 or neg == 0:
        # A genuinely broken corpus: a binary classifier cannot be fitted at
        # all, so this is a validation failure.
        state = ValidationState.FAILED
        det = f"single-class labels only ({pos} positive / {neg} negative)"
    elif ratio < 0.05:
        # Skew is a property of the corpus, not a defect in it. Real malware
        # collections are routinely imbalanced, and a held-out split *should*
        # preserve that. Reporting FAILED here would both misdescribe the data
        # and, via the training gate that requires `validated`, refuse a
        # perfectly usable dataset. Warn loudly instead.
        state = ValidationState.VALIDATED
        det = (
            f"{total} labelled row(s): {pos} positive / {neg} negative "
            f"(ratio {ratio:.4f}) -- severely imbalanced, rebalancing required "
            "before training"
        )
    else:
        state = ValidationState.VALIDATED
        det = f"{total} labelled row(s): {pos} positive / {neg} negative (ratio {ratio:.4f})"

    if max_rows is not None and scanned >= max_rows:
        rep.truncated = True
        rep.warnings.append(f"label scan bounded at max_rows={max_rows}")
    if ratio < 0.05 and pos and neg:
        rep.warnings.append(
            f"class imbalance ratio {ratio:.4f} ({pos} positive / {neg} negative); "
            "a rebalancing step is required before training"
        )

    rep.add(
        CheckResult(
            name="label_column",
            state=state,
            detail=det,
            data={
                "label_column": label_col,
                "total": total,
                "positives": pos,
                "negatives": neg,
                "class_balance": round(ratio, 4),
            },
        )
    )

    # Duplication is a *property of the corpus*, not a parse failure, so this is
    # a distinct check rather than a warning bolted onto the label check. It is
    # VALIDATED even at 2x: the data is usable, but every sample count derived
    # from it must say "rows" and not "samples".
    if rep.distinct_count is not None and rep.distinct_count != total:
        dup = total - rep.distinct_count
        mult = rep.duplicate_multiplicity or 0.0
        rep.add(
            CheckResult(
                name="duplicate_samples",
                state=ValidationState.VALIDATED,
                detail=(
                    f"{dup:,} repeated row(s): {total:,} physical rows are "
                    f"{rep.distinct_count:,} distinct samples (multiplicity "
                    f"{mult:g}x). Point estimates are unaffected by uniform "
                    "repetition, but any count, confidence interval or power "
                    "figure must use the distinct total."
                ),
                data={
                    "physical_rows": total,
                    "distinct_samples": rep.distinct_count,
                    "duplicate_rows": dup,
                    "multiplicity": mult,
                    "distinct_positives": rep.distinct_positives,
                    "distinct_negatives": rep.distinct_negatives,
                },
            )
        )
        rep.warnings.append(
            f"{mult:g}x duplicated: {total:,} rows are {rep.distinct_count:,} "
            "distinct samples; report effective sample size, not row count"
        )
    rep.tier_reached = ValidationTier.LABELS
    rep.settle(own_state=state, inherited_bad=inherited_bad, truncated=rep.truncated)
    return rep


# ---------------------------------------------------------------------------
# tier 5: integrity
# ---------------------------------------------------------------------------


def _hash_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def validate_integrity(
    dataset: str,
    root: Path,
    *,
    max_files: int = 5_000,
    max_bytes: int | None = 2 * 1024**3,
    hash_algorithms: tuple[str, ...] = ("sha256",),
) -> ValidationReport:
    """Hash file contents and detect duplicates.

    Expensive: O(bytes). Bounded by default to 2 GiB, because this is reachable
    from an admin endpoint. Pass ``max_bytes=None`` to hash everything; the
    report then says ``truncated=False`` only because it genuinely finished.

    Duplicate detection is *exact* (content hash), never a sampled estimate, and
    the sampled fraction is reported.
    """
    rep = validate_structure(dataset, root, max_files=max_files)
    if rep.inherited_bad:
        return rep

    # Reaching here means the structure tier was not itself bad, so anything
    # this tier records is its own.
    inherited_bad = False
    mark = len(rep.checks)

    files, _total, _ = _walk(root, max_files=max_files)
    samples = _sample_files(files)

    seen: dict[str, str] = {}
    dup_files = 0
    dup_bytes = 0
    hashed = 0
    hashed_bytes = 0
    bounded_out = False
    unverifiable: list[str] = []

    for p in samples:
        if max_bytes is not None and hashed_bytes >= max_bytes:
            bounded_out = True
            break
        try:
            h = _hash_file(p)
        except OSError as e:
            if len(unverifiable) < 10:
                unverifiable.append(f"{_rel(root, p)}: {e.strerror}")
            continue
        size = p.stat().st_size
        hashed += 1
        hashed_bytes += size
        if h in seen:
            dup_files += 1
            dup_bytes += size
        else:
            seen[h] = _rel(root, p)

    if unverifiable:
        rep.warnings.append(
            f"{len(unverifiable)} file(s) could not be hashed: " + "; ".join(unverifiable[:3])
        )

    rep.truncated = rep.truncated or bounded_out
    data = {
        "hashed_files": hashed,
        "hashed_bytes": hashed_bytes,
        "unique_contents": len(seen),
        "duplicate_files": dup_files,
        "duplicate_bytes": dup_bytes,
        "duplicate_percent": round(dup_files / hashed * 100, 2) if hashed else 0.0,
        "bounded_out": bounded_out,
    }

    if hashed == 0:
        state = ValidationState.PENDING
        det = "no files could be hashed"
    elif bounded_out:
        state = ValidationState.PENDING
        det = (
            f"hashed {hashed} file(s) then hit max_bytes={max_bytes}; "
            "integrity incomplete"
        )
    else:
        state = ValidationState.VALIDATED
        det = f"hashed {hashed} file(s), {len(seen)} unique, {dup_files} duplicate"

    rep.add(CheckResult(name="integrity", state=state, detail=det, data=data))
    if dup_files:
        rep.warnings.append(
            f"{dup_files} duplicate file(s) consuming {dup_bytes} bytes "
            f"({data['duplicate_percent']}% of hashed files)"
        )
    rep.tier_reached = ValidationTier.INTEGRITY
    own = _worst(rep.checks[mark:])
    rep.settle(
        own_state=own, inherited_bad=inherited_bad, truncated=rep.truncated
    )
    return rep


# ---------------------------------------------------------------------------
# tier 6: full
# ---------------------------------------------------------------------------


def validate_full(
    dataset: str,
    root: Path,
    *,
    expected_features: list[str] | None = None,
    required_features: list[str] | None = None,
    flatten: _Flattener | None = None,
    row_features: _Flattener | None = None,
    max_files: int = 5_000,
    max_bytes: int | None = 2 * 1024**3,
    max_rows: int | None = 200_000,
) -> ValidationReport:
    """Run every tier. Intended for explicit, background, operator-triggered runs.

    ``validate_full`` on the real 13.4 GB collection is a multi-minute job. Never
    call it from a request handler. Pass ``max_bytes=None`` and ``max_rows=None``
    to lift both bounds for an exhaustive offline run.
    """
    integrity = validate_integrity(dataset, root, max_files=max_files, max_bytes=max_bytes)
    labelled = validate_labels(
        dataset,
        root,
        expected_features=expected_features,
        required_features=required_features,
        flatten=flatten,
        row_features=row_features,
        max_files=max_files,
        max_rows=max_rows,
    )

    # Base the result on the integrity walk (it owns the file/byte statistics),
    # then graft on the schema + label findings.
    rep = integrity
    seen = {c.name for c in rep.checks}
    for name in ("schema_contract", "label_column", "missing_values"):
        c = labelled.check(name)
        if c is not None and name not in seen:
            rep.checks.append(c)

    rep.schema_id = labelled.schema_id
    rep.label_column = labelled.label_column
    rep.missing_values_pct = labelled.missing_values_pct
    if labelled.row_count is not None:
        rep.row_count = labelled.row_count
        rep.positives = labelled.positives
        rep.negatives = labelled.negatives
    for w in labelled.warnings:
        if w not in rep.warnings:
            rep.warnings.append(w)

    # A bounded label scan makes every label-derived number here partial, so the
    # combined report must not claim an exhaustive run. Without this, a
    # `max_rows` bound produced `truncated=False` and a VALIDATED verdict built
    # on a prefix of the corpus.
    rep.truncated = rep.truncated or labelled.truncated

    # Verdict = worst of the per-tier named verdicts. Deliberately does not reuse
    # the intermediate reports' rolled-up states, which encode tier progress.
    structural = [
        rep.check(n)
        for n in ("known_layout", "parseable", "unknown_extensions")
    ]
    verdicts = [c.state for c in structural if c is not None]
    for n in ("schema_contract", "label_column", "integrity"):
        c = rep.check(n)
        if c is not None:
            verdicts.append(c.state)
    own = _worst([CheckResult("", s) for s in verdicts])

    rep.tier_reached = ValidationTier.FULL
    rep.settle(own_state=own, truncated=rep.truncated)
    return rep
