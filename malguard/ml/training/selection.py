"""Structural enforcement of the train / validation / test separation (M12.1).

The shipped models have a specific, documented defect: the winner among the
three candidates was chosen using test AUC, so every ``test_*`` number in
``models/*_v1.0.json`` is the maximum of several optimistic estimates rather
than a held-out score. This module exists so that cannot happen by accident in
a new run, and so a reader can check afterwards that it did not happen.

The guarantee is structural rather than procedural. A split's rows are only
reachable through :meth:`SplitBundle.rows` or :meth:`SplitBundle.test_rows`,
and the latter requires the caller to name a *purpose*. Purposes that would
make the test set an input to a decision -- model selection, hyperparameter
tuning, feature selection, threshold selection -- raise
:class:`TestSetContaminationError` instead of returning rows. There is no flag
to switch this off, and no code path in this module that returns test rows
without writing an entry in the ledger.

Every permitted access is recorded in a :class:`SelectionLedger` which is
serialised into the run's provenance. A run whose ledger contains a test access
for a selection purpose is not a run that produced a trustworthy test metric,
and the ledger says so in the artifact rather than in a comment.

Threshold selection
-------------------
Threshold selection gets its own rule because it is the easiest way to leak
without noticing. A decision threshold is a *model output boundary*, so picking
it on the test set silently converts the test metric into a selected maximum.
Thresholds here are chosen on validation data and then applied unchanged to the
test set, and the ledger records the threshold, the split it came from, and the
objective it optimised.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping, Sequence

import numpy as np
from numpy.typing import NDArray


class SplitAccessError(RuntimeError):
    """A split was requested in a way the training protocol forbids."""


class TestSetContaminationError(SplitAccessError):
    """Test rows were requested for a purpose that would make test a decision input."""


class TestPurpose(str, Enum):
    """Why a caller wants the test rows. Only non-selecting purposes are legal."""

    FINAL_EVALUATION = "final_evaluation"
    POST_HOC_REPORTING = "post_hoc_reporting"


#: Purposes that turn the test set into an input to a decision. Listing them
#: explicitly (rather than listing the legal ones) means a new purpose added
#: later is refused by default instead of accidentally permitted.
SELECTION_PURPOSES: frozenset[str] = frozenset(
    {
        "model_selection",
        "hyperparameter_tuning",
        "feature_selection",
        "threshold_selection",
        "early_stopping",
        "calibration",
        "ensemble_weighting",
    }
)


@dataclass
class SelectionLedger:
    """An append-only record of every split any decision consulted."""

    entries: list[dict[str, Any]] = field(default_factory=list)

    def record(
        self,
        *,
        decision: str,
        split: str,
        detail: str = "",
        **extra: Any,
    ) -> None:
        """Record one decision and the split it consulted.

        Raises if ``split`` is the test split and ``decision`` is a selection
        purpose. The raise happens *before* the entry is written, so a refused
        access leaves no trace that could later be mistaken for a legal one.
        """
        if split == "test" and decision in SELECTION_PURPOSES:
            raise TestSetContaminationError(
                f"decision {decision!r} consulted the test split. The test set "
                "may only be read for final evaluation or post-hoc reporting. "
                "Use the validation split for selection."
            )
        entry = {
            "decision": decision,
            "split": split,
            "detail": detail,
        }
        entry.update(extra)
        self.entries.append(entry)

    @property
    def test_accesses(self) -> list[dict[str, Any]]:
        return [e for e in self.entries if e["split"] == "test"]

    def to_dict(self) -> dict[str, Any]:
        return {
            "entries": self.entries,
            "test_access_count": len(self.test_accesses),
            "test_accesses": self.test_accesses,
            "selection_purposes": sorted(SELECTION_PURPOSES),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> SelectionLedger:
        """Rebuild a ledger from its serialised form, without filtering.

        The absence of this was the point: a ledger that can be written out but
        not read back cannot be re-examined months later by anyone who was not
        present for the run, which is the only time an audit is worth having.

        Nothing is sanitised or dropped on the way in. A restored ledger is
        evidence, and quietly discarding the entries that look bad would make
        :func:`assert_test_untouched` a check on the reconstruction rather than
        a check on what happened.
        """
        entries = payload.get("entries")
        if not isinstance(entries, list):
            raise ValueError(
                "ledger payload has no 'entries' list; refusing to restore an "
                "empty ledger from an unrecognised shape, because an empty "
                "ledger asserts that nothing was consulted"
            )
        return cls(entries=[dict(e) for e in entries])


@dataclass(frozen=True)
class SplitBundle:
    """Row indices for the four partitions, plus the ledger that guards them."""

    train: NDArray[np.int64]
    validation: NDArray[np.int64]
    test: NDArray[np.int64]
    challenge: NDArray[np.int64]
    description: str
    ledger: SelectionLedger = field(default_factory=SelectionLedger)
    #: How the splits were derived -- week list, cut point, realised fractions,
    #: split strategy. Serialised with the bundle and hashed into the split
    #: fingerprint, so "temporal" cannot be claimed in prose while the rows say
    #: otherwise, and two runs with different strategies cannot share a
    #: fingerprint.
    extra: Mapping[str, Any] = field(default_factory=dict)

    def rows(self, split: str) -> NDArray[np.int64]:
        """Rows for ``train``, ``validation`` or ``challenge``.

        ``test`` is deliberately *not* reachable here even though it is a field
        on this object: the single way to obtain test rows is
        :meth:`test_rows`, which demands a purpose and writes to the ledger.
        """
        if split == "test":
            raise TestSetContaminationError(
                "test rows must be requested via test_rows(purpose=...) so the "
                "access is recorded; rows('test') would bypass the ledger"
            )
        if split == "train":
            return self.train
        if split == "validation":
            return self.validation
        if split == "challenge":
            return self.challenge
        raise SplitAccessError(f"unknown split {split!r}")

    def guarded_rows(
        self,
        split: str,
        *,
        purpose: TestPurpose | str,
        decision: str,
        detail: str = "",
    ) -> NDArray[np.int64]:
        """Rows for a guarded split, for a non-selecting purpose only.

        Used for the test split and for the challenge set. Both are held out from
        every fitting decision, so both go through the same purpose check -- but
        the ledger records the split's *own* name, because writing
        ``split="test"`` for a read of the challenge set would make the ledger
        claim a test access that did not happen.
        """
        try:
            resolved = TestPurpose(purpose)
        except ValueError as exc:
            raise TestSetContaminationError(
                f"{purpose!r} is not a legal guarded-split purpose; expected one of "
                f"{[p.value for p in TestPurpose]}"
            ) from exc
        if decision in SELECTION_PURPOSES:
            raise TestSetContaminationError(
                f"decision {decision!r} may not read the {split!r} split"
            )
        if split not in ("test", "challenge"):
            raise SplitAccessError(
                f"{split!r} is not a guarded split; use rows() instead so the "
                "ledger does not fill with accesses that need no guarding"
            )
        self.ledger.record(
            decision=decision,
            split=split,
            detail=detail,
            purpose=resolved.value,
        )
        if split == "test":
            return self.test
        return self.challenge

    def test_rows(
        self,
        *,
        purpose: TestPurpose | str,
        decision: str,
        detail: str = "",
    ) -> NDArray[np.int64]:
        """Rows for the held-out test split, for a non-selecting purpose only."""
        return self.guarded_rows(
            "test", purpose=purpose, decision=decision, detail=detail
        )

    def sizes(self) -> dict[str, int]:
        return {
            "train": int(self.train.size),
            "validation": int(self.validation.size),
            "test": int(self.test.size),
            "challenge": int(self.challenge.size),
        }

    def positives(self, y: Sequence[int]) -> dict[str, int]:
        arr = np.asarray(y)
        return {
            "train": int(arr[self.train].sum()),
            "validation": int(arr[self.validation].sum()),
            "test": int(arr[self.test].sum()),
            "challenge": int(arr[self.challenge].sum()),
        }

    def assert_disjoint(self) -> None:
        """Every index appears in at most one partition."""
        seen: dict[int, str] = {}
        for name in ("train", "validation", "test", "challenge"):
            for idx in getattr(self, name):
                idx = int(idx)
                if idx in seen:
                    raise SplitAccessError(
                        f"row {idx} appears in both {seen[idx]!r} and {name!r}"
                    )
                seen[idx] = name

    def fingerprint(self) -> str:
        """Order-sensitive digest of the exact row assignment.

        Written into provenance so two runs claiming the same split can be
        compared by hash instead of by assertion.

        ``extra`` is included. Two runs can produce identical row sets by
        different routes -- the same weeks cut randomly happens to land on the
        same rows for a one-week corpus -- and a fingerprint that ignored how the
        split was derived would call those the same split. The strategy and the
        week list are part of what was decided.
        """
        payload = {
            "train": self.train.tolist(),
            "validation": self.validation.tolist(),
            "test": self.test.tolist(),
            "challenge": self.challenge.tolist(),
            "extra": dict(self.extra),
        }
        blob = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:32]

    def to_dict(self) -> dict[str, Any]:
        return {
            "description": self.description,
            "sizes": self.sizes(),
            "fingerprint": self.fingerprint(),
            "derivation": dict(self.extra),
            "ledger": self.ledger.to_dict(),
        }


def make_validation_split(
    train_rows: NDArray[np.int64],
    y: Sequence[int],
    *,
    fraction: float,
    seed: int,
    stratify: bool = True,
) -> tuple[NDArray[np.int64], NDArray[np.int64]]:
    """Carve a validation set out of the *train* partition only.

    The EMBER2024 test weeks are later in time than every train week, so they
    are kept whole and never repartitioned. The validation set therefore comes
    out of the train side, which keeps the reported test metric a genuine
    forward-in-time measurement rather than a random holdout from the same
    period.

    Splitting is done on positional indices with an explicit RNG so the result
    is reproducible from ``(seed, fraction)`` alone.
    """
    if not 0.0 < fraction < 1.0:
        raise ValueError(f"validation fraction must be in (0,1), got {fraction}")
    rows = np.asarray(train_rows, dtype=np.int64)
    if rows.size == 0:
        return rows, rows
    rng = np.random.default_rng(seed)
    y_arr = np.asarray(y)

    if stratify:
        keep_parts: list[NDArray[np.int64]] = []
        val_parts: list[NDArray[np.int64]] = []
        for cls in np.unique(y_arr[rows]):
            pool = rows[y_arr[rows] == cls]
            pool = pool[rng.permutation(pool.size)]
            n_val = int(round(pool.size * fraction))
            val_parts.append(np.sort(pool[:n_val]))
            keep_parts.append(np.sort(pool[n_val:]))
        return (
            np.sort(np.concatenate(keep_parts)) if keep_parts else rows,
            np.sort(np.concatenate(val_parts)) if val_parts else np.zeros(0, np.int64),
        )

    order = rows[rng.permutation(rows.size)]
    n_val = int(round(order.size * fraction))
    return np.sort(order[n_val:]), np.sort(order[:n_val])


def make_temporal_split(
    train_rows: NDArray[np.int64],
    week_ids: NDArray[np.int64],
    *,
    validation_fraction: float,
    label: str = "week",
) -> tuple[NDArray[np.int64], NDArray[np.int64], dict[str, Any]]:
    """Split the train partition by time, not at random (PE Sprint 2, item 4).

    Returns ``(train, validation, report)``. The rule is a **time cut**: the
    earliest ``1 - validation_fraction`` of the observed weeks become train and
    the latest ``validation_fraction`` become validation. No row is chosen by a
    random draw, so the result is a pure function of ``(week_ids,
    validation_fraction)`` -- the ``seed`` is not an input because nothing here
    consumes randomness.

    Why the cut is at week granularity and not a date inside a week
    ---------------------------------------------------------------
    ``week_id`` is the only temporal label the corpus carries, and it is already
    coarse. Cutting *inside* a week would mean splitting one collection week
    across two splits, which reintroduces exactly the leakage the temporal design
    exists to prevent -- samples submitted in the same week share scanning
    infrastructure, and often share a packer or a campaign.

    Why this replaces the random carve-out rather than supplementing it
    --------------------------------------------------------------------
    :func:`make_validation_split` takes a random stratified sample from the train
    partition. That is reproducible and unbiased for *exchangeable* data, but
    train and validation then cover the same period, so validation rewards a
    model that has memorised a period-specific artefact. Selection on that model
    optimises for in-period fit; the test split, being later in time, then shows a
    gap that was never accounted for. The gap was measured at **AUC -0.00142 and
    FPR 1.71x** between validation and test in ``exp-001-dotnet-pe``.

    ``validation_fraction`` is a fraction of **weeks**, not of rows. Weeks are not
    equally populated, so the resulting row counts are only approximately
    ``validation_fraction``; the realised ratio is returned in the report rather
    than assumed.
    """
    if not 0.0 < validation_fraction < 1.0:
        raise ValueError(
            f"validation fraction must be in (0,1), got {validation_fraction}"
        )
    rows = np.asarray(train_rows, dtype=np.int64)
    if rows.size == 0:
        empty = np.zeros(0, dtype=np.int64)
        return empty, empty, {
            "strategy": "temporal",
            "weeks_available": 0,
            "train_weeks": [],
            "validation_weeks": [],
            "cut_week": None,
            "rows_without_week": 0,
            "warning": "no train rows; both splits empty",
        }

    weeks_of = np.asarray(week_ids, dtype=np.int64)[rows]
    known = weeks_of[weeks_of >= 0]
    unlabelled = int((weeks_of < 0).size - known.size)
    if known.size == 0:
        raise ValueError(
            "no row in the train partition carries a week_id, so a temporal "
            "split is impossible. Passing --split-strategy random is the honest "
            "alternative; refusing is better than silently producing a random "
            "split under a temporal label."
        )

    weeks = np.unique(known)
    n_val_weeks = max(1, int(round(weeks.size * validation_fraction)))
    if n_val_weeks >= weeks.size:
        raise ValueError(
            f"validation_fraction={validation_fraction} would leave "
            f"{n_val_weeks} of {weeks.size} weeks for validation and 0 for train. "
            "Lower the fraction, or use more weeks."
        )
    train_weeks = weeks[: weeks.size - n_val_weeks]
    val_weeks = weeks[weeks.size - n_val_weeks :]

    is_val = np.isin(weeks_of, val_weeks)
    # A row whose week is unknown is put in TRAIN, never validation: validation
    # is what selection is optimised against, so it must be the cleanest, most
    # clearly-dated subset available. The count is reported so the exclusion is
    # visible rather than silent.
    validation = np.sort(rows[is_val])
    train = np.sort(rows[~is_val])

    report = {
        "strategy": "temporal",
        "week_label": label,
        "weeks_available": int(weeks.size),
        "n_validation_weeks": int(n_val_weeks),
        "train_weeks": [int(w) for w in train_weeks],
        "validation_weeks": [int(w) for w in val_weeks],
        "cut_week": int(val_weeks[0]),
        "last_train_week": int(train_weeks[-1]),
        "rows_train": int(train.size),
        "rows_validation": int(validation.size),
        "rows_without_week": unlabelled,
        "realised_validation_row_fraction": (
            float(validation.size) / float(rows.size) if rows.size else 0.0
        ),
        "requested_validation_week_fraction": float(validation_fraction),
    }
    return train, validation, report


def assert_temporal_ordering(
    train_rows: NDArray[np.int64],
    validation_rows: NDArray[np.int64],
    week_ids: NDArray[np.int64],
) -> None:
    """Refuse a train/validation pair that is not strictly earlier/later.

    The counterpart to ``assert_disjoint``. Two disjoint row sets can still be
    temporally mixed, which is the failure a temporal split is supposed to
    prevent and which nothing downstream would report: the metrics would simply
    be better than they should be.
    """
    weeks = np.asarray(week_ids, dtype=np.int64)
    tr = weeks[np.asarray(train_rows, dtype=np.int64)]
    va = weeks[np.asarray(validation_rows, dtype=np.int64)]
    tr, va = tr[tr >= 0], va[va >= 0]
    if tr.size == 0 or va.size == 0:
        return
    if int(tr.max()) >= int(va.min()):
        raise ValueError(
            f"temporal ordering violated: train reaches week {int(tr.max())} but "
            f"validation starts at week {int(va.min())}. Validation must be "
            f"strictly later than every train week, or the split is not temporal "
            f"and a temporal split must not be reported."
        )


def assert_test_untouched(ledger: SelectionLedger, *, allow: int = 1) -> None:
    """Verify the test split was read at most ``allow`` times, all legal.

    Called at the end of a run as a self-check. More than one test read is not
    automatically wrong -- a final metric plus a post-hoc slice breakdown is
    two -- but every one of them must be recorded with a non-selecting purpose.

    The ``decision`` is checked as well as the ``purpose``, and that is the part
    that earns its keep. The purpose is written by the caller, so a caller that
    reached around the guard in :meth:`SplitBundle.test_rows` would naturally
    declare the purpose that makes its own access look legal. ``decision`` is the
    harder field to fake convincingly, and a selection decision recorded against
    test is contamination whichever purpose it was filed under.
    """
    accesses = ledger.test_accesses
    lawful = {p.value for p in TestPurpose}

    illegal = [e for e in accesses if e.get("purpose") not in lawful]
    if illegal:
        raise TestSetContaminationError(
            f"{len(illegal)} test access(es) recorded with an unlawful purpose: "
            f"{[e.get('purpose') for e in illegal]}"
        )

    selecting = [
        e for e in accesses if e.get("decision") in SELECTION_PURPOSES
    ]
    if selecting:
        raise TestSetContaminationError(
            f"{len(selecting)} test access(es) recorded as a selection decision "
            f"{[e.get('decision') for e in selecting]}, which may not read test "
            "regardless of the purpose it was filed under"
        )

    if len(accesses) > allow:
        raise TestSetContaminationError(
            f"test split was read {len(accesses)} times (allowed {allow}). "
            "Repeated test reads are how a held-out set stops being held out."
        )


__all__ = [
    "SELECTION_PURPOSES",
    "SelectionLedger",
    "SplitAccessError",
    "SplitBundle",
    "TestPurpose",
    "TestSetContaminationError",
    "assert_temporal_ordering",
    "assert_test_untouched",
    "make_temporal_split",
    "make_validation_split",
]
