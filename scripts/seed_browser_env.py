"""Seed an isolated MalGuard instance for the M10.1 real-browser verification.

Everything this touches lives under MALGUARD_DATA_DIR, which the caller points at
a scratch directory. The production data/ directory, the protected SQLite file
and the model binaries are never opened for writing. Read-only model loading is
fine and is not avoided -- the dashboard needs the model metadata to render.

The seed deliberately covers the states that are easy to get wrong and hard to
see in a unit test:

* all four risk levels, so the composed ``risk-{{ ... }}`` class resolves to a
  real colour in a real browser (the compiled stylesheet cannot see the Jinja);
* a genuinely unscored analysis, so the absent-score presentation is exercised
  rather than assumed;
* a failed analysis;
* enough rows across two users to page through, filter, and cross-check
  isolation;
* an analysis owned by the *other* user, to prove the detail page 404s.
"""

from __future__ import annotations

import hashlib
import random
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from malguard.common.constants import (  # noqa: E402
    EVIDENCE_MODEL_SIGNAL,
    EVIDENCE_STATIC_INDICATOR,
)
from malguard.common.types import (  # noqa: E402
    AnalysisResult,
    MLResult,
    RiskFinding,
    RiskResult,
    Severity,
)
from malguard.db.models.analysis import Analysis  # noqa: E402
from malguard.db.session import session_scope  # noqa: E402
from malguard.ml.explainability.local_explanation import (  # noqa: E402
    LocalExplanation,
)

ADMIN_USER = "browser-admin"
ADMIN_PASS = "browser-only-passphrase-not-a-real-secret"
ANALYST_USER = "browser-analyst"
ANALYST_PASS = "browser-only-passphrase-not-a-real-secret"

#: (risk level, score, severity) for the four levels the UI colours.
LEVELS = [
    ("critical", 92.5, Severity.CRITICAL),
    ("high", 74.0, Severity.HIGH),
    ("medium", 51.25, Severity.MEDIUM),
    ("low", 18.75, Severity.LOW),
]

FACTORS = [
    (
        "Suspicious import table",
        12.5,
        "Imports an unusual number of APIs",
        EVIDENCE_STATIC_INDICATOR,
    ),
    (
        "Packed section entropy",
        9.75,
        "Section entropy consistent with packing",
        EVIDENCE_STATIC_INDICATOR,
    ),
    (
        "Model prediction (malicious)",
        7.25,
        "Ensemble classified the file as malicious",
        EVIDENCE_MODEL_SIGNAL,
    ),
    ("Unsigned binary", 4.0, "No Authenticode signature present", EVIDENCE_STATIC_INDICATOR),
    (
        "Embedded resource entropy",
        -3.5,
        "Resource section entropy unremarkable",
        EVIDENCE_STATIC_INDICATOR,
    ),
    (
        "Read-only section ratio",
        -6.25,
        "Most of the image is read-only data",
        EVIDENCE_STATIC_INDICATOR,
    ),
]

FEATURES = [
    "entropy",
    "import_count",
    "section_count",
    "is_signed",
    "resource_ratio",
    "ro_ratio",
]


def _sha(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()


def _local_explanation(prediction: int) -> LocalExplanation:
    """A SHAP explanation that satisfies the additivity check, or it is refused."""
    contributions: tuple[tuple[str, float], ...] = (
        ("entropy", 1.85),
        ("import_count", 1.10),
        ("section_count", 0.42),
        ("is_signed", -0.63),
        ("resource_ratio", 0.28),
        ("ro_ratio", -0.19),
    )
    if prediction == 0:
        contributions = tuple((n, -v) for n, v in contributions)
    total = round(sum(v for _, v in contributions), 10)
    return LocalExplanation(
        method="shap",
        scope="local",
        unit="log_odds",
        contributions=contributions,
        total_contribution=total,
        reference_output=total / 2,
        additivity_error=0.0,
        verified=True,
        omitted=0,
    )


def _importance(prediction: int) -> dict[str, float]:
    """Global, unsigned, one ranking per model -- as MLResult documents."""
    values = {
        "entropy": 0.31,
        "import_count": 0.24,
        "section_count": 0.15,
        "is_signed": 0.13,
        "resource_ratio": 0.10,
        "ro_ratio": 0.07,
    }
    if prediction == 0:
        values = {k: round(v + 0.01, 4) for k, v in values.items()}
    return values


def _result(
    *,
    file_name: str,
    file_type: str,
    size: int,
    prediction: int | None,
    level: str,
    score: float,
    severity: Severity,
    started_at: datetime,
    status: str = "completed",
    ml_error: str | None = None,
) -> AnalysisResult:
    ml_result = None
    if prediction is not None:
        ml_result = MLResult(
            prediction=prediction,
            confidence=0.87,
            model_name="xgboost",
            model_version="1.0",
            feature_importance=_importance(prediction),
            feature_importance_kind="impurity",
            local_explanation=_local_explanation(prediction),
            feature_schema_id="fv1",
            schema_id="fv1.0.0",
        )

    breakdown = [
        RiskFinding(
            factor_name=name,
            contribution=contribution,
            description=description,
            severity=severity if contribution > 0 else Severity.LOW,
            category="structure",
            evidence=evidence,
        )
        for name, contribution, description, evidence in FACTORS
    ]
    if prediction is not None:
        breakdown.append(
            RiskFinding(
                factor_name="Model confidence weighting",
                contribution=4.0 if prediction == 1 else -4.0,
                description="Reliability-weighted contribution of the model term",
                severity=Severity.MEDIUM,
                category="model",
                # NOT EVIDENCE_FEATURE_CONTRIBUTION. That constant exists in
                # common/constants.py but nothing in the codebase produces it, and
                # ck_risk_findings_evidence_is_known correctly allows only
                # 'static_indicator' and 'model_signal'. Using it here fails with
                # IntegrityError on INSERT -- which is the constraint working as
                # intended, not a constraint that should be widened.
                evidence=EVIDENCE_MODEL_SIGNAL,
            )
        )

    risk_result = RiskResult(
        score=score,
        level=level,
        breakdown=breakdown,
        score_basis="static analysis indicators and model signal",
    )

    explanation = (
        f"{file_name} was analysed as a {file_type}. Risk score {score:.1f} ({level})."
        if prediction is not None
        else f"{file_name} could not be scored. No verdict is asserted."
    )

    return AnalysisResult(
        file_name=file_name,
        file_type=file_type,
        sha256=_sha(file_name),
        file_size=size,
        is_malicious=None if prediction is None else bool(prediction),
        ml_result=ml_result,
        risk_result=risk_result,
        explanation=explanation,
        features={name: float(i + 1) for i, name in enumerate(FEATURES)},
        started_at=started_at,
        completed_at=None if status != "completed" else started_at + timedelta(seconds=3),
        error=("analysis engine error: unsupported container" if status == "failed" else None),
        status=status,
        ml_error=ml_error,
    )


def _retime(analysis_id: str, started: datetime) -> None:
    """Move a seeded row's timestamps to when the job is meant to have run.

    The store cannot do this for us, and the mismatch is a real trap.
    ``analysis_store.create`` stamps ``started_at`` from its own clock and
    ``save`` will only fill it in *if it is None*, so the row keeps the instant
    it was created. ``save`` does, however, always write ``completed_at`` from
    the result. Handing it a result carrying a backdated ``completed_at``
    therefore produced rows whose ``completed_at`` preceded their own
    ``started_at`` -- the timestamps this fixture exists to be trusted for.

    It stayed hidden because ``save`` clamps ``duration_ms`` at zero, so the
    impossible interval surfaced as a tidy ``0 ms`` rather than as an error.

    Backdating is legitimate only for a fixture: in production a job genuinely
    does start when it is created, which is why the store pins the value. So it
    is done here, explicitly and in one place, after the store has done its
    work -- rather than by smuggling a different ``started_at`` through
    ``create``, which is not a parameter it has.
    """
    finished = started + timedelta(seconds=3)
    with session_scope() as db:
        row = db.query(Analysis).filter(Analysis.external_id == analysis_id).one()
        row.created_at = started
        row.started_at = started
        row.completed_at = finished
        row.duration_ms = 3_000


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--database",
        required=True,
        help="SQLAlchemy URL or path of the database to seed. Required, and verified "
        "against the resolved configuration before anything is written. A seed "
        "script that can infer its own target is a seed script that can write to "
        "production by accident.",
    )
    args = parser.parse_args()

    from config.database import assert_disposable_run, require_disposable_stores

    # Refuses to proceed if the configuration resolves anywhere other than
    # --database, and refuses outright if that is the production database. This
    # is the check that was missing on 2026-09-29, when this script was run
    # with no target and wrote 61 analyses into the production database.
    expected = Path(args.database.replace("sqlite:///", "").replace("sqlite://", ""))
    resolved = assert_disposable_run(
        f"seed the browser-verification fixture data into {expected}",
        expect_path=expected,
    )
    # The database guard cannot see the credential stores, which follow
    # data_dir. Without this a run pointed at a temporary database still creates
    # production users -- which is how data/users.json acquired an admin account
    # with a password constant in this file.
    require_disposable_stores(purpose="seed the browser-verification fixture data")
    print(f"  seeding: {resolved.path}")

    rng = random.Random(1011)

    from malguard.api.analysis_store import analysis_store
    from malguard.security.user_store import user_store

    # The fixture users are created if absent rather than unconditionally.
    # A second run against the same disposable data directory is a normal thing
    # to do -- the workflow and offline verifiers both re-seed -- and a
    # "already exists" abort would fail the run for no reason. This does not
    # weaken anything: the guard above has already proved the store is
    # disposable, and a wrong passphrase here can only fail the login that
    # follows it.
    # Annotated so ``role`` is a Literal rather than a widened ``str``; the
    # store's signature demands the literal pair and the runtime is identical.
    fixture_users: tuple[tuple[str, str, Literal["admin", "analyst"]], ...] = (
        (ADMIN_USER, ADMIN_PASS, "admin"),
        (ANALYST_USER, ANALYST_PASS, "analyst"),
    )
    for username, password, role in fixture_users:
        if user_store.get_by_username(username) is None:
            user_store.create(username, password, role)
    print(f"  users: {ADMIN_USER}, {ANALYST_USER}")

    # Oldest first, so created_at DESC ordering is unambiguous and every user
    # sees a different, correctly ordered slice.
    now = datetime.now(timezone.utc)
    created: list[tuple[str, str]] = []
    # Ids of the two presentation states a workflow test has to be able to
    # navigate to by URL. They are recorded here, in the guarded subprocess that
    # owns the data, rather than seeded by the browser driver: a driver that
    # opened the store itself would resolve the database from its own
    # environment, which is the one thing this fixture exists to prove cannot
    # happen.
    edge_states: dict[str, str] = {}

    for i in range(60):
        owner = ANALYST_USER if i % 3 else ADMIN_USER
        level, score, severity = LEVELS[i % len(LEVELS)]
        # Every 15th row is a genuine "no verdict" case, and every 25th failed.
        if i % 25 == 24:
            status, prediction, level2, score2 = "failed", None, "inconclusive", 0.0
            severity2 = Severity.LOW
        elif i % 15 == 14:
            status, prediction, level2, score2 = "completed", None, "inconclusive", 0.0
            severity2 = Severity.LOW
        else:
            status, prediction, level2, score2, severity2 = (
                "completed",
                i % 2,
                level,
                score,
                severity,
            )

        started = now - timedelta(minutes=17 * (60 - i))
        ext_id = f"seed-{i:04d}-{uuid.uuid4().hex[:8]}"
        result = _result(
            file_name=f"sample_{i:03d}.{'exe' if i % 2 else 'pdf'}",
            file_type="pe" if i % 2 else "document",
            size=rng.randint(1_200, 4_800_000),
            prediction=prediction,
            level=level2,
            score=score2,
            severity=severity2,
            started_at=started,
            status=status,
        )
        analysis_store.create(
            ext_id,
            file_name=result.file_name,
            file_type=result.file_type,
            sha256=result.sha256,
            file_size=result.file_size,
            owner_username=owner,
        )
        analysis_store.save(ext_id, result)
        _retime(ext_id, started)
        created.append((ext_id, owner))
        if status == "failed":
            edge_states["failed"] = ext_id
        elif prediction is None and status == "completed":
            edge_states.setdefault("unscored", ext_id)

    # One record owned by the analyst, used to prove the admin-visible but
    # analyst-invisible direction as well as the reverse.
    print(f"  analyses seeded: {len(created)}")
    print(f"  of which analyst-owned: {sum(1 for _, o in created if o == ANALYST_USER)}")
    print(f"  risk levels present: {sorted({lvl for lvl, _, _ in LEVELS})}")
    print(f"  newest (first row, DESC): {created[-1][0]}")
    print(f"  oldest  (last row, DESC): {created[0][0]}")
    print(f"  edge states: {edge_states}")

    # The detail 404 probes need ids the browser test can look up.
    #
    # Two things are deliberately not done here. The manifest is written into the
    # run's data directory rather than the repository, and it carries no
    # passwords. It used to land at docs/frontend/_seed_manifest.json with
    # ADMIN_PASS and ANALYST_PASS in plain text, which meant every seed run
    # committed live credentials to the working tree -- and deleting the file
    # once did not help, because the next run recreated it. The passphrases are
    # already constants in this module, so a file that repeats them adds nothing
    # except a copy somewhere less protected.
    from config.settings import settings as _settings

    manifest_dir = Path(_settings.data_path)
    manifest_dir.mkdir(parents=True, exist_ok=True)
    manifest = manifest_dir / "_seed_manifest.json"
    manifest.write_text(
        __import__("json").dumps(
            {
                "admin": {"user": ADMIN_USER},
                "analyst": {"user": ANALYST_USER},
                "sample_ids": created[:6],
                "edge_states": edge_states,
                "owned_by": {
                    ADMIN_USER: [i for i, o in created if o == ADMIN_USER][:3],
                    ANALYST_USER: [i for i, o in created if o == ANALYST_USER][:3],
                },
                "owned_counts": {
                    ADMIN_USER: sum(1 for _, o in created if o == ADMIN_USER),
                    ANALYST_USER: sum(1 for _, o in created if o == ANALYST_USER),
                },
                "newest": created[-1][0],
                "oldest": created[0][0],
                "total": len(created),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"  manifest: {manifest}  (no passwords written)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
