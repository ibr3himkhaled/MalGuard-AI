"""Feature storage: optional, ordered, schema-anchored, and refused rather than coerced.

The properties under test, in the order they matter:

1. **Off by default.** This is the headline M7 decision, not an incidental
   default. A caller that stores a vector while storage is switched off must be
   told, loudly, rather than left believing it saved one.
2. **Order is preserved.** ``values`` is positional. A vector written from a dict
   whose keys happen to be in a different order must still come back paired with
   the right names, because a silently shifted vector is a wrong explanation
   rather than an obviously broken one.
3. **Mismatch is refused, not coerced.** Missing, extra, or non-numeric features
   raise instead of being padded with zeros.
4. **A round trip is provable.** The stored digest is what proves a restore was
   lossless, so a tampered row must fail it.
5. **Retention is real.** Age and count limits are independent, and both must
   actually delete.
6. **Uploads never become a background distribution.** The registry exists, is
   auditable, and is inert.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select, update

from config.settings import settings
from malguard.api.analysis_store import analysis_store
from malguard.db.features import (
    FeatureStorageDisabled,
    SchemaIncompatible,
    ensure_feature_schema,
    get_feature_schema,
    get_feature_vector,
    is_enabled,
    list_feature_vectors,
    prune,
    stats,
    store_feature_vector,
    vector_as_mapping,
    verify_round_trip,
)
from malguard.db.models.analysis import Analysis as AnalysisModel
from malguard.db.models.feature_schema import (
    BACKGROUND_STATUSES,
    BACKGROUND_USABLE,
    FeatureSchema,
    FeatureVector,
    ShapBackgroundDataset,
    names_digest,
    vector_digest,
)
from malguard.db.session import session_scope

#: Deliberately not alphabetical, so an implementation that trusted dict order
#: rather than the schema order would produce a visibly different vector.
NAMES = ["entropy", "apis", "size"]
VALUES = {"size": 3.0, "entropy": 1.0, "apis": 2.0}
EXTRACTOR = "extractor-7"


@pytest.fixture
def enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "feature_storage_enabled", True)


@pytest.fixture
def analysis() -> str:
    analysis_id = "feat-1"
    analysis_store.create(
        analysis_id,
        file_name="a.exe",
        file_type="pe",
        sha256="f" * 64,
        file_size=10,
    )
    return analysis_id


def _store(analysis_id: str, values: dict | None = None, **kw):
    params = {
        "analysis_id": analysis_id,
        "features": VALUES if values is None else values,
        "model_name": "xgboost",
        "model_version": "1.0",
        "schema_id": "fs-7",
        "extractor_version": EXTRACTOR,
        "feature_names": NAMES,
    }
    params.update(kw)
    return store_feature_vector(**params)


# ------------------------------------------------------------------ off by default


class TestDisabledByDefault:
    def test_the_shipped_default_is_off(self) -> None:
        """Not merely unset: the resolved default must be False.

        Asserted against a freshly built settings object so that a test-session
        override cannot make this pass vacuously.
        """
        from config.settings import Settings

        assert Settings(_env_file=None).feature_storage_enabled is False

    def test_writing_while_disabled_raises_rather_than_silently_dropping(
        self, analysis: str
    ) -> None:
        assert not is_enabled()
        with pytest.raises(FeatureStorageDisabled):
            _store(analysis)
        # And nothing was written on the way to failing.
        assert stats()["vectors"] == 0

    def test_the_error_names_the_setting_to_change(self, analysis: str) -> None:
        """An operator hitting this needs to know the knob, not just the refusal."""
        with pytest.raises(FeatureStorageDisabled) as excinfo:
            _store(analysis)
        message = str(excinfo.value)
        assert "MALGUARD_FEATURE_STORAGE_ENABLED" in message

    def test_reading_while_disabled_is_allowed(
        self, monkeypatch: pytest.MonkeyPatch, analysis: str, enabled
    ) -> None:
        """A disabled switch must not hide rows that already exist.

        Turning storage off is how an operator responds to a retention or privacy
        concern; it must not also make previously stored vectors unreadable, or
        the rollback would be irreversible without a restore.
        """
        _store(analysis)
        assert stats()["vectors"] == 1

        monkeypatch.setattr(settings, "feature_storage_enabled", False)
        assert is_enabled() is False
        assert get_feature_vector(analysis) is not None
        assert stats()["vectors"] == 1
        assert stats()["enabled"] is False


# ------------------------------------------------------------------------ ordering


class TestOrdering:
    def test_values_follow_the_schema_not_the_dict(self, analysis: str, enabled) -> None:
        row = _store(analysis)
        assert isinstance(row.values, list), "values must be positional, not a mapping"
        assert list(row.values) == [1.0, 2.0, 3.0], (
            "values must be ordered by the schema, not by the order the keys "
            "happened to appear in the input mapping"
        )

    def test_rehydration_pairs_each_value_with_its_own_name(self, analysis: str, enabled) -> None:
        _store(analysis)
        row = get_feature_vector(analysis)
        assert row is not None
        assert vector_as_mapping(row) == {"entropy": 1.0, "apis": 2.0, "size": 3.0}
        assert vector_as_mapping(row) == VALUES

    def test_reordering_the_input_dict_changes_nothing(self, analysis: str, enabled) -> None:
        _store(analysis)
        first = list(get_feature_vector(analysis).values)

        shuffled = {"apis": 2.0, "size": 3.0, "entropy": 1.0}
        second = _store(analysis, values=shuffled)
        assert list(second.values) == first

    def test_the_schema_digest_covers_order_not_just_membership(self) -> None:
        """Order is part of a schema's identity, so the digest must see it."""
        assert names_digest(["a", "b"]) != names_digest(["b", "a"])
        assert names_digest(["a", "b"]) == names_digest(["a", "b"])


# ------------------------------------------------------------------ refusal, not coercion


class TestRefusesRatherThanCoerces:
    def test_a_missing_feature_is_refused(self, analysis: str, enabled) -> None:
        partial = {"entropy": 1.0, "size": 3.0}
        with pytest.raises(SchemaIncompatible) as excinfo:
            _store(analysis, values=partial)
        assert "missing" in str(excinfo.value).lower()
        assert stats()["vectors"] == 0, "a refused vector must leave nothing behind"

    def test_an_unexpected_feature_is_refused(self, analysis: str, enabled) -> None:
        extra = dict(VALUES, surprise=9.0)
        with pytest.raises(SchemaIncompatible) as excinfo:
            _store(analysis, values=extra)
        assert "absent from the schema" in str(excinfo.value)
        assert stats()["vectors"] == 0

    def test_a_non_numeric_feature_is_refused_not_zeroed(self, analysis: str, enabled) -> None:
        """Padding with 0.0 would look like a complete vector with a real finding
        of "nothing there", which is the worst possible outcome."""
        bad = dict(VALUES, entropy="high")
        with pytest.raises(SchemaIncompatible) as excinfo:
            _store(analysis, values=bad)
        assert "entropy" in str(excinfo.value)
        assert stats()["vectors"] == 0

    def test_booleans_are_accepted_as_numbers(self, analysis: str, enabled) -> None:
        """A bool is an int in Python and a real feature value here, so refusing
        it would be a false positive."""
        row = _store(analysis, values={"entropy": True, "apis": False, "size": 2})
        assert list(row.values) == [1.0, 0.0, 2.0]

    def test_a_vector_for_an_unknown_analysis_is_refused(self, enabled) -> None:
        with pytest.raises(KeyError):
            _store("no-such-analysis")
        assert stats()["vectors"] == 0

    def test_a_mismatched_extractor_version_is_refused(self, analysis: str, enabled) -> None:
        _store(analysis)  # registers fs-7 at EXTRACTOR
        with pytest.raises(SchemaIncompatible) as excinfo:
            _store(analysis, extractor_version="extractor-8")
        assert "extractor" in str(excinfo.value)


# -------------------------------------------------------------------- schema rows


class TestSchemaRegistration:
    def test_registration_is_idempotent(self) -> None:
        first = ensure_feature_schema(
            schema_id="fs-idem",
            extractor_version=EXTRACTOR,
            feature_names=NAMES,
        )
        second = ensure_feature_schema(
            schema_id="fs-idem",
            extractor_version=EXTRACTOR,
            feature_names=NAMES,
        )
        assert first.id == second.id
        with session_scope() as db:
            count = db.execute(
                select(func.count())
                .select_from(FeatureSchema)
                .where(FeatureSchema.schema_id == "fs-idem")
            ).scalar_one()
        assert count == 1, "re-running registration must not accumulate rows"

    def test_redefining_a_schema_with_a_different_order_is_refused(self) -> None:
        ensure_feature_schema(
            schema_id="fs-fixed", extractor_version=EXTRACTOR, feature_names=NAMES
        )
        with pytest.raises(SchemaIncompatible) as excinfo:
            ensure_feature_schema(
                schema_id="fs-fixed",
                extractor_version=EXTRACTOR,
                feature_names=list(reversed(NAMES)),
            )
        assert "refusing to redefine" in str(excinfo.value)

    def test_an_empty_schema_is_refused(self) -> None:
        with pytest.raises(ValueError):
            ensure_feature_schema(
                schema_id="fs-empty", extractor_version=EXTRACTOR, feature_names=[]
            )

    def test_get_returns_none_for_an_unregistered_schema(self) -> None:
        assert get_feature_schema("fs-never-registered") is None

    def test_an_explicitly_registered_schema_is_reused_not_duplicated(
        self, analysis: str, enabled
    ) -> None:
        ensure_feature_schema(
            schema_id="fs-shared", extractor_version=EXTRACTOR, feature_names=NAMES
        )
        _store(analysis, schema_id="fs-shared")
        with session_scope() as db:
            count = db.execute(
                select(func.count())
                .select_from(FeatureSchema)
                .where(FeatureSchema.schema_id == "fs-shared")
            ).scalar_one()
        assert count == 1


# --------------------------------------------------------------------- round trip


class TestRoundTrip:
    def test_a_stored_vector_verifies(self, analysis: str, enabled) -> None:
        row = _store(analysis)
        assert verify_round_trip(row) is True
        assert row.values_digest == vector_digest([1.0, 2.0, 3.0])

    def test_tampering_with_a_stored_vector_is_detected(self, analysis: str, enabled) -> None:
        """The digest is the proof that a restore was lossless, so it has to fail
        on a changed row -- otherwise recovery tooling would report success on a
        corrupt database."""
        _store(analysis)
        with session_scope() as db:
            db.execute(
                update(FeatureVector)
                .values(values=[9.0, 9.0, 9.0])
                .where(FeatureVector.values_digest == vector_digest([1.0, 2.0, 3.0]))
            )
        row = get_feature_vector(analysis)
        assert row is not None
        assert verify_round_trip(row) is False

    def test_a_drifted_schema_is_detected_on_rehydration(self, analysis: str) -> None:
        """If a vector and its schema ever disagree on length, say so rather than
        zipping them into a plausible-looking mapping.

        The row is built directly rather than through the writer, because the
        writer is the thing that prevents the drift; the reader has to cope with
        it regardless. It is then read back through the public accessor, which is
        also the check that the accessor returns a usable row.
        """
        with session_scope() as db:
            schema = ensure_feature_schema(
                schema_id="fs-drift", extractor_version=EXTRACTOR, feature_names=NAMES
            )
            analysis_row = db.execute(
                select(AnalysisModel).where(AnalysisModel.external_id == analysis)
            ).scalar_one()
            db.add(
                FeatureVector(
                    analysis_id=analysis_row.id,
                    feature_schema_id=schema.id,
                    model_name="xgboost",
                    model_version="1.0",
                    extractor_version=EXTRACTOR,
                    feature_count=2,
                    values=[1.0, 2.0],
                    values_digest=vector_digest([1.0, 2.0]),
                )
            )

        stored = get_feature_vector(analysis)
        assert stored is not None
        with pytest.raises(SchemaIncompatible) as excinfo:
            vector_as_mapping(stored)
        assert "3 features" in str(excinfo.value)

    def test_multiple_vectors_per_analysis_are_all_kept(self, analysis: str, enabled) -> None:
        _store(analysis)
        _store(analysis)
        assert len(list_feature_vectors(analysis)) == 2


# ---------------------------------------------------------------------- retention


class TestRetention:
    def test_the_count_cap_deletes_the_oldest_first(
        self, monkeypatch: pytest.MonkeyPatch, enabled
    ) -> None:
        monkeypatch.setattr(settings, "feature_storage_max_vectors", 3)
        monkeypatch.setattr(settings, "feature_retention_days", 0)
        for index in range(5):
            analysis_store.create(
                f"cap-{index}",
                file_name="a.exe",
                file_type="pe",
                sha256=f"{index:064x}",
                file_size=10,
            )
            _store(f"cap-{index}")

        # Each write prunes, so the cap was enforced on every insert past the
        # third rather than only by an explicit call.
        assert stats()["vectors"] == 3

        with session_scope() as db:
            kept = {
                external
                for (external,) in db.execute(
                    select(AnalysisModel.external_id).join(
                        FeatureVector, FeatureVector.analysis_id == AnalysisModel.id
                    )
                ).all()
            }

        # The survivors are the newest three, not an arbitrary three.
        assert len(kept) == 3
        assert {"cap-3", "cap-4"} <= kept
        assert "cap-0" not in kept

    def test_the_age_cap_deletes_expired_rows(
        self, monkeypatch: pytest.MonkeyPatch, enabled
    ) -> None:
        monkeypatch.setattr(settings, "feature_storage_max_vectors", 0)
        monkeypatch.setattr(settings, "feature_retention_days", 7)
        analysis_store.create(
            "age-old",
            file_name="a.exe",
            file_type="pe",
            sha256="a" * 64,
            file_size=10,
        )
        _store("age-old")

        stale = datetime.now(timezone.utc) - timedelta(days=30)
        with session_scope() as db:
            db.execute(update(FeatureVector).values(created_at=stale))

        removed = prune()
        assert removed["by_age"] == 1
        assert stats()["vectors"] == 0

    def test_a_fresh_row_survives_the_age_cap(
        self, monkeypatch: pytest.MonkeyPatch, enabled, analysis: str
    ) -> None:
        monkeypatch.setattr(settings, "feature_retention_days", 7)
        _store(analysis)
        assert prune()["by_age"] == 0
        assert stats()["vectors"] == 1

    def test_zero_disables_a_limit(self, monkeypatch: pytest.MonkeyPatch, enabled) -> None:
        monkeypatch.setattr(settings, "feature_storage_max_vectors", 0)
        monkeypatch.setattr(settings, "feature_retention_days", 0)
        for index in range(4):
            analysis_store.create(
                f"unbounded-{index}",
                file_name="a.exe",
                file_type="pe",
                sha256=f"{index:064x}",
                file_size=10,
            )
            _store(f"unbounded-{index}")
        assert prune() == {"by_age": 0, "by_count": 0}
        assert stats()["vectors"] == 4

    def test_stats_report_the_configured_limits(self, enabled, analysis: str) -> None:
        _store(analysis)
        report = stats()
        assert report["enabled"] is True
        assert report["vectors"] == 1
        assert report["schemas"] >= 1
        assert report["max_vectors"] == settings.feature_storage_max_vectors
        assert report["retention_days"] == settings.feature_retention_days
        assert report["oldest_vector_at"], "a stored vector must have an age"


# ------------------------------------------------------------------- no file contents


class TestStoresNoFileContents:
    def test_a_vector_holds_only_numbers(self, analysis: str, enabled) -> None:
        row = _store(analysis)
        assert all(isinstance(v, float) for v in row.values)
        assert row.feature_count == len(NAMES)

    def test_no_column_holds_a_filename_or_bytes(self, analysis: str, enabled) -> None:
        """The vector is derived data about a sample, never the sample."""
        row = _store(analysis)
        blob = repr([row.values, row.values_digest, row.model_name, row.model_version])
        assert "a.exe" not in blob
        assert "MZ" not in blob


# ------------------------------------------------------------- background distribution


class TestBackgroundDistributionIsInert:
    def test_no_production_path_builds_a_background_dataset(self, analysis: str, enabled) -> None:
        """Storing a vector must not register a baseline as a side effect.

        This is the M6/M7 honesty guarantee: a background distribution assembled
        from whatever happened to be uploaded would carry selection bias and
        would then silently change every explanation the system emits.
        """
        for index in range(5):
            analysis_store.create(
                f"bg-{index}",
                file_name="a.exe",
                file_type="pe",
                sha256=f"{index:064x}",
                file_size=10,
            )
            _store(f"bg-{index}")

        with session_scope() as db:
            assert (
                db.execute(select(func.count()).select_from(ShapBackgroundDataset)).scalar_one()
                == 0
            )

    def test_a_dataset_is_not_usable_until_validated(self) -> None:
        assert BACKGROUND_USABLE == {"validated"}

    def test_usable_requires_validated_status(self) -> None:
        """Validation is what makes a dataset usable, and the CHECK on the table
        means ``validated`` cannot be reached without saying why these samples
        were chosen."""
        with session_scope() as db:
            schema = ensure_feature_schema(
                schema_id="fs-bg", extractor_version=EXTRACTOR, feature_names=NAMES
            )
            dataset = ShapBackgroundDataset(
                name="baseline",
                version="1",
                feature_schema_id=schema.id,
                sample_count=0,
                status="draft",
            )
            db.add(dataset)
            db.flush()
            assert dataset.is_usable is False

            dataset.status = "validated"
            dataset.selection_rationale = "stratified sample of the training corpus"
            db.flush()
            assert dataset.is_usable is True

            dataset.status = "superseded"
            db.flush()
            assert dataset.is_usable is False

    def test_validation_requires_a_selection_rationale(self) -> None:
        """A CHECK enforces this, so a dataset cannot be validated by accident
        with no record of why these samples were chosen."""
        from sqlalchemy.exc import IntegrityError

        with pytest.raises(IntegrityError):
            with session_scope() as db:
                schema = ensure_feature_schema(
                    schema_id="fs-bg2", extractor_version=EXTRACTOR, feature_names=NAMES
                )
                db.add(
                    ShapBackgroundDataset(
                        name="no-rationale",
                        version="1",
                        feature_schema_id=schema.id,
                        sample_count=10,
                        selection_rationale=None,
                        status="validated",
                    )
                )
                db.flush()

    def test_a_validated_dataset_is_not_automatically_usable_for_explanations(
        self,
    ) -> None:
        """Usability is a separate, explicit decision from validation."""
        with session_scope() as db:
            schema = ensure_feature_schema(
                schema_id="fs-bg3", extractor_version=EXTRACTOR, feature_names=NAMES
            )
            dataset = ShapBackgroundDataset(
                name="rationale-present",
                version="1",
                feature_schema_id=schema.id,
                sample_count=10,
                selection_rationale="stratified sample of the training corpus",
                status="validated",
            )
            db.add(dataset)
            db.flush()
            assert dataset.is_usable is True
            assert dataset.usable_for_explanations is False, (
                "validating a dataset must not by itself switch on its use in "
                "explanations; that is a separate decision"
            )

    def test_every_status_is_known(self) -> None:
        assert set(BACKGROUND_STATUSES) == {
            "draft",
            "validated",
            "rejected",
            "superseded",
        }
