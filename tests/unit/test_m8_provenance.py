"""M8: metric provenance, artifact binding, and dataset validation truthfulness.

The claims under test are all of the form "the system must not claim more than
it knows". A registry that reports a healthy dataset it has never measured, or a
sidecar whose number cannot be tied to the artifact beside it, is worse than one
that reports nothing, because the claim is trusted.

Every fixture here is synthetic and local. No test reads the real multi-gigabyte
dataset collection or loads the 1.4 GB random forest.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import TYPE_CHECKING, cast

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

if TYPE_CHECKING:  # pragma: no cover - typing only
    from sqlalchemy import Table

from malguard.ml.provenance import (
    MetricClass,
    load_record,
    sha256_file,
    verify_binding,
)
from tests.conftest import requires_models  # noqa: E402

#: This module asserts properties of the shipped deployment, not of the
#: source. The guard skips it where those artefacts are absent -- a clean
#: checkout and every CI runner -- and asserts normally where they exist.
pytestmark = requires_models


class _Omit:
    """Sentinel so ``None`` can be passed explicitly to a column."""


_OMIT = _Omit()


def _constraint_names(create_sql: str) -> list[str]:
    """Extract CHECK constraint names from a SQLite ``CREATE TABLE`` statement."""
    return re.findall(r"CONSTRAINT\s+(\w+)\s+CHECK", create_sql, re.IGNORECASE)


# ---------------------------------------------------------------------------
# evidence classes
# ---------------------------------------------------------------------------


class TestMetricClasses:
    def test_ordering_is_documented_and_distinct(self) -> None:
        assert {c.value for c in MetricClass} == {"A", "B", "C", "D"}
        for cls in MetricClass:
            assert cls.label, "every class needs a human-readable meaning"

    def test_worst_class_reports_the_weakest_number(self) -> None:
        """A record is only as trustworthy as its shakiest metric."""
        from malguard.ml.provenance import MetricProvenance, ProvenanceRecord

        rec = ProvenanceRecord(
            name="m",
            version="1",
            model_type="xgboost",
            target_analyzer="universal",
            metrics=[
                MetricProvenance("test_accuracy", 0.9, MetricClass.A, "pdf"),
                MetricProvenance("test_f1", 0.9, MetricClass.C, "pooled"),
            ],
        )
        assert rec.worst_class() is MetricClass.C
        assert rec.class_counts() == {"A": 1, "B": 0, "C": 1, "D": 0}

    def test_a_record_with_no_metrics_is_class_d_not_a(self) -> None:
        """Silence is not evidence. Missing metrics must not read as strong."""
        from malguard.ml.provenance import ProvenanceRecord

        rec = ProvenanceRecord(
            name="m", version="1", model_type="x", target_analyzer="universal"
        )
        assert rec.worst_class() is MetricClass.D


# ---------------------------------------------------------------------------
# artifact binding
# ---------------------------------------------------------------------------


def _write_pair(tmp_path: Path, payload: bytes = b"weights") -> tuple[Path, Path]:
    artifact = tmp_path / "m_v1.0.joblib"
    artifact.write_bytes(payload)
    sidecar = tmp_path / "m_v1.0.json"
    sidecar.write_text(
        json.dumps(
            {
                "name": "m",
                "version": "1.0",
                "model_type": "xgboost",
                "target_analyzer": "universal",
                "feature_names": ["a", "b"],
                "metrics": {"test_accuracy": 0.5},
                "is_active": True,
                "provenance": {
                    "artifact_sha256": sha256_file(artifact),
                    "n_features": 2,
                    "schema_id": "deadbeefdeadbeef",
                },
            }
        ),
        encoding="utf-8",
    )
    return sidecar, artifact


class TestArtifactBinding:
    def test_matching_digest_verifies(self, tmp_path: Path) -> None:
        sidecar, artifact = _write_pair(tmp_path)
        ok, detail = verify_binding(sidecar, artifact)
        assert ok, detail

    def test_modified_artifact_is_detected(self, tmp_path: Path) -> None:
        sidecar, artifact = _write_pair(tmp_path)
        artifact.write_bytes(b"tampered")
        ok, detail = verify_binding(sidecar, artifact)
        assert not ok
        assert "drift" in detail.lower()

    def test_unbound_sidecar_is_unbound_not_valid(self, tmp_path: Path) -> None:
        """No provenance block means *unknown*, and must not report OK."""
        sidecar, artifact = _write_pair(tmp_path)
        data = json.loads(sidecar.read_text())
        del data["provenance"]
        sidecar.write_text(json.dumps(data))
        ok, detail = verify_binding(sidecar, artifact)
        assert not ok
        assert "no provenance" in detail.lower()

    def test_missing_artifact_and_missing_sidecar_are_distinguished(
        self, tmp_path: Path
    ) -> None:
        sidecar, artifact = _write_pair(tmp_path)
        artifact.unlink()
        ok, detail = verify_binding(sidecar, artifact)
        assert not ok and "artifact missing" in detail
        sidecar.unlink()
        ok, detail = verify_binding(sidecar, artifact)
        assert not ok and "sidecar missing" in detail

    def test_load_record_defaults_missing_provenance_to_class_c(self, tmp_path: Path):
        """A pre-M8 sidecar must not have its metrics silently upgraded."""
        sidecar = tmp_path / "old_v1.0.json"
        sidecar.write_text(
            json.dumps(
                {
                    "name": "old",
                    "version": "1.0",
                    "feature_names": ["a", "b", "c"],
                    "metrics": {"test_accuracy": 0.99},
                }
            ),
            encoding="utf-8",
        )
        rec = load_record(sidecar)
        assert [m.evidence_class for m in rec.metrics] == [MetricClass.C]
        assert rec.n_features == 3
        assert rec.notes and "no provenance block" in rec.notes[0]

    def test_load_record_preserves_per_metric_classes(self, tmp_path: Path) -> None:
        sidecar, _ = _write_pair(tmp_path)
        data = json.loads(sidecar.read_text())
        data["provenance"]["metrics"] = {
            "test_accuracy": {"evidence_class": "A", "scope": "pdf", "evidence": "e"},
        }
        sidecar.write_text(json.dumps(data))
        rec = load_record(sidecar)
        assert rec.metrics[0].evidence_class is MetricClass.A
        assert rec.metrics[0].scope == "pdf"

    def test_unknown_class_string_falls_back_to_c(self, tmp_path: Path) -> None:
        sidecar, _ = _write_pair(tmp_path)
        data = json.loads(sidecar.read_text())
        data["provenance"]["metrics"] = {"test_accuracy": {"evidence_class": "Z"}}
        sidecar.write_text(json.dumps(data))
        rec = load_record(sidecar)
        assert rec.metrics[0].evidence_class is MetricClass.C

    def test_round_trip_through_sidecar_form(self, tmp_path: Path) -> None:
        sidecar, _ = _write_pair(tmp_path)
        rec = load_record(sidecar)
        block = rec.to_sidecar()["provenance"]
        assert block["artifact_sha256"] == rec.artifact_sha256
        assert block["worst_evidence_class"] == rec.worst_class().value


# ---------------------------------------------------------------------------
# the real sidecars
# ---------------------------------------------------------------------------


class TestShippedSidecars:
    """These read the repo's own models/*.json. Cheap: no artifact is loaded."""

    @pytest.fixture(scope="class")
    @classmethod
    def models_dir(cls) -> Path:
        d = Path(__file__).resolve().parents[2] / "models"
        if not d.is_dir():
            pytest.skip("models/ not present")
        return d

    def test_every_shipped_sidecar_carries_provenance(self, models_dir: Path) -> None:
        from malguard.ml.discovery import is_sidecar_name

        for path in sorted(models_dir.glob("*.json")):
            if not is_sidecar_name(path):
                continue
            data = json.loads(path.read_text())
            assert "provenance" in data, f"{path.name} has no M8 provenance block"
            assert data["provenance"].get("schema_id") or data["provenance"].get(
                "contract_schema_id"
            ), f"{path.name} has no schema identifier in provenance"
            assert data["provenance"].get("artifact_sha256")

    def test_stamping_did_not_alter_recorded_metrics(self, models_dir: Path) -> None:
        """Provenance is additive. The M3 audit's numbers must be untouched."""
        expected = {
            "test_accuracy": 0.9621848184818482,
            "test_auc_roc": 0.9944686695095253,
            "test_f1": 0.961926091825308,
            "test_precision": 0.9685528067933165,
            "test_recall": 0.9553894389438944,
            "test_mcc": 0.9244550183637873,
            "inference_speed_ms_per_sample": 0.0017009495508552778,
            "test_tp": 578966,
            "test_fp": 18798,
            "test_tn": 587202,
            "test_fn": 27034,
        }
        metrics = json.loads((models_dir / "xgboost_v1.0.json").read_text())["metrics"]
        assert metrics == expected

    def test_pooled_metrics_are_not_class_a(self, models_dir: Path) -> None:
        """The pooled 6-format average was never reproduced; it must not claim to be."""
        rec = load_record(models_dir / "xgboost_v1.0.json")
        by_name = {m.metric: m for m in rec.metrics}
        assert by_name["test_accuracy"].evidence_class is MetricClass.C
        assert "pooled" in by_name["test_accuracy"].scope

    def test_reproduced_per_format_metrics_are_class_a(self, models_dir: Path) -> None:
        rec = load_record(models_dir / "xgboost_v1.0.json")
        by_name = {m.metric: m for m in rec.metrics}
        for metric in (
            "pdf_test_accuracy",
            "pdf_test_auc_roc",
            "apk_test_accuracy",
            "apk_test_auc_roc",
        ):
            assert by_name[metric].evidence_class is MetricClass.A
            assert by_name[metric].evidence, "class A requires cited evidence"

    def test_reproduced_values_match_the_stored_evidence(self, models_dir: Path) -> None:
        """Class A numbers must equal the ones in the M3 evidence file."""
        evidence_path = (
            Path(__file__).resolve().parents[2]
            / "docs/audit/evidence/m3/heldout_split_metrics.json"
        )
        if not evidence_path.is_file():
            pytest.skip("M3 evidence not present")
        evidence = json.loads(evidence_path.read_text())
        rec = load_record(models_dir / "xgboost_v1.0.json")
        by_name = {m.metric: m for m in rec.metrics}

        for fmt in ("pdf", "apk"):
            recorded = evidence[fmt]
            assert by_name[f"{fmt}_test_accuracy"].value == pytest.approx(
                recorded["accuracy"], abs=1e-12
            )
            assert by_name[f"{fmt}_test_auc_roc"].value == pytest.approx(
                recorded["auc_roc"], abs=1e-12
            )
            assert by_name[f"{fmt}_test_mcc"].value == pytest.approx(
                recorded["mcc"], abs=1e-12
            )

    def test_provenance_only_metrics_survive_a_round_trip(
        self, models_dir: Path
    ) -> None:
        """The reproduced per-format figures are not in the sidecar's historical
        ``metrics`` block, so reading provenance must not drop them."""
        rec = load_record(models_dir / "xgboost_v1.0.json")
        by_name = {m.metric: m for m in rec.metrics}
        assert "pdf_test_accuracy" in by_name
        assert by_name["pdf_test_accuracy"].value is not None
        # ...and they are additive: the historical block is untouched.
        raw = json.loads((models_dir / "xgboost_v1.0.json").read_text())
        assert "pdf_test_accuracy" not in raw["metrics"]
        assert len(raw["metrics"]) == 11

    def test_mislabelled_latency_is_class_d(self, models_dir: Path) -> None:
        for name in ("xgboost_v1.0", "lightgbm_v1.0", "random_forest_v1.0"):
            rec = load_record(models_dir / f"{name}.json")
            speed = next(m for m in rec.metrics if "speed" in m.metric)
            assert speed.evidence_class is MetricClass.D

    def test_test_set_selection_leakage_is_recorded(self, models_dir: Path) -> None:
        for name in ("xgboost_v1.0", "lightgbm_v1.0", "random_forest_v1.0"):
            rec = load_record(models_dir / f"{name}.json")
            assert any("TEST-SET MODEL SELECTION" in d for d in rec.defects)
            assert rec.to_reach_a, "a C/D record must state what would fix it"

    def test_sidecar_schema_id_matches_the_feature_contract(
        self, models_dir: Path
    ) -> None:
        from malguard.ml.universal_schema import FEATURE_NAMES

        expected_schema_id = __import__("hashlib").sha256(
            "\n".join(FEATURE_NAMES).encode("utf-8")
        ).hexdigest()[:16]
        # Only sidecars that declare the universal schema are checked against
        # it. Archive, PE, ELF, and legacy-Office formats each have their own
        # schema and feature count; they must not be measured against the
        # 231-feature EMBER2024 universal contract.
        for path in sorted(models_dir.glob("*.json")):
            data = json.loads(path.read_text())
            prov = data.get("provenance") or {}
            schema_id = prov.get("schema_id")
            if schema_id != expected_schema_id:
                continue
            assert data["provenance"]["n_features"] == len(FEATURE_NAMES), (
                f"{path.name} declares the universal schema but records "
                f"{data['provenance']['n_features']} features"
            )

    def test_registry_report_does_not_load_models(self, models_dir: Path) -> None:
        """The report must stay cheap; the random forest is 1.4 GB."""
        from malguard.ml.registry.model_registry import ModelRegistry

        registry = ModelRegistry(models_dir)
        report = registry.provenance_report()
        assert "route_selections.json" not in registry.verify_bindings()
        assert all(entry["name"] != "route_selections" for entry in report)
        assert report
        for entry in report:
            assert entry["worst_evidence_class"] in {"A", "B", "C", "D", "unprovenanced"}, (
                f"{entry['name']} v{entry['version']}: unexpected evidence class "
                f"{entry['worst_evidence_class']!r}"
            )
            assert isinstance(entry["n_features"], int) and entry["n_features"] > 0, (
                f"{entry['name']} v{entry['version']}: invalid feature count "
                f"{entry['n_features']}"
            )


# ---------------------------------------------------------------------------
# persistence: unknown must stay unknown
# ---------------------------------------------------------------------------


class TestDatasetVersionSchema:
    """Migration 8c1d4f2a9b30 exists to stop NULL being reported as zero."""

    @pytest.fixture
    def engine(self):
        from sqlalchemy import create_engine

        from malguard.db.models import dataset_version  # noqa: F401

        eng = create_engine("sqlite://")
        dataset_version.DatasetVersion.__table__.create(eng)
        yield eng
        eng.dispose()

    def _insert(self, engine, **overrides) -> None:
        import uuid
        from datetime import datetime, timezone

        row = {
            "id": str(uuid.uuid4()),
            "name": "t",
            "version": "1",
            "target_analyzer": "universal",
            "storage_path": "x",
            "is_ready": 0,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "file_count": None,
            "malware_count": None,
            "benign_count": None,
            "num_samples": None,
            "total_bytes": None,
            "files_hashed": None,
            "unique_files": None,
            "duplicate_files": None,
            "validation_state": None,
            "validation_tier": None,
            "required_feature_coverage": None,
            "duplicate_bytes": None,
        }
        row.update({k: v for k, v in overrides.items() if v is not _OMIT})
        cols = ",".join(row)
        with engine.connect() as conn:
            try:
                conn.execute(
                    text(
                        f"INSERT INTO dataset_versions ({cols}) "
                        f"VALUES ({','.join(':' + c for c in row)})"
                    ),
                    row,
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise

    def test_unmeasured_counts_are_stored_as_null(self, engine) -> None:
        self._insert(engine)
        with engine.connect() as conn:
            row = conn.execute(
                text("SELECT file_count, malware_count, benign_count FROM dataset_versions")
            ).fetchone()
        assert tuple(row) == (None, None, None), "unknown counts must not become 0"

    @pytest.mark.parametrize("state", ["bogus", "", "VALIDATED", "healthy", "validated "])
    def test_unknown_validation_state_is_rejected(self, engine, state: str) -> None:
        with pytest.raises(IntegrityError):
            self._insert(engine, validation_state=state)

    @pytest.mark.parametrize(
        "state",
        ["available", "missing", "validation_pending", "validated", "validation_failed",
         "unsupported"],
    )
    def test_every_documented_state_is_accepted(self, engine, state: str) -> None:
        self._insert(engine, validation_state=state)

    @pytest.mark.parametrize(
        "tier", ["none", "probe", "structure", "schema", "labels", "integrity", "full"]
    )
    def test_every_documented_tier_is_accepted(self, engine, tier: str) -> None:
        self._insert(engine, validation_tier=tier)

    def test_unknown_tier_is_rejected(self, engine) -> None:
        with pytest.raises(IntegrityError):
            self._insert(engine, validation_tier="deep")

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"file_count": -1},
            {"malware_count": -1},
            {"benign_count": -1},
            {"num_samples": -1},
            {"total_bytes": -1},
            {"duplicate_bytes": -1},
            {"files_hashed": -1},
            {"unique_files": -1},
            {"duplicate_files": -1},
        ],
    )
    def test_negative_measurements_are_rejected(self, engine, kwargs) -> None:
        with pytest.raises(IntegrityError):
            self._insert(engine, **kwargs)

    @pytest.mark.parametrize("value", [1.5, -0.1, 2.0])
    def test_coverage_must_be_a_fraction(self, engine, value: float) -> None:
        with pytest.raises(IntegrityError):
            self._insert(engine, required_feature_coverage=value)

    def test_coverage_boundaries_are_allowed(self, engine) -> None:
        self._insert(engine, required_feature_coverage=0.0)
        self._insert(engine, required_feature_coverage=1.0)

    @pytest.mark.parametrize(
        "state", [None, "validation_pending", "available", "missing",
                  "validation_failed", "unsupported"],
    )
    def test_ready_requires_a_validated_state(self, engine, state) -> None:
        """The NULL case matters: ``NULL = 'validated'`` is UNKNOWN in SQL and a
        CHECK passes on UNKNOWN, so without COALESCE an unmeasured row could
        claim readiness."""
        with pytest.raises(IntegrityError):
            self._insert(engine, is_ready=1, validation_state=state)

    def test_ready_is_allowed_once_validated(self, engine) -> None:
        self._insert(engine, is_ready=1, validation_state="validated")
        with engine.connect() as conn:
            assert conn.execute(text("SELECT is_ready FROM dataset_versions")).scalar() == 1

    def test_bounded_scan_is_readable_as_incomplete(self, engine) -> None:
        """A truncated integrity scan must be storable and self-describing."""
        self._insert(
            engine,
            duplicate_bytes=2_604_879_530,
            integrity_complete=0,
            validation_state="validation_pending",
        )
        with engine.connect() as conn:
            row = conn.execute(
                text(
                    "SELECT duplicate_bytes, integrity_complete, validation_state "
                    "FROM dataset_versions"
                )
            ).fetchone()
        assert tuple(row) == (2_604_879_530, 0, "validation_pending")

    def test_health_status_is_optional_not_required(self, engine) -> None:
        self._insert(engine)
        with engine.connect() as conn:
            assert conn.execute(text("SELECT health_status FROM dataset_versions")).scalar() is None

    def test_zero_counts_remain_legal(self, engine) -> None:
        """0 is a real measurement and must not be conflated with unknown."""
        self._insert(engine, file_count=0, malware_count=0, benign_count=0)
        with engine.connect() as conn:
            row = conn.execute(
                text("SELECT file_count FROM dataset_versions")
            ).fetchone()
        assert row[0] == 0


class TestMigrationMatchesModel:
    """The migration and the ORM must agree, or `create_all` and Alembic diverge."""

    def _migrated_constraints(self, tmp_path: Path) -> set[str]:
        import subprocess
        import sys
        import textwrap

        db = tmp_path / "m.db"
        repo = Path(__file__).resolve().parents[2]
        # Written to a file rather than passed to `python -c`: a Windows path
        # embedded in a shell-quoted one-liner is exactly the kind of thing that
        # silently mangles and then looks like a migration failure.
        script = tmp_path / "upgrade.py"
        script.write_text(
            textwrap.dedent(
                f"""
                import sys
                from alembic import command
                from alembic.config import Config

                repo = {str(repo)!r}
                db = {str(db)!r}
                cfg = Config(repo + "/alembic.ini")
                cfg.set_main_option("sqlalchemy.url", "sqlite:///" + db.replace("\\\\", "/"))
                command.upgrade(cfg, "head")
                """
            ),
            encoding="utf-8",
        )
        result = subprocess.run(
            [sys.executable, str(script)],
            cwd=repo,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            pytest.fail(f"alembic upgrade failed: {result.stdout[-500:]} {result.stderr[-500:]}")
        with sqlite3.connect(db) as conn:
            found = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name='dataset_versions'"
            ).fetchall()
            assert found, "migration did not create dataset_versions"
            sql = conn.execute(
                "SELECT sql FROM sqlite_master WHERE name='dataset_versions'"
            ).fetchone()[0]
        return set(_constraint_names(sql))

    def test_migrated_schema_has_the_same_guards(self, tmp_path: Path) -> None:
        from sqlalchemy import CheckConstraint

        from malguard.db.models.dataset_version import DatasetVersion

        migrated = self._migrated_constraints(tmp_path)
        # __table__ is typed as FromClause, which does not declare .constraints;
        # the cast restores the Table view mypy needs here.
        table = cast("Table", DatasetVersion.__table__)
        declared = {
            c.name
            for c in table.constraints
            if isinstance(c, CheckConstraint) and c.name is not None
        }
        assert declared, "the model must declare its CHECK constraints"
        missing = declared - migrated
        assert not missing, f"constraints in the model but not the migration: {missing}"
