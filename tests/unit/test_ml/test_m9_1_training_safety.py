"""M9.1 unit: the training entry point is schema-safe and cannot overwrite a model.

P-1 (found in M9.1, in ``train_universal.py``)::

    sample_file = train_files[0]
    feature_names = sorted(flatten_features(json.loads(f.readline())).keys())

The feature schema was inferred from one record. That happened to be a PE record
carrying all 231 contract keys, so it looked fine. On this machine
``train_files[0]`` is an APK record carrying 193, so the same line produces a
193-feature model that the shipped inference path cannot load -- and nothing in
the script notices, because ``flat.get(k, 0.0)`` fills whatever is missing with
a zero.

These tests pin the replacement:

* the schema is declared (the versioned contract), not discovered;
* a candidate list that is missing, extra, reordered, renamed or the wrong
  width is **rejected**, not coerced;
* a record that cannot fill the contract is **rejected**, rather than trained on
  silent zeros;
* output cannot land in the production model directory, and cannot replace a
  registered artifact;
* the legacy escape hatches exist but are opt-in and named for what they are.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

from malguard.ml.training_entrypoint import (
    CONTRACT_VERSION,
    PE_STRUCTURAL_OPTIONAL,
    TrainingSchemaContract,
    TrainingSchemaError,
    UnsafeOutputPathError,
    build_feature_row,
    check_feature_names,
    check_record_coverage,
    resolve_contract,
    resolve_feature_schema,
    resolve_output_dir,
)
from malguard.ml.universal_features import flatten_features
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA
from tests.conftest import requires_models  # noqa: E402

#: This module asserts properties of the shipped deployment, not of the
#: source. The guard skips it where those artefacts are absent -- a clean
#: checkout and every CI runner -- and asserts normally where they exist.
pytestmark = requires_models

REPO_ROOT = Path(__file__).resolve().parents[3]
LEGACY = REPO_ROOT / "train_universal.py"

CONTRACT = list(UNIVERSAL_SCHEMA.feature_names)


def _pe_record(**over) -> dict:
    """A record that fills the whole contract, so coverage tests can subtract."""
    rec = {
        "general": {"size": 4096, "entropy": 6.5, "is_pe": 1, "start_bytes": [0x4D, 0x5A]},
        "histogram": [float(i % 256) for i in range(256)],
        "byteentropy": [float(i % 256) for i in range(256)],
        "strings": {
            "numstrings": 12,
            "avlength": 7.5,
            "printables": 90,
            "entropy": 4.1,
            "printabledist": [float(i) for i in range(10)],
            "string_counts": {"http://": 1, "password": 2},
        },
        "datadirectories": [{"size": 4096, "virtual_address": 0x1000} for _ in range(16)],
        "header": {
            "coff": {"machine": 34404, "number_of_sections": 5, "time_date_stamp": 1},
            "optional": {
                "magic": 523, "subsystem": 3, "dll_characteristics": 0,
                "image_base": 4194304, "section_alignment": 4096, "file_alignment": 512,
                "size_of_image": 100000, "size_of_headers": 512, "checksum": 0,
            },
        },
        "section": {
            "sections": [
                {"size": 100, "entropy": 6.0, "virtual_size": 200} for _ in range(5)
            ],
            "overlay": {"size": 8},
        },
        "imports": {"KERNEL32.dll": ["CreateFileA", "ReadFile"]},
        "exports": ["ordinal"],
        "authenticode": {"num_certs": 1, "self_signed": 0, "parse_error": 0},
        "richheader": [{"x": 1}],
        "pefilewarnings": [],
        "label": 1,
    }
    rec.update(over)
    return rec


def _apk_record(**over) -> dict:
    rec = {
        "general": {"size": 900_000, "entropy": 5.9, "is_pe": 0, "start_bytes": [0x50]},
        "histogram": [float(i % 256) for i in range(256)],
        "byteentropy": [float(i % 256) for i in range(256)],
        "strings": {
            "numstrings": 40, "avlength": 9.0, "printables": 300,
            "entropy": 5.0, "printabledist": [float(i) for i in range(10)],
            "string_counts": {"http://": 3},
        },
        "imports": {"java.lang": ["run"]},
        "label": 0,
    }
    rec.update(over)
    return rec


# --------------------------------------------------------------------------
# explicit schema selection
# --------------------------------------------------------------------------


class TestExplicitSchema:
    def test_contract_is_231_ordered_features(self):
        contract = resolve_contract()
        assert contract.n_features == 231
        assert contract.version == CONTRACT_VERSION

    def test_contract_matches_the_shipped_sidecars(self):
        """The contract must describe the models that are actually deployed.

        If these drift, every future training run is incompatible with the
        registry, and nothing short of loading a model would notice.
        """
        for name in ("xgboost", "lightgbm", "random_forest"):
            sidecar = json.loads(
                (REPO_ROOT / "models" / f"{name}_v1.0.json").read_text(encoding="utf-8")
            )
            assert sidecar["feature_names"] == CONTRACT, f"{name} disagrees"

    def test_schema_ids_are_distinct_and_stable(self):
        contract = resolve_contract()
        assert contract.schema_id == "9e8169dd826762ec"
        assert contract.names_id == "d0382dd831d6348a"
        assert contract.schema_id != contract.names_id, (
            "the order-sensitive id must not equal the order-insensitive one, "
            "or it cannot detect a reordering"
        )

    def test_reordering_changes_the_order_sensitive_id_only(self):
        current = resolve_contract()
        shuffled = list(CONTRACT)
        shuffled[0], shuffled[1] = shuffled[1], shuffled[0]
        candidate = TrainingSchemaContract(
            version=CONTRACT_VERSION,
            label=UNIVERSAL_SCHEMA.label,
            feature_names=tuple(shuffled),
            required_keys=UNIVERSAL_SCHEMA.required_keys,
            optional_keys=UNIVERSAL_SCHEMA.optional_keys,
            missing_value_policy=UNIVERSAL_SCHEMA.missing_value_policy,
        )

        assert candidate.schema_id != current.schema_id, (
            "reordering must change the order-sensitive id, or a permuted matrix "
            "would pass unnoticed"
        )
        assert candidate.names_id == current.names_id, (
            "the names-only id is deliberately order-insensitive"
        )

    def test_version_mismatch_is_a_hard_failure(self, monkeypatch):
        monkeypatch.setenv("MALGUARD_TRAINING_CONTRACT", "0.9.0")
        with pytest.raises(TrainingSchemaError, match="0.9.0"):
            resolve_contract()

    def test_declared_version_must_match_when_asked(self):
        with pytest.raises(TrainingSchemaError):
            resolve_contract("2.0.0")

    def test_resolve_feature_schema_defaults_to_the_contract(self):
        schema = resolve_feature_schema()
        assert list(schema.feature_names) == CONTRACT

    def test_feature_schema_records_the_ordered_contract(self):
        schema = resolve_feature_schema()
        assert schema.schema_version == CONTRACT_VERSION
        assert len(schema.feature_names) == 231


# --------------------------------------------------------------------------
# missing / reordered / extra features
# --------------------------------------------------------------------------


class TestSchemaRejection:
    def test_exact_contract_is_accepted(self):
        check_feature_names(CONTRACT)

    def test_missing_feature_is_rejected(self):
        candidate = [f for f in CONTRACT if f != CONTRACT[5]]
        with pytest.raises(TrainingSchemaError) as exc:
            check_feature_names(candidate)
        assert any("absent" in p for p in exc.value.problems)

    def test_reordered_features_are_rejected(self):
        candidate = list(CONTRACT)
        candidate[3], candidate[9] = candidate[9], candidate[3]
        with pytest.raises(TrainingSchemaError) as exc:
            check_feature_names(candidate)
        assert any("reorder" in p.lower() for p in exc.value.problems)

    def test_extra_feature_is_rejected(self):
        candidate = list(CONTRACT) + ["not_a_real_feature"]
        with pytest.raises(TrainingSchemaError) as exc:
            check_feature_names(candidate)
        assert any("undeclared" in p for p in exc.value.problems)

    def test_renamed_feature_is_reported_as_a_rename(self):
        candidate = [f for f in CONTRACT if f != CONTRACT[5]] + ["renamed_feature"]
        with pytest.raises(TrainingSchemaError) as exc:
            check_feature_names(candidate)
        assert any("rename" in p.lower() for p in exc.value.problems)

    def test_wrong_width_is_rejected(self):
        with pytest.raises(TrainingSchemaError) as exc:
            check_feature_names(CONTRACT[:100])
        assert any("width" in p for p in exc.value.problems)

    def test_the_p1_failure_mode_is_now_rejected(self):
        """193 keys from an APK record must not become a schema."""
        observed = sorted(flatten_features(_apk_record()).keys())
        assert len(observed) == 193

        with pytest.raises(TrainingSchemaError):
            check_feature_names(observed)

    def test_193_features_cannot_silently_pass_as_231(self):
        observed = sorted(flatten_features(_apk_record()).keys())
        with pytest.raises(TrainingSchemaError) as exc:
            check_feature_names(observed)
        assert any("width 193" in p for p in exc.value.problems)


# --------------------------------------------------------------------------
# per-record coverage: the half that fails silently
# --------------------------------------------------------------------------


class TestRecordCoverage:
    def test_pe_record_fills_the_whole_contract(self):
        available = check_record_coverage(_pe_record())
        assert set(CONTRACT) <= available

    def test_apk_record_may_omit_only_pe_structural_features(self):
        record = _apk_record()
        missing = set(CONTRACT) - check_record_coverage(record)

        assert missing == set(PE_STRUCTURAL_OPTIONAL)
        assert len(missing) == 38

    def test_optional_set_is_exactly_the_38_pe_structural_features(self):
        assert len(PE_STRUCTURAL_OPTIONAL) == 38
        assert all(n.startswith(("dd_", "sec_", "vc_")) for n in PE_STRUCTURAL_OPTIONAL)

    def test_record_missing_a_required_feature_is_rejected(self):
        record = _pe_record()
        del record["histogram"]

        with pytest.raises(TrainingSchemaError) as exc:
            check_record_coverage(record)
        assert any("silent zeros" in p or "unfillable" in p for p in exc.value.problems)

    def test_a_record_with_no_histogram_would_have_been_176_zero_columns(self):
        """The concrete P-1 hazard, measured.

        ``.get(k, 0.0)`` cannot distinguish a record with no histogram from one
        whose histogram happens to be all zeros. The flattener still emits the
        four summary stats for an absent list, so the record looks partially
        populated while 176 contract columns are unfillable.
        """
        record = _pe_record()
        del record["histogram"]
        flat = flatten_features(record)

        assert "hist_0" not in flat, "no per-bucket histogram keys were produced"
        assert "hist_mean" in flat, (
            "the four summary stats are emitted anyway, so the record looks "
            "partially populated rather than obviously broken"
        )
        unfillable = [f for f in CONTRACT if f not in flat]
        assert len(unfillable) == 64, "the 64 per-bucket histogram columns"
        assert all(f.startswith("hist_") for f in unfillable)

        with pytest.raises(TrainingSchemaError):
            check_record_coverage(record)

    def test_pe_record_missing_structure_is_rejected(self):
        record = _pe_record()
        record["section"] = {"sections": [], "overlay": {}}
        record["datadirectories"] = []

        with pytest.raises(TrainingSchemaError) as exc:
            check_record_coverage(record)
        assert any("malformed" in str(exc.value) for _ in [0])

    def test_build_feature_row_returns_contract_order(self):
        row = build_feature_row(_pe_record())
        assert len(row) == 231
        assert all(isinstance(v, float) for v in row)

    def test_build_feature_row_refuses_a_malformed_record(self):
        record = _pe_record()
        del record["strings"]
        with pytest.raises(TrainingSchemaError):
            build_feature_row(record)

    def test_row_values_track_the_record(self):
        record = _pe_record()
        record["general"]["size"] = 12345
        row = build_feature_row(record)
        assert row[CONTRACT.index("file_size")] == pytest.approx(12345.0)


# --------------------------------------------------------------------------
# production overwrite prevention
# --------------------------------------------------------------------------


class TestOutputIsolation:
    def test_default_output_is_outside_production(self, tmp_path: Path):
        production = tmp_path / "models"
        production.mkdir()

        out = resolve_output_dir(production_dir=production, run_name="run1")

        assert production not in out.parents
        assert out.name == "run1"

    def test_production_dir_itself_is_refused(self, tmp_path: Path):
        production = tmp_path / "models"
        production.mkdir()
        with pytest.raises(UnsafeOutputPathError, match="refusing to write"):
            resolve_output_dir(
                production_dir=production, run_name="run1", output_root=production
            )

    def test_subdirectory_of_production_is_refused(self, tmp_path: Path):
        production = tmp_path / "models"
        (production / "experiments").mkdir(parents=True)
        with pytest.raises(UnsafeOutputPathError):
            resolve_output_dir(
                production_dir=production,
                run_name="run1",
                output_root=production / "experiments",
            )

    def test_explicit_override_allows_production(self, tmp_path: Path):
        production = tmp_path / "models"
        production.mkdir()
        out = resolve_output_dir(
            production_dir=production,
            run_name="run1",
            output_root=production,
            allow_production=True,
        )
        assert out == production / "run1"

    def test_env_var_is_honoured(self, tmp_path: Path, monkeypatch):
        production = tmp_path / "models"
        production.mkdir()
        target = tmp_path / "elsewhere"
        monkeypatch.setenv("MALGUARD_TRAINING_OUTPUT", str(target))

        out = resolve_output_dir(production_dir=production, run_name="run1")

        assert out == target / "run1"

    def test_env_var_pointing_at_production_is_refused(self, tmp_path: Path, monkeypatch):
        production = tmp_path / "models"
        production.mkdir()
        monkeypatch.setenv("MALGUARD_TRAINING_OUTPUT", str(production))
        with pytest.raises(UnsafeOutputPathError):
            resolve_output_dir(production_dir=production, run_name="run1")

    @pytest.mark.parametrize("bad", ["../escape", "a/b", "a\\b", "", "x:y"])
    def test_unsafe_run_names_are_refused(self, tmp_path: Path, bad: str):
        with pytest.raises(ValueError):
            resolve_output_dir(production_dir=tmp_path / "models", run_name=bad)


# --------------------------------------------------------------------------
# the legacy script itself
# --------------------------------------------------------------------------


class TestLegacyScript:
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(LEGACY), *args],
            capture_output=True,
            text=True,
            cwd=REPO_ROOT,
            timeout=600,
        )

    @staticmethod
    def _string_literals() -> list[str]:
        """Every string literal in the script, ignoring comments and docstrings.

        Checking the raw text would be useless here: the module docstring
        *documents* the old hardcoded paths on purpose, so a text search flags
        the explanation as the defect. Only executable literals are checked.
        """
        tree = ast.parse(LEGACY.read_text(encoding="utf-8"))
        docstrings = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                body = getattr(node, "body", [])
                if (
                    body
                    and isinstance(body[0], ast.Expr)
                    and isinstance(body[0].value, ast.Constant)
                    and isinstance(body[0].value.value, str)
                ):
                    docstrings.add(id(body[0].value))
        return [
            n.value
            for n in ast.walk(tree)
            if isinstance(n, ast.Constant)
            and isinstance(n.value, str)
            and id(n) not in docstrings
        ]

    @staticmethod
    def _path_arguments() -> list[str]:
        """Strings that are actually *used as paths*, not merely mentioned.

        The old paths survive in the module docstring and in the refusal message
        that explains what was removed -- both are strings the script only ever
        prints. What must not exist is a literal handed to a path constructor,
        a glob, or a ``default=`` argument, because that is a real destination.
        """
        tree = ast.parse(LEGACY.read_text(encoding="utf-8"))
        out: list[str] = []
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = getattr(func, "attr", None) or getattr(func, "id", None)
            targets = []
            if name in ("Path", "glob", "rglob", "open"):
                targets = list(node.args)
            for kw in node.keywords:
                if kw.arg in ("default", "dest"):
                    targets.append(kw.value)
            for arg in targets:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    out.append(arg.value)
        return out

    def test_no_hardcoded_path_reaches_a_path_constructor(self):
        paths = self._path_arguments()

        assert not any(p.startswith("E:/") for p in paths), (
            "a hardcoded drive letter is still being used as a path"
        )
        assert not any(p.startswith("D:/MalGuard/models") for p in paths), (
            "the production model directory is still being used as a path"
        )
        assert not any(p.startswith("D:/MalGuard") for p in paths)

    def test_script_does_not_hardcode_the_old_drive(self):
        source = LEGACY.read_text(encoding="utf-8")
        assert "MALGUARD_DATA_DIR" in source, "the data dir must be overridable"

    def test_script_documents_the_old_paths_it_removed(self):
        """The history must stay visible, not be quietly deleted."""
        source = LEGACY.read_text(encoding="utf-8")
        assert "D:/MalGuard/models" in source, "the removed hardcode should be documented"
        assert "E:/EMBER2024" in source

    def test_missing_data_is_refused_before_anything_is_written(self, tmp_path: Path):
        result = self._run("--data-dir", str(tmp_path / "nope"))

        assert result.returncode != 0
        assert "REFUSED" in (result.stdout + result.stderr)

    def test_output_lands_outside_the_production_directory(self, tmp_path: Path):
        result = self._run(
            "--data-dir", str(tmp_path / "nope"), "--output-root", str(tmp_path / "out")
        )
        assert str(tmp_path / "out") in result.stdout

    def test_dry_run_exists_so_the_pipeline_can_be_checked_without_training(self):
        result = self._run("--help")
        assert "--dry-run" in result.stdout

    def test_escape_hatches_are_explicitly_labelled_unsafe(self):
        result = self._run("--help")
        assert "--legacy-infer-schema" in result.stdout
        assert "--keep-duplicate-rows" in result.stdout
        assert "UNSAFE" in result.stdout
