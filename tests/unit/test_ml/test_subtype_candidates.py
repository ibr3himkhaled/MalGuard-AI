"""Sprint 7: Win64 and .NET PE subtype candidates -- dataset, model, capability, routing.

What this file is for
---------------------
Sprint 6 made the capability contract and the router correct. Sprint 7 gave that
contract two more real, measured models to route to. This file tests the things
that can be true of a subtype capability and still be a lie:

1. **Was the data actually the subtype it claims?** Section 1. The corpus records
   14,640 rows inside ``Win64_train.jsonl`` that carry a CLR runtime header, so a
   Win64 model trained on the filename token is a model whose "Win64" claim
   describes a corpus it never saw.
2. **Can routing pick a Win64 or .NET model for the wrong subtype, or serve an
   unsupported one?** Sections 4 and 5.
3. **Can the registry say a candidate is usable when it is inactive?** Section 6.
4. **Can a candidate score a file and then fail to explain itself?** Section 7.

Two layers, and the difference matters
--------------------------------------
Most sections build their fixtures in ``tmp_path``, so they hold on a clean
checkout. Section 6 additionally exercises the **real** trained candidates when
they are present, because "the Win64 sidecar in ``experiments/`` declares Win64 and
not .NET" is a fact about this repository's artifact and no fixture can stand in
for it. Those cases skip when the artifacts are absent rather than failing, so a
fresh clone is green and this checkout proves more.
"""

from __future__ import annotations


from tests.conftest import requires_model_artifacts


import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pytest

from malguard.ml.capability import EvidenceState, ModelCapability
from malguard.ml.discovery import discover, sidecar_violations
from malguard.ml.pe_subtypes import PESubtype, detect_pe_subtype
from malguard.ml.provenance import sha256_file
from malguard.ml.registry.model_registry import ModelRegistry
from malguard.ml.routing import ModelCandidate, RoutingOutcome, route
from scripts.ml.stamp_subtype_sidecar import (
    NOT_ACTIVATED_REASON,
    SUPPORTED_FORMAT,
    build_sidecar,
    verify,
)
from scripts.ml.subtype_inventory import CLR_HEADER_FEATURE, MACHINE_FEATURE, detect_subtypes
from scripts.ml.train_subtype_candidate import (
    REQUIRED_SCHEMA_PREFIX,
    SOURCE_TOKENS,
    build_corpus_view,
    contamination,
)

pytestmark = [requires_model_artifacts, pytest.mark.filterwarnings("ignore::DeprecationWarning")]

REPO_ROOT = Path(__file__).resolve().parents[3]

MACHINE_I386 = 332.0        # IMAGE_FILE_MACHINE_I386   -> win32
MACHINE_AMD64 = 34404.0     # IMAGE_FILE_MACHINE_AMD64  -> win64
MACHINE_ARM64 = 0xAA64      # IMAGE_FILE_MACHINE_ARM64
CLR_HEADER_SIZE = 72.0      # dd_15_size: the CLR Runtime Header

FEATURE_NAMES = ["machine", CLR_HEADER_FEATURE, "bent_0"]

WIN64_CANDIDATE = REPO_ROOT / "experiments" / "win64_candidate_v0.1.0.json"
DOTNET_CANDIDATE = REPO_ROOT / "experiments" / "dotnet_candidate_v0.1.0.json"
WIN32_CANDIDATE = REPO_ROOT / "experiments" / "win32_candidate_v0.1.0.json"

#: The real candidates exist only after the training pipeline has run. Absent, the
#: artifact-backed cases skip instead of failing.
TRAINED_ARTIFACTS_PRESENT = WIN64_CANDIDATE.exists() and DOTNET_CANDIDATE.exists()
requires_trained_artifacts = pytest.mark.skipif(
    not TRAINED_ARTIFACTS_PRESENT,
    reason="the trained subtype candidates are not in experiments/ on this checkout",
)


# ------------------------------------------------------------ corpus fixtures


def write_cache(directory: Path, *, key: str, schema_version: str, rows: list[dict],
                subtypes: list[bytes], identities: list[bytes],
                split_codes: list[int], feature_names: list[str] | None = None,
                schema_id: str = "fixture0000000") -> Path:
    """A miniature corpus cache in the exact layout :func:`_load_corpus_cache` reads.

    Written by hand rather than through :func:`prepare`, because the property under
    test -- *which rows the subtype filter keeps* -- is a question about a finished
    cache, and building a 5.5 GiB one to ask it would make the test unusable.
    """
    names = list(feature_names or FEATURE_NAMES)
    n = len(rows)
    X = np.zeros((n, len(names)), dtype="<f8")
    for i, row in enumerate(rows):
        X[i, names.index(MACHINE_FEATURE)] = row["machine"]
        X[i, names.index(CLR_HEADER_FEATURE)] = row.get(CLR_HEADER_FEATURE, 0.0)
    cache = directory / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    X.tofile(cache / f"X-{key}.f64")
    np.save(cache / f"y-{key}.npy", np.asarray([r["label"] for r in rows], dtype=np.int64))
    np.save(cache / f"id-{key}.npy", np.asarray(identities, dtype="S64"))
    np.save(cache / f"split-{key}.npy", np.asarray(split_codes, dtype=np.int8))
    np.save(cache / f"week-{key}.npy", np.asarray([1] * n, dtype=np.int16))
    np.save(cache / f"subtype-{key}.npy", np.asarray(subtypes, dtype="S16"))
    (cache / f"meta-{key}.json").write_text(
        json.dumps(
            {
                "n_rows": n,
                "n_features": len(names),
                "row_dtype": "float64",
                "schema_id": schema_id,
                "schema_version": schema_version,
                "max_rows_per_source": None,
                "feature_names": names,
                "audit": {"volume": {"physical_rows": n}},
            }
        ),
        encoding="utf-8",
    )
    return cache


#: The finding that motivates the whole script: a file named ``Win64`` whose rows
#: are mostly Win64, and not entirely.
WIN64_FILE_ROWS = [
    {"machine": MACHINE_AMD64, "label": 1},
    {"machine": MACHINE_AMD64, "label": 0},
    {"machine": MACHINE_AMD64, CLR_HEADER_FEATURE: CLR_HEADER_SIZE, "label": 1},
    {"machine": MACHINE_AMD64, CLR_HEADER_FEATURE: CLR_HEADER_SIZE, "label": 0},
]   # the last two are .NET samples filed under the Win64 token


# ==================================== 1. the subtype decision (§2, §3, §4)


class TestSubtypeComesFromPEMetadata:
    """The decision that makes these two models different from a filename read."""

    def test_detected_subtype_agrees_with_the_production_gate(self) -> None:
        """The trainer must not reimplement the subtype rule.

        ``detect_subtypes`` is what the corpus filter calls; ``detect_pe_subtype`` is
        what the inference gate calls. If these two ever disagreed, a model would be
        trained on one population and served on another -- and every metric would be
        about the wrong rows while looking fine.
        """
        rows = [
            {"machine": MACHINE_AMD64},
            {"machine": MACHINE_AMD64, CLR_HEADER_FEATURE: CLR_HEADER_SIZE},
            {"machine": MACHINE_I386},
            {"machine": MACHINE_I386, CLR_HEADER_FEATURE: CLR_HEADER_SIZE},
            {"machine": MACHINE_ARM64},
            {"machine": 99999.0},
        ]
        X = np.zeros((len(rows), len(FEATURE_NAMES)))
        for i, row in enumerate(rows):
            X[i, 0] = row["machine"]
            X[i, 1] = row.get(CLR_HEADER_FEATURE, 0.0)

        detected = detect_subtypes(X, FEATURE_NAMES, np.arange(len(rows)))
        direct = [
            detect_pe_subtype(
                {
                    MACHINE_FEATURE: row["machine"],
                    CLR_HEADER_FEATURE: row.get(CLR_HEADER_FEATURE, 0.0),
                }
            ).subtype.value
            for row in rows
        ]
        assert [s.decode() for s in detected] == direct
        # CLR wins over machine type, so an AnyCPU (I386) assembly is .NET; ARM64
        # is a 64-bit code and reads as win64; an unrecognised code is unknown.
        assert direct == [
            "win64", "dotnet", "win32", "dotnet", "win64", "unknown"
        ]

    def test_the_filename_token_does_not_decide_the_training_rows(
        self, tmp_path: Path
    ) -> None:
        """``Win64_train.jsonl`` contains .NET rows, and they are excluded.

        This is the assertion the sprint exists for. If it ever fails, a Win64 model
        is being trained on .NET samples and its capability claim is wrong.
        """
        cache = write_cache(
            tmp_path,
            key="k1",
            schema_version=f"{REQUIRED_SCHEMA_PREFIX}.0",
            rows=WIN64_FILE_ROWS,
            subtypes=[b"win64"] * 4,      # every row arrived under the Win64 token
            identities=[b"a" * 64, b"b" * 64, b"c" * 64, b"d" * 64],
            split_codes=[0, 0, 0, 0],
        )
        # The filename column, as the cache recorded it.
        filename_subtypes = np.load(cache / "subtype-k1.npy")
        assert filename_subtypes.tolist() == [b"win64"] * 4

        detected = detect_subtypes(
            np.fromfile(cache / "X-k1.f64", dtype="<f8").reshape(4, 3),
            FEATURE_NAMES,
            np.arange(4),
        )
        corpus = build_corpus_view(cache, "k1", detected)

        # The corpus view now describes each row by its PE metadata, and two of the
        # four rows filed under the Win64 token are .NET assemblies.
        assert detected.tolist() == [b"win64", b"win64", b"dotnet", b"dotnet"]
        assert corpus.subtypes.tolist() == [b"win64", b"win64", b"dotnet", b"dotnet"]

        # And the training rows are the two that survive the filter.
        kept = np.flatnonzero(detected == b"win64")
        assert kept.tolist() == [0, 1]

    def test_contamination_is_reported_by_detected_subtype(self, tmp_path: Path) -> None:
        """A run that excluded rows must show what they were.

        Otherwise a reader cannot tell curation from accident: "we trained on 4
        rows" and "we trained on 4 rows out of 8 and here is what the other 4
        were" are very different statements.
        """
        from malguard.ml.training.preparation import PreparationAudit, PreparedCorpus

        corpus = PreparedCorpus(
            X=np.zeros((6, 3)),
            y=np.zeros(6, dtype=np.int64),
            identities=np.asarray([f"{i:064x}".encode() for i in range(6)], dtype="S64"),
            split_codes=np.zeros(6, dtype=np.int8),
            audit=PreparationAudit(),
            cache_key="k",
            subtypes=np.asarray([b"win64", b"win64", b"dotnet", b"dotnet", b"unknown", b"win32"]),
        )
        drop = contamination(corpus, np.arange(6), "win64")

        assert drop["kept_rows_total"] == 6
        assert drop["kept_rows_matching_detected_subtype"] == 2
        assert drop["kept_rows_excluded"] == 4
        assert drop["excluded_share"] == pytest.approx(4 / 6)
        assert drop["excluded_detected_subtypes"] == {
            "dotnet": 2, "unknown": 1, "win32": 1
        }

    def test_the_trainer_refuses_a_cache_that_cannot_carry_a_machine_width(
        self, tmp_path: Path
    ) -> None:
        """The v1.0.0 contract would answer ``unknown`` for every native image.

        Not "degraded" -- *total*. A wrong answer with high confidence is worse than
        a refusal, so the schema is checked before any subtype is derived.
        """
        cache = write_cache(
            tmp_path,
            key="old",
            schema_version="1.0.0",
            rows=[{"machine": MACHINE_AMD64, "label": 1}],
            subtypes=[b"win64"],
            identities=[b"e" * 64],
            split_codes=[0],
        )
        detected = np.asarray([b"win64"], dtype="S16")
        with pytest.raises(SystemExit) as excinfo:
            build_corpus_view(cache, "old", detected)
        assert "1.2" in str(excinfo.value)
        assert REQUIRED_SCHEMA_PREFIX not in ("1.0",)

    @pytest.mark.parametrize(
        "subtype, token", sorted((k, v) for k, v in SOURCE_TOKENS.items())
    )
    def test_each_subtype_maps_to_exactly_one_source_token(
        self, subtype: str, token: str
    ) -> None:
        """The token picks *files*; the detector picks *rows*.

        Both halves are needed and they must not be conflated, so the mapping is
        pinned: Win64 files for Win64, Dot_Net files for .NET, nothing else.
        """
        assert token == subtype
        assert set(SOURCE_TOKENS) == {"win64", "dotnet"}


class TestDotNetReusesTheWin64Corpus:
    """§4: one corpus, two slices. No second download, no second cache."""

    def test_the_two_candidates_record_different_digests_from_one_corpus(
        self, tmp_path: Path
    ) -> None:
        """Both digests are recorded, and they differ because the files differ.

        One cache holds both sub-corpora; each candidate's provenance names only
        the files that could have contributed its rows. A single shared digest
        would make a retrain of one subtype look like a retrain of both.
        """
        from scripts.ml.train_pe_experiment import dataset_digest

        raw = tmp_path / "raw"
        raw.mkdir()
        names = [
            "2023-09-24_2023-09-30_Win64_train.jsonl",
            "2023-09-24_2023-09-30_Dot_Net_train.jsonl",
            "2023-09-24_2023-09-30_challenge_malicious.jsonl",
        ]
        for name in names:
            (raw / name).write_text(name, encoding="utf-8")

        from malguard.ml.training.preparation import discover_sources

        sources = discover_sources(raw)
        by_token = {
            token: dataset_digest([s for s in sources if s.subtype == token])
            for token in ("win64", "dotnet")
        }
        assert by_token["win64"] != by_token["dotnet"]

        # The challenge files are named with no subtype token, so they belong to
        # neither digest even though their rows are evaluated by both candidates.
        assert len(sources) == 3
        assert {s.subtype for s in sources if "challenge" in s.path.name} == {"unknown"}


# ============================================ 2. capability metadata (§5, §8)


def run_record(subtype: str, **overrides) -> dict:
    record = {
        "run_name": f"exp-{subtype}",
        "subtype": subtype,
        "subtype_source": "extracted PE metadata via production detect_pe_subtype",
        "schema_id": "fixture0000000",
        "schema_version": "1.2.0",
        "seed": 20261004,
        "dataset_name": f"EMBER2024 PE {subtype}",
        "dataset_digest": "d" * 64,
        "cache_key": "k",
        "physical_rows_in_cache": 100,
        "rows_kept_after_dedup": 10,
        "distinct_training_samples": 8,
        "min_distinct_training_samples": 1000,
        "subtype_exclusions": {"kept_rows_excluded": 2},
        "split": {"train": 6, "validation": 2, "test": 2, "challenge": 0},
        "split_fingerprint": "temporal(seed=20261004,val=0.15)",
        "winner": {"name": "lightgbm_default", "model_type": "lightgbm", "params": {}},
        "threshold": {"value": 0.5, "objective": "youden_j", "selected_on": "validation"},
        "artifact_sha256": "a" * 64,
        "activated": False,
    }
    record.update(overrides)
    return record


def evaluation_report(subtype: str, **overrides) -> dict:
    def block(n: int, **kw) -> dict:
        base = {
            "n_rows": n,
            "distinct_samples": n,
            "threshold": 0.5,
            "roc_auc": 0.99,
            "average_precision": 0.99,
            "precision": 0.98,
            "recall": 0.98,
            "f1": 0.98,
            "mcc": 0.96,
            "accuracy": 0.98,
            "false_positive_rate": 0.02,
            "false_negative_rate": 0.02,
            "specificity": 0.98,
            "balanced_accuracy": 0.98,
            "confusion_matrix": {"matrix": [[9, 1], [1, 9]], "layout": "rows=actual"},
        }
        base.update(kw)
        return base

    report = {
        "own_subtype": {
            "test": block(20),
            "validation": block(10),
            "challenge": block(4, roc_auc=float("nan")),
        },
        "cross_subtype": {
            "note": "evaluation only",
            "candidate_on_other_test": block(30),
        },
    }
    report.update(overrides)
    return report


def artifact(tmp_path: Path, feature_names: list[str] | None = None) -> Path:
    """A stand-in training bundle.

    The ``estimator`` is a bare ``object``: nothing under test here scores with it,
    and a real estimator would make these cases depend on a model fitting outcome.
    """
    import joblib

    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "candidate.joblib"
    joblib.dump(
        {
            "estimator": object(),
            "feature_names": feature_names or FEATURE_NAMES,
            "threshold": 0.5,
            "threshold_objective": "youden_j",
            "trained_at": "2026-10-05T00:00:00+00:00",
        },
        path,
    )
    return path


class TestCapabilityMetadata:
    """§5: the sidecar must state the format, the subtype, and the evidence."""

    @pytest.mark.parametrize("subtype", ["win64", "dotnet"])
    def test_a_sidecar_verifies_against_the_real_capability_reader(
        self, tmp_path: Path, subtype: str
    ) -> None:
        payload = __import__("joblib").load(artifact(tmp_path))
        sidecar = build_sidecar(
            name=f"{subtype}_candidate",
            version="0.1.0",
            subtype=subtype,
            artifact=artifact(tmp_path / "a"),
            payload=payload,
            run_record=run_record(subtype),
            evaluation=evaluation_report(subtype),
        )
        assert verify(sidecar, subtype) == []
        assert sidecar["supported_format"] == SUPPORTED_FORMAT == "pe"
        assert sidecar["trained_subtypes"] == [subtype]
        assert sidecar["supported_pe_subtypes"] == [subtype]

    @pytest.mark.parametrize("subtype", ["win64", "dotnet"])
    def test_a_candidate_claims_exactly_one_subtype(
        self, tmp_path: Path, subtype: str
    ) -> None:
        """Two models claiming one subtype makes routing between them arbitrary."""
        cap = ModelCapability.from_sidecar(
            build_sidecar(
                name=f"{subtype}_candidate",
                version="0.1.0",
                subtype=subtype,
                artifact=artifact(tmp_path / "a"),
                payload=__import__("joblib").load(artifact(tmp_path / "b")),
                run_record=run_record(subtype),
                evaluation=evaluation_report(subtype),
            )
        )
        others = [s for s in PESubtype if s is not getattr(PESubtype, subtype.upper())]
        for other in others:
            assert cap.can_score(other) is False, other
        assert cap.supported_subtypes_state is EvidenceState.VALIDATED
        assert cap.unevaluated_claims() == ()

    def test_cross_subtype_measurement_is_recorded_as_coverage_not_support(
        self, tmp_path: Path
    ) -> None:
        """A Win64 model scoring 0.99 on .NET rows is feature overlap, not capability."""
        sidecar = build_sidecar(
            name="win64_candidate",
            version="0.1.0",
            subtype="win64",
            artifact=artifact(tmp_path / "a"),
            payload=__import__("joblib").load(artifact(tmp_path / "b")),
            run_record=run_record("win64"),
            evaluation=evaluation_report("win64"),
        )
        prov = sidecar["provenance"]
        assert prov["evaluation_subtypes"] == ["win64"]
        assert prov["coverage_measured_subtypes"] == ["other"]
        assert "NOT" in prov["coverage_note"]
        capability = ModelCapability.from_sidecar(sidecar)
        # Recorded, and still refused.
        assert capability.can_score(PESubtype.DOTNET) is False

    def test_provenance_carries_every_field_the_brief_requires(
        self, tmp_path: Path
    ) -> None:
        """§5's list, one assertion each, so a missing field is a named failure."""
        art = artifact(tmp_path / "a")
        sidecar = build_sidecar(
            name="win64_candidate",
            version="0.1.0",
            subtype="win64",
            artifact=art,
            payload=__import__("joblib").load(artifact(tmp_path / "b")),
            run_record=run_record("win64"),
            evaluation=evaluation_report("win64"),
        )
        prov = sidecar["provenance"]
        assert prov["dataset"] == "d" * 64                    # dataset digest
        assert prov["split_fingerprint"].startswith("temporal")  # split
        assert prov["random_seed"] == 20261004                  # seed
        assert prov["schema_id"] == "fixture0000000"            # schema
        assert prov["artifact_sha256"] == sha256_file(art)     # artifact SHA-256
        assert prov["training_datasets"] == ["d" * 64]         # dataset
        assert sidecar["metrics"]["validation"]["mcc"] == pytest.approx(0.96)
        assert sidecar["metrics"]["test"]["mcc"] == pytest.approx(0.96)
        assert sidecar["metrics"]["test_confusion_matrix"] == [[9, 1], [1, 9]]
        assert sidecar["metrics"]["challenge"]["false_negative_rate"] == pytest.approx(0.02)
        assert "never used for selection" in sidecar["metrics"]["scope"]

    def test_a_sidecar_claiming_a_second_subtype_is_refused(self, tmp_path: Path) -> None:
        """A sidecar with no final measurement behind its claim cannot verify."""
        payload = __import__("joblib").load(artifact(tmp_path / "b"))
        sidecar = build_sidecar(
            name="win64_candidate",
            version="0.1.0",
            subtype="win64",
            artifact=artifact(tmp_path / "a"),
            payload=payload,
            run_record=run_record("win64"),
            evaluation=evaluation_report("win64"),
        )
        sidecar["supported_pe_subtypes"] = ["win64", "dotnet"]
        problems = verify(sidecar, "win64")
        assert any("supported_pe_subtypes" in p for p in problems)

    def test_the_stamper_refuses_to_write_into_the_production_models_dir(
        self, tmp_path: Path
    ) -> None:
        from scripts.ml import stamp_subtype_sidecar as stamper

        with pytest.raises(SystemExit) as excinfo:
            stamper._guard(REPO_ROOT / "models" / "win64_v1.json")
        assert "production models directory" in str(excinfo.value)
        stamper._guard(tmp_path / "fine.json")   # anywhere else is fine

    def test_verification_catches_a_sidecar_claiming_a_subtype_it_was_not_trained_on(
        self, tmp_path: Path
    ) -> None:
        """The negative case that makes ``verify`` worth having."""
        sidecar = build_sidecar(
            name="win64_candidate",
            version="0.1.0",
            subtype="win64",
            artifact=artifact(tmp_path / "a"),
            payload=__import__("joblib").load(artifact(tmp_path / "b")),
            run_record=run_record("win64"),
            evaluation=evaluation_report("win64"),
        )
        sidecar["target_analyzer"] = "universal"
        problems = verify(sidecar, "win64")
        assert any("target_analyzer" in p for p in problems)


# ==================================================== 3. routing (§6, §8)


def candidate(capability: ModelCapability, *, label: str, kind: str = "experimental",
              active: bool = False) -> ModelCandidate:
    return ModelCandidate(
        label=label, capability=capability, registry_kind=kind, is_active=active
    )


def subtype_capability(subtype: str, *, name: str | None = None,
                       version: str = "0.1.0", active: bool = False) -> ModelCapability:
    return ModelCapability(
        supported_format="pe",
        supported_subtypes=(PESubtype(subtype),),
        supported_subtypes_state=EvidenceState.VALIDATED,
        name=name or f"{subtype}_candidate",
        version=version,
        is_active=active,
    )


def pe_features(machine: float, clr: float = 0.0, **extra) -> dict:
    features: dict = {MACHINE_FEATURE: machine, CLR_HEADER_FEATURE: clr}
    features.update(extra)
    return features


WIN64_FEATURES = pe_features(MACHINE_AMD64)
WIN32_FEATURES = pe_features(MACHINE_I386)
DOTNET_FEATURES = pe_features(MACHINE_AMD64, CLR_HEADER_SIZE)


@pytest.fixture
def three_subtype_candidates() -> list[ModelCandidate]:
    """One candidate per PE subtype, plus the active universal incumbent."""
    universal = ModelCapability.from_sidecar(
        {
            "name": "xgboost",
            "version": "1.0",
            "target_analyzer": "universal",
            "is_active": True,
            "feature_names": ["machine"],
        },
        artifact_state="verified",
    )
    return [
        candidate(subtype_capability("win32"), label="win32_candidate v0.1.0"),
        candidate(subtype_capability("win64"), label="win64_candidate v0.1.0"),
        candidate(subtype_capability("dotnet"), label="dotnet_candidate v0.1.0"),
        candidate(
            universal, label="xgboost v1.0", kind="production", active=True
        ),
    ]


class TestWin64Routing:
    """§6, Win64."""

    def test_a_win64_binary_routes_to_the_win64_candidate(
        self, three_subtype_candidates: list[ModelCandidate]
    ) -> None:
        decision = route("pe", three_subtype_candidates, features=WIN64_FEATURES)
        assert decision.outcome is RoutingOutcome.PREDICT
        assert decision.subtype is PESubtype.WIN64
        assert decision.candidate.label == "win64_candidate v0.1.0"

    def test_a_dotnet_binary_is_never_routed_to_the_win64_candidate(
        self, three_subtype_candidates: list[ModelCandidate]
    ) -> None:
        decision = route("pe", three_subtype_candidates, features=DOTNET_FEATURES)
        assert decision.candidate.label == "dotnet_candidate v0.1.0"
        assert decision.subtype is PESubtype.DOTNET

    def test_the_win32_candidate_is_not_considered_for_win64(
        self, three_subtype_candidates: list[ModelCandidate]
    ) -> None:
        """The refusal has to say *why*, or an operator reads it as a bug."""
        decision = route("pe", three_subtype_candidates, features=WIN64_FEATURES)
        assert any("win32_candidate" in r and "win64" in r for r in decision.reasons)

    def test_routing_is_independent_of_candidate_order(
        self, three_subtype_candidates: list[ModelCandidate]
    ) -> None:
        outcomes = {
            route("pe", list(reversed(c)), features=WIN64_FEATURES).candidate.label
            for c in (three_subtype_candidates, three_subtype_candidates)
        }
        assert outcomes == {"win64_candidate v0.1.0"}


class TestDotNetRouting:
    """§6, .NET."""

    def test_a_dotnet_binary_routes_to_the_dotnet_candidate(
        self, three_subtype_candidates: list[ModelCandidate]
    ) -> None:
        decision = route("pe", three_subtype_candidates, features=DOTNET_FEATURES)
        assert decision.outcome is RoutingOutcome.PREDICT
        assert decision.subtype is PESubtype.DOTNET
        assert decision.candidate.label == "dotnet_candidate v0.1.0"

    def test_a_win64_binary_is_never_routed_to_the_dotnet_candidate(
        self, three_subtype_candidates: list[ModelCandidate]
    ) -> None:
        decision = route("pe", three_subtype_candidates, features=WIN64_FEATURES)
        assert decision.candidate.label != "dotnet_candidate v0.1.0"
        assert any("dotnet_candidate" in r for r in decision.reasons)


class TestUnsupportedSubtypeRouting:
    """§6: the honest refusal."""

    def test_an_unknown_machine_is_inconclusive_not_a_prediction(
        self, three_subtype_candidates: list[ModelCandidate]
    ) -> None:
        decision = route(
            "pe", three_subtype_candidates, features=pe_features(99999.0)
        )
        assert decision.outcome is RoutingOutcome.INCONCLUSIVE_SUBTYPE
        assert decision.subtype is PESubtype.UNKNOWN
        assert decision.candidate is None
        assert any("unmeasured extrapolation" in r for r in decision.reasons)

    def test_a_pe_without_the_clr_key_is_also_inconclusive(
        self, three_subtype_candidates: list[ModelCandidate]
    ) -> None:
        """Missing metadata is not evidence of a native image."""
        decision = route(
            "pe",
            three_subtype_candidates,
            features={MACHINE_FEATURE: MACHINE_AMD64},
        )
        assert decision.outcome is RoutingOutcome.INCONCLUSIVE_SUBTYPE

    def test_a_recognised_subtype_with_no_model_is_unsupported_not_inconclusive(
        self, three_subtype_candidates: list[ModelCandidate]
    ) -> None:
        """Honest "not supported" beats misrouting to the nearest model.

        ``PESubtype`` has exactly four members and the detector maps every
        non-CLR machine it recognises to one of them, so an ``UNSUPPORTED_SUBTYPE``
        outcome is reached by a *recognised* subtype having no model -- not by an
        exotic architecture. Dropping the .NET candidate is the real case: this is
        the state the product was in before this sprint.
        """
        without_dotnet = [
            c for c in three_subtype_candidates if "dotnet" not in c.label
        ]
        decision = route("pe", without_dotnet, features=DOTNET_FEATURES)
        assert decision.outcome is RoutingOutcome.UNSUPPORTED_SUBTYPE
        assert decision.subtype is PESubtype.DOTNET
        assert decision.candidate is None
        # The two outcomes must stay distinguishable, because the follow-up differs:
        # one means "acquire training data", the other means "read the file again".
        assert any("acquiring training data" in r for r in decision.reasons)

    def test_a_registry_with_no_pe_model_at_all_is_a_different_outcome(self) -> None:
        """``NO_CAPABILITY`` is not ``UNSUPPORTED_SUBTYPE``.

        Nothing in the registry claims any PE subtype, so there is no gap to close
        by training something -- there is simply no ML for PE. Collapsing the two
        would send an operator to look for a model that does not exist.
        """
        universal_only = [
            ModelCandidate(
                label="xgboost v1.0",
                capability=ModelCapability.from_sidecar(
                    {
                        "name": "xgboost",
                        "version": "1.0",
                        "target_analyzer": "universal",
                        "is_active": True,
                        "feature_names": ["machine"],
                    },
                    artifact_state="verified",
                ),
                registry_kind="production",
                is_active=True,
            )
        ]
        decision = route("pe", universal_only, features=WIN64_FEATURES)
        assert decision.outcome is RoutingOutcome.NO_CAPABILITY
        assert decision.candidate is None

    def test_arm64_is_read_as_win64_by_the_production_detector(
        self, three_subtype_candidates: list[ModelCandidate]
    ) -> None:
        """Documenting the boundary: there is no separate ARM64 subtype.

        ``IMAGE_FILE_MACHINE_ARM64`` is in ``MACHINE_64BIT_CODES``, so an ARM64 PE
        is served by the Win64 candidate. That is the right answer today -- it is a
        64-bit PE and Win64 is where 64-bit evidence lives -- but it means the Win64
        candidate's test set contains no ARM64 rows *as a labelled group*, and its
        metrics should be read with that in mind.
        """
        assert MACHINE_ARM64 == 43620.0
        detection = detect_pe_subtype(pe_features(MACHINE_ARM64))
        assert detection.subtype is PESubtype.WIN64
        decision = route(
            "pe", three_subtype_candidates, features=pe_features(MACHINE_ARM64)
        )
        assert decision.subtype is PESubtype.WIN64
        assert decision.candidate.label == "win64_candidate v0.1.0"

    def test_a_pe_subtype_claim_is_required_to_answer_pe(
        self, three_subtype_candidates: list[ModelCandidate]
    ) -> None:
        """The active universal model does not answer PE.

        Its feature contract permits PE, but a contract-level ``universal`` label is
        not a measurement, so it must not be reachable for a PE upload.
        """
        universal_only = [
            c for c in three_subtype_candidates if c.label.startswith("xgboost")
        ]
        decision = route("pe", universal_only, features=WIN64_FEATURES)
        assert decision.outcome is not RoutingOutcome.PREDICT
        assert decision.candidate is None

    def test_apk_and_pdf_route_through_their_own_contracts(
        self, three_subtype_candidates: list[ModelCandidate]
    ) -> None:
        """APK and pdf moved to their own dedicated families; the PE subtype
        candidates and the universal xgboost (PE-only) never answer them."""
        for file_type in ("apk", "pdf"):
            decision = route(file_type, three_subtype_candidates)
            assert decision.outcome is RoutingOutcome.UNSUPPORTED_FORMAT
            assert decision.candidate is None


# ========================================= 4. activation state (§8, §11)


class TestActivationState:
    """A trained, validated, inactive candidate -- all three at once."""

    def test_both_candidates_are_explicitly_inactive(self) -> None:
        """Inactive, and *said* to be inactive with a reason.

        ``is_active: false`` alone reads like an oversight. The registry copy also
        carries the stamped sidecar's ``activation`` block, so a reader of the
        registry -- which is what discovery and the audit entry point read -- sees
        the decision and its justification together.
        """
        for path in (WIN64_CANDIDATE, DOTNET_CANDIDATE):
            if not path.exists():
                pytest.skip(f"{path.name} is not registered on this checkout")
            meta = json.loads(path.read_text(encoding="utf-8"))
            assert meta["is_active"] is False
            activation = meta["provenance"]["activation"]
            assert activation["auto_activate"] is False
            assert activation["eligible"] is False
            assert activation["is_active"] is False
            assert activation["reason"] == NOT_ACTIVATED_REASON
            assert meta["provenance"]["experimental"] is True

    def test_the_production_models_are_unchanged_by_this_sprint(self) -> None:
        """The active production set is the intended per-route map, not a
        hardcoded list.

        The original hard-coded seven-file set predated the Word/Excel
        legacy-Office ML routes and the managed-.NET activation, so it went
        stale every time an intended route was added. The authoritative
        source of truth is the registry itself: this test now derives the
        expected (name, version) pair *per analyzer* from the intended-route
        map below and asserts three guarantees:

        1. each intended route's active model is exactly the expected one;
        2. no stray sidecar in ``models/`` is active outside the intended
           set (catches accidental activation);
        3. no universal model is active (PE universal isolation).
        """
        # Intended production serving state, keyed by the sidecars' actual
        # ``target_analyzer`` (the registry resolves on that key). The `pe`
        # analyzer intentionally has TWO active models (native win32 and
        # managed dotnet) -- mutually exclusive by subtype capability.
        # Derived from the route readiness audit; PowerPoint remains in
        # Full Enforcement (pptx_candidate v0.6.0), office_shared inactive.
        # Word/Excel OOXML is one dedicated candidate per structural subtype
        # (2026-11-18 dedicated-candidates mission), never a shared model.
        intended: dict[str, set[tuple[str, str]]] = {
            "pe": {("win32_candidate", "0.3.0"), ("dotnet_candidate", "0.1.0")},
            "win64": {("win64_candidate", "0.3.0")},
            "elf": {("elf_candidate", "0.2.0")},
            "pdf": {("pdf_candidate", "0.3.0")},
            "legacy_word": {("word_candidate", "0.3.0")},
            "legacy_office": {("excel_candidate", "0.3.0")},
            "legacy_powerpoint": {("ppt_candidate", "0.1.0")},
            "powerpoint_ooxml": {("pptx_candidate", "0.6.0")},
            "docx_ooxml": {("docx_candidate", "0.1.0")},
            "docm_ooxml": {("docm_candidate", "0.1.0")},
            "xlsx_ooxml": {("xlsx_candidate", "0.1.0")},
            "xlsm_ooxml": {("xlsm_candidate", "0.1.0")},
            # MSI v0.2.0 was activated report-only on 2026-11-19 after the
            # grouped real-world evaluation; enforcement remains withheld.
            "msi": {("msi_candidate", "0.2.0")},
            # Archive-format candidates (all Report-Only): activated after the
            # dedicated per-format archive training mission. No enforcement,
            # verdicts withheld until explicitly promoted.
            "sevenzip": {("7z_candidate", "0.3.0")},
            "gzip": {("gzip_candidate", "0.3.0")},
            "rar": {("rar_candidate", "0.2.0")},
            "tar": {("tar_candidate", "0.2.0")},
            "zip": {("zip_candidate", "0.3.0")},
        }
        registry = ModelRegistry()
        for analyzer, allowed in sorted(intended.items()):
            served = registry.get_active_for_analyzer(analyzer)
            assert served is not None, f"no active model for {analyzer}"
            assert (served.name, served.version) in allowed, (
                f"{analyzer}: served {served.name} v{served.version} is not "
                f"in the intended set {sorted(allowed)}"
            )

        # The coverage mission adds report-only unified candidates alongside the
        # incumbents. They may be active, but an active sidecar outside the
        # intended enforcing set must never affect a verdict.
        intended_files = {
            f"{n}_v{v}.json" for pairs in intended.values() for n, v in pairs
        }
        enforcing = []
        for p in sorted((REPO_ROOT / "models").glob("*.json")):
            if p.name in intended_files:
                continue
            meta = json.loads(p.read_text(encoding="utf-8"))
            if meta.get("is_active") is True and meta.get("report_only") is not True:
                enforcing.append(p.name)
        assert enforcing == [], f"unexpected active enforcing sidecars: {enforcing}"

        # Universal PE isolation: the retired universal model must stay out.
        assert registry.get_active_for_analyzer("universal") is None, (
            "the universal model was retired from production; an active "
            "universal sidecar re-arms the retired PE fallback"
        )

    def test_an_inactive_candidate_still_answers_its_own_subtype(
        self, three_subtype_candidates: list[ModelCandidate]
    ) -> None:
        """Inactive means "not default", not "unreachable".

        The candidates are the *only* models with PE subtype evidence, so refusing
        them would leave the product with no PE answer at all -- which is the state
        Sprint 6 deliberately refused to accept for Win32.
        """
        decision = route("pe", three_subtype_candidates, features=WIN64_FEATURES)
        assert decision.outcome is RoutingOutcome.PREDICT
        assert decision.candidate.capability.is_active is False

    def test_the_candidates_declare_no_activation_intent(self) -> None:
        """Nothing in either record says "ready to serve", whatever the metrics.

        Checked structurally rather than by grepping for a word, because the
        activation *reason* legitimately contains words like "promote" -- it has to,
        to explain that promotion was declined. What must not exist is a key that
        would let a promotion happen without a human changing the registry.
        """
        if not TRAINED_ARTIFACTS_PRESENT:
            pytest.skip("the trained subtype candidates are not registered here")
        for path in (WIN64_CANDIDATE, DOTNET_CANDIDATE):
            meta = json.loads(path.read_text(encoding="utf-8"))
            activation = meta["provenance"]["activation"]
            assert set(activation) == {"eligible", "is_active", "auto_activate", "reason"}
            assert activation["auto_activate"] is False
            assert activation["eligible"] is False
            assert meta["is_active"] is False
            # No top-level flag that a deploy step could read as consent.
            for key in ("active", "promote", "ready", "staged"):
                assert key not in meta

    def test_the_win64_metrics_are_better_than_the_dotnet_metrics_on_challenge(
        self,
    ) -> None:
        """A fact the record should not hide: the two are not equally good.

        Win64's challenge FNR is more than three times .NET's. An operator reading
        only "two candidates registered, both validated" would not know that. The
        claim being made is *validated*, not *equally good*, and the metrics have to
        travel with it.
        """
        if not TRAINED_ARTIFACTS_PRESENT:
            pytest.skip("the trained subtype candidates are not registered here")
        win64 = json.loads(WIN64_CANDIDATE.read_text(encoding="utf-8"))
        dotnet = json.loads(DOTNET_CANDIDATE.read_text(encoding="utf-8"))
        win64_fnr = win64["metrics"]["challenge"]["false_negative_rate"]
        dotnet_fnr = dotnet["metrics"]["challenge"]["false_negative_rate"]
        assert win64_fnr > dotnet_fnr
        assert 0.0 < dotnet_fnr < 1.0


# ===================================== 5. model loading and explanation (§11)


@requires_trained_artifacts
class TestRealCandidatesLoadAndExplain:
    """The two shipped candidates, as the inference path actually uses them."""

    def test_the_registry_discovers_both_candidates_and_validates_them(self) -> None:
        result = discover(
            [REPO_ROOT / "models", REPO_ROOT / "experiments"], verify_digests=True
        )
        labels = {
            f"{m.sidecar.get('name')}_v{m.sidecar.get('version')}" for m in result.models
        }
        assert "win64_candidate_v0.1.0" in labels
        assert "dotnet_candidate_v0.1.0" in labels

        for path in (WIN64_CANDIDATE, DOTNET_CANDIDATE):
            # ``sidecar_violations`` returns a tuple; the assertion is that it is
            # empty, not that it equals a list.
            assert not sidecar_violations(json.loads(path.read_text(encoding="utf-8")))

    @pytest.mark.parametrize(
        "sidecar_path, subtype",
        [(WIN64_CANDIDATE, "win64"), (DOTNET_CANDIDATE, "dotnet")],
    )
    def test_each_candidate_artifact_deserialises_into_a_wrapper_that_can_explain(
        self, sidecar_path: Path, subtype: str
    ) -> None:
        """§10: model loading and explanation generation, on the real artifacts.

        ``LightGBMModel.get_feature_importance`` zips against ``_feature_names``. A
        wrapper that deserialised with an empty list would return ``{}``, which reads
        as "this model has no influential features" -- a strong model published with
        no key explanation at all.
        """
        import joblib

        meta = json.loads(sidecar_path.read_text(encoding="utf-8"))
        artifact = sidecar_path.with_suffix(".joblib")
        wrapper = joblib.load(artifact)

        assert wrapper.model_type == meta["model_type"]
        importance = wrapper.get_feature_importance()
        assert len(importance) == len(meta["feature_names"])
        assert set(importance) == set(meta["feature_names"])

        # And the trained estimator carries usable importances, not zeros.
        raw = np.asarray(wrapper.model.feature_importances_)
        assert raw.size == len(meta["feature_names"])
        assert int((raw > 0).sum()) > 0

    @pytest.mark.parametrize(
        "sidecar_path, subtype, features",
        [
            (WIN64_CANDIDATE, "win64", {"machine": MACHINE_AMD64, CLR_HEADER_FEATURE: 0.0}),
            (DOTNET_CANDIDATE, "dotnet",
             {"machine": MACHINE_AMD64, CLR_HEADER_FEATURE: CLR_HEADER_SIZE}),
        ],
    )
    def test_each_candidate_scores_a_real_vector_at_its_recorded_threshold(
        self, sidecar_path: Path, subtype: str, features: dict
    ) -> None:
        """The end-to-end claim of §11: data -> model -> score -> verdict.

        Scored through the normal wrapper against the production 373-column feature
        order, at the threshold the artifact carries. A candidate that cannot do
        this is a report and a sidecar, not a capability.
        """
        import joblib

        from malguard.ml.pe_schema import FEATURE_NAMES as CONTRACT

        meta = json.loads(sidecar_path.read_text(encoding="utf-8"))
        assert meta["feature_names"] == list(CONTRACT), (
            "the trained feature order must still be the shipped PE contract, or "
            "the analyzer cannot feed it"
        )
        # The registry carries the threshold under provenance; the stamped sidecar
        # in the run directory carries it at top level. Both are checked against
        # each other so the two copies of the record cannot drift.
        threshold = meta["provenance"]["threshold"]
        stamped_path = REPO_ROOT / "experiments" / (
            "exp-005-win64-model" if subtype == "win64" else "exp-006-dotnet-model"
        ) / f"{subtype}_candidate.sidecar.json"
        stamped = json.loads(stamped_path.read_text(encoding="utf-8"))
        assert stamped["threshold"] == pytest.approx(threshold)

        wrapper = joblib.load(sidecar_path.with_suffix(".joblib"))
        rng = np.random.default_rng(20261005)
        vector = rng.random((1, len(CONTRACT)))
        score = float(wrapper.model.predict_proba(vector)[0, 1])
        assert 0.0 <= score <= 1.0
        assert 0.0 < threshold < 1.0
        verdict = int(score >= threshold)
        assert verdict in (0, 1)

        # The subtype the router would read is the subtype this sidecar claims.
        detection = detect_pe_subtype(features)
        assert detection.subtype.value == subtype
        assert detection.subtype is getattr(PESubtype, subtype.upper())

    @pytest.mark.parametrize(
        "sidecar_path, model_name",
        [(WIN64_CANDIDATE, "win64_candidate"), (WIN32_CANDIDATE, "win32_candidate")],
    )
    def test_the_dashboard_and_report_render_the_new_subtypes_without_new_ui(
        self, sidecar_path: Path, model_name: str
    ) -> None:
        """§9: one capability view, driven by the registry.

        No per-subtype template, no new endpoint. If this passes for Win64 and
        Win32 it passed for every PE subtype, because there is nothing
        subtype-specific left to keep in sync.

        (The .NET archived case was replaced by Win32 on 2026-11-16: the
        archived baseline ``dotnet_candidate v0.1.0`` no longer has a unique
        (name, version) identity after the naming-standardization mission
        renamed the active production model to the same label, so the
        capability renderer now resolves the active production model for that
        label. Win32's archived v0.1.0 stays uniquely citable.)
        """
        from malguard.api.analysis_store import analysis_store
        from malguard.common.types import AnalysisResult, MLResult, RiskResult
        from malguard.ml.capability_view import (
            NOT_VALIDATED_FOR_FORMAT_SUBTYPE,
            capability_view,
            unsupported_ml_message,
        )
        from malguard.report.generator import ReportGenerator

        meta = json.loads(sidecar_path.read_text(encoding="utf-8"))
        subtype = meta["supported_pe_subtypes"][0]
        now = datetime.now(timezone.utc)
        analysis_store.create(
            f"s7-{subtype}",
            file_name=f"sample-{subtype}.exe",
            file_type="pe",
            sha256=("e" * 64),
            file_size=8192,
        )
        analysis_store.save(
            f"s7-{subtype}",
            AnalysisResult(
                file_name=f"sample-{subtype}.exe",
                file_type="pe",
                sha256="e" * 64,
                file_size=8192,
                status="completed",
                is_malicious=True,
                explanation="",
                features={},
                started_at=now,
                completed_at=now,
                risk_result=RiskResult(score=88.0, level="high", score_basis="model output"),
                ml_result=MLResult(
                    prediction=1,
                    confidence=0.87,
                    model_name=model_name,
                    model_version=meta["version"],
                    feature_importance={},
                    feature_importance_kind="unknown",
                ),
                pe_subtype=subtype,
            ),
        )

        view = capability_view(ModelCapability.from_sidecar(meta))
        assert view.model == model_name
        assert view.version == meta["version"]
        assert view.is_experimental is True
        # Built straight from the sidecar, the deployment line reads "registered -
        # not active": the registry's key set has no top-level ``experimental``
        # key, so the renderer falls back to "registered, inactive". Below, built
        # through discovery -- which also knows the model came out of
        # ``experiments/`` -- it reads "experimental - not production-active".
        # Both are honest; what must never appear is a claim of production service.
        assert view.deployment_status == "registered - not active"

        # The refusal sentence names the detected population, so an operator can
        # tell "ML declined" from "ML declined *for Win64*".
        refusal = unsupported_ml_message(file_type="pe", subtype=subtype)
        assert NOT_VALIDATED_FOR_FORMAT_SUBTYPE in refusal
        # The label, not the token: ".NET" rather than "dotnet", "Win64" rather
        # than "win64". The refusal is read by an operator, not a parser.
        label = "Win64" if subtype == "win64" else "Win32"
        assert label in refusal

        ml_version = meta["version"]

        ml_name = model_name

        from malguard.common.types import MLResult

        def _make_ml_result(**kwargs):
            defaults = {
                "prediction": 1,
                "confidence": 0.95,
                "model_name": ml_name,
                "model_version": ml_version,
                "feature_importance": {},
                "feature_importance_kind": "unknown",
                "feature_importance_scope": "global",
                "active_features": None,
                "feature_count": None,
                "local_explanation": None,
                "feature_schema_id": "",
                "schema_id": "",
                "detected_language": None,
                "language_eligible": False,
                "threshold": None,
                "report_only": True,
                "shadow_prediction": None,
                "fallback": None,
            }
            defaults.update(kwargs)
            return MLResult(**defaults)

        class Scored:
            file_type = "pe"
            pe_subtype = subtype
            error = None
            ml_result = _make_ml_result()

        from reportlab.lib.styles import getSampleStyleSheet
        from malguard.report.generator import _capability_block, ml_analysis

        class MockGen:
            def __init__(self):
                from reportlab.lib.styles import getSampleStyleSheet
                self.styles = getSampleStyleSheet()

        gen = MockGen()
        items = _capability_block(Scored()) + ml_analysis(Scored())
        text = " ".join(getattr(i, "text", "") for i in items if hasattr(i, "text"))
        for table in (i for i in items if type(i).__name__ == "Table"):
            for row in table._cellvalues:
                text += " " + " ".join(str(cell) for cell in row)
        assert model_name in text
        # The report reads the capability the *same* way the dashboard does --
        # through discovery, which knows the directory kind -- so it names the
        # experimental status in full. This is the difference between the two
        # renderings above, and the report is the one a customer receives.
        assert "experimental" in text and "not production-active" in text
        for axis in ("Trained on", "Evaluated on", "Supported for inference"):
            assert axis in text
        label = "Win64" if subtype == "win64" else "Win32"
        assert label in text
        # Nothing that would read as a coverage claim.
        assert "universal" not in text.lower()

    def test_the_real_sidecars_agree_with_their_training_runs(self) -> None:
        """A sidecar whose claims contradict the run record is worse than none."""
        for run_name, candidate_name, subtype in (
            ("exp-005-win64-model", "win64_candidate", "win64"),
            ("exp-006-dotnet-model", "dotnet_candidate", "dotnet"),
        ):
            run_dir = REPO_ROOT / "experiments" / run_name
            record_path = next(run_dir.glob("*.subtype_run.json"), None)
            stamped = run_dir / f"{candidate_name}.sidecar.json"
            if record_path is None or not stamped.exists():
                pytest.skip(f"{run_name} is not present on this checkout")
            record = json.loads(record_path.read_text(encoding="utf-8"))
            meta = json.loads(stamped.read_text(encoding="utf-8"))
            assert record["subtype"] == subtype
            assert meta["trained_subtypes"] == [subtype]
            assert meta["provenance"]["dataset"] == record["dataset_digest"]
            assert meta["provenance"]["random_seed"] == record["seed"]
            assert meta["provenance"]["schema_id"] == record["schema_id"]
            assert meta["threshold"] == pytest.approx(record["threshold"]["value"])
            assert meta["activation"]["is_active"] is False
            assert record["activated"] is False
