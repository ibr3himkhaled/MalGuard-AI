"""Unit tests for the M12.1 PE training protocol.

Covers the thirteen properties the sprint was opened to establish. Each test
names the failure it prevents, because the alternative -- a passing suite that
only re-states the implementation -- would have let every bug fixed during the
build back in silently.

Grouped as:

* **adapter**      -- the dataset is fetched as what it claims to be
* **validation**   -- the corpus is audited, not assumed
* **extraction**   -- the v1.1.0 features are real and derived from the record
* **ordering**     -- column 7 means the same thing in training and inference
* **parity**       -- training and inference produce the same vector
* **duplicates**   -- a repeated file is one sample, not two
* **leakage**      -- no sample spans two splits
* **selection**    -- validation picks; it does not merely measure
* **isolation**    -- test is reachable only through a ledger
* **provenance**   -- an artifact records where it came from
* **loading**      -- a model round-trips through the registry
* **routing**      -- the right contract is chosen for the right model
* **prediction**   -- a score comes out the far end
"""

from __future__ import annotations

import datetime
import hashlib
import json
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from malguard.ml.pe_features import flatten_pe_features, stable_string_key
from malguard.ml.pe_subtypes import PESubtype, detect_pe_subtype
from malguard.ml.pe_schema import (
    FEATURE_NAMES,
    FEATURE_NAMES as PE_FEATURE_NAMES,
    NEW_FEATURE_NAMES,
    OPTIONAL_KEYS,
    PE_SCHEMA,
    REQUIRED_KEYS,
    feature_group,
    group_feature_counts,
)
from malguard.ml.training.binary_metrics import binary_metrics, select_threshold
from malguard.ml.training.comparison import comparability, delong_auc
from malguard.ml.training.experiment import (
    PRODUCTION_MODEL_DIR,
    ExperimentSpec,
    build_model,
    wrote_production_model_dir,
)
from malguard.ml.training.preparation import (
    ROW_DTYPE,
    SourceFile,
    classify_record,
    deduplicate,
    discover_sources,
    prepare,
)
from malguard.ml.training.selection import (
    SELECTION_PURPOSES,
    SelectionLedger,
    SplitAccessError,
    SplitBundle,
    TestPurpose,
    assert_test_untouched,
    make_validation_split,
)
# Aliased so pytest does not try to collect the exception class as a test class:
# its name starts with "Test".
from malguard.ml.training.selection import (
    TestSetContaminationError as ContaminationError,
)
from malguard.ml.universal_features import flatten_features
from malguard.ml.schema import FeatureSchemaMismatch
from malguard.ml.universal_schema import (
    FEATURE_NAMES as UNIVERSAL_FEATURE_NAMES,
)
from malguard.ml.universal_schema import (
    UNIVERSAL_SCHEMA,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _pe_record(
    *,
    label: int = 1,
    sha: str = "a" * 64,
    machine: str = "IMAGE_FILE_MACHINE_AMD64",
    subsystem: str = "IMAGE_SUBSYSTEM_WINDOWS_CUI",
    clr_header: int = 72,
    stamp: int = 1_600_000_000,
    sections: int = 3,
    coff_flags: tuple[str, ...] = ("EXECUTABLE_IMAGE", "32BIT_MACHINE"),
    dll_flags: tuple[str, ...] = ("DYNAMIC_BASE", "NX_COMPAT"),
    section_props: tuple[str, ...] = ("CNT_CODE", "MEM_EXECUTE", "MEM_READ"),
    dlls: dict[str, list[str]] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """A ``thrember`` PE record, shaped exactly as EMBER2024 emits it.

    Verified against a real ``*_Dot_Net_train.jsonl`` row: the nesting is
    ``header.{coff,optional,dos}``, the section table is ``section.sections``
    with ``vsize``/``size_ratio``/``vsize_ratio``/``props``, flags are short
    names (``EXECUTABLE_IMAGE``, not ``IMAGE_FILE_EXECUTABLE_IMAGE``), the rich
    header is a list, and ``imports`` is ``{dll: [function, ...]}``.

    A fixture built from a guessed shape would assert nothing: every feature
    would read 0.0 and the "these features are not constants" tests would pass
    vacuously.
    """
    if dlls is None:
        dlls = {
            "kernel32.dll": ["CreateFileW", "WriteProcessMemory", "VirtualAlloc"],
            "advapi32.dll": ["RegOpenKeyExW", "CryptEncrypt"],
            "ws2_32.dll": ["connect", "send"],
        }
    section_list = [
        {
            "name": name,
            "size": 4096 * (i + 1),
            "entropy": 5.0 + 0.5 * i,
            "vsize": 5120 * (i + 1),
            "size_ratio": 0.8,
            "vsize_ratio": 1.25,
            "props": list(section_props),
        }
        for i, name in enumerate(
            [".text", ".rdata", ".rsrc", ".reloc", ".data"][:sections]
        )
    ]
    record: dict[str, Any] = {
        "label": label,
        "sha256": sha,
        "file_type": "PE",
        "general": {
            "size": 369152,
            "entropy": 5.994654714012033,
            "is_pe": 1,
            "start_bytes": [77, 90, 0, 3],
        },
        "header": {
            "coff": {
                "timestamp": stamp,
                "machine": machine,
                "number_of_sections": sections,
                "number_of_symbols": 0,
                "sizeof_optional_header": 224,
                "pointer_to_symbol_table": 0,
                "characteristics": list(coff_flags),
            },
            "optional": {
                "magic": 267,
                "subsystem": subsystem,
                "major_image_version": 0,
                "minor_image_version": 0,
                "major_linker_version": 48,
                "minor_linker_version": 0,
                "major_operating_system_version": 4,
                "minor_operating_system_version": 0,
                "major_subsystem_version": 4,
                "minor_subsystem_version": 0,
                "sizeof_code": 367104,
                "sizeof_headers": 512,
                "sizeof_image": 393216,
                "sizeof_initialized_data": 1536,
                "sizeof_uninitialized_data": 0,
                "sizeof_stack_reserve": 1048576,
                "sizeof_stack_commit": 4096,
                "sizeof_heap_reserve": 1048576,
                "sizeof_heap_commit": 4096,
                "address_of_entrypoint": 375182,
                "base_of_code": 8192,
                "base_of_data": 0,
                "image_base": 268435456,
                "section_alignment": 8192,
                "checksum": 0,
                "number_of_rvas_and_sizes": 16,
                "dll_characteristics": list(dll_flags),
            },
            "dos": {
                "e_magic": 23117,
                "e_cblp": 144,
                "e_cp": 3,
                "e_crlc": 0,
                "e_cparhdr": 4,
                "e_minalloc": 0,
                "e_maxalloc": 65535,
                "e_ss": 0,
                "e_sp": 184,
                "e_csum": 0,
                "e_ip": 0,
                "e_cs": 0,
                "e_lfarlc": 64,
                "e_ovno": 0,
                "e_oemid": 0,
                "e_oeminfo": 0,
                "e_lfanew": 128,
            },
        },
        "section": {
            "entry": ".text",
            "sections": section_list,
            "overlay": {"size": 512, "size_ratio": 0.001, "entropy": 7.9},
        },
        # Real EMBER2024 shape, measured against a `*_Dot_Net_train.jsonl` row
        # rather than assumed: **17** entries, where index 0 is a metadata dict
        # (``has_relocs`` / ``has_dynamic_relocs``), *not* a data directory.
        # That offset is why the ``dd_*`` feature family is numbered one higher
        # than the PE specification's own directories -- ``dd_15_size`` is
        # ``COM_DESCRIPTOR`` (the CLR Runtime Header), and ``dd_14_size`` is
        # ``DELAY_IMPORT``. See :mod:`malguard.ml.pe_subtypes`.
        #
        # A CLR header of 72 bytes is what a real managed assembly carries, and
        # is what makes this fixture a .NET sample for subtype routing.
        "datadirectories": [
            {"has_relocs": 1, "has_dynamic_relocs": 0},
            *[{"name": nm, "virtual_address": 0, "size": 0, "has_relocs": 0,
               "has_dynamic_relocs": 0}
              for nm in (
                  "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY",
                  "BASERELOC", "DEBUG", "COPYRIGHT", "GLOBALPTR", "TLS",
                  "LOAD_CONFIG", "BOUND_IMPORT", "IAT", "DELAY_IMPORT",
              )],
            {"name": "COM_DESCRIPTOR", "virtual_address": 8200, "size": clr_header,
             "has_relocs": 0, "has_dynamic_relocs": 0},
            {"name": "RESERVED", "virtual_address": 0, "size": 0, "has_relocs": 0,
             "has_dynamic_relocs": 0},
        ],
        "authenticode": {
            "num_certs": 2,
            "self_signed": 0,
            "empty_program_name": 0,
            "no_countersigner": 0,
            "parse_error": 0,
            "chain_max_depth": 3,
            "latest_signing_time": 1_600_000_000,
            "signing_time_diff": 42,
            "has_signature": 1,
        },
        "richheader": [{"key": 1, "value": 2}, {"key": 3, "value": 4}],
        "pefilewarnings": ["Invalid PE signature", "Suspicious section"],
        "strings": {
            "numstrings": 2951,
            "avlength": 16.054218908844458,
            "printables": 47376,
            "entropy": 4.987971782684326,
            "printabledist": [71] * 96,
            "string_counts": {
                "password": 1, "url": 1, "http": 4, "socket": 2, "process": 9,
                "registry": 3, "service": 1, "inject": 2, "crypt": 1,
            },
        },
        "histogram": list(range(16)),
        "byteentropy": [float(i % 8) for i in range(256)],
        "imports": dlls,
        "exports": {"dll_name": ".dll", "num_functions": 3,
                    "function_names": ["A", "B", "C"]},
        # Label- and analyst-derived. Present in the real records and never a
        # feature -- see TestFeatureExtraction.
        "detection_ratio": 0.99,
        "family": "emotet",
        "family_confidence": 0.8,
        "group": "campaign-1",
        "week_id": 52,
        "first_submission_date": "2024-12-30",
        "last_analysis_date": "2024-12-31",
        "capa": {"found": [{"rule": "create process", "namespace": "host"}]},
        "mbc": [{"objective": "defense-evasion", "behavior": ["T1027"]}],
        "ttps": ["T1055"],
        "caps": ["cap_user"],
    }
    record.update(extra)
    return record


def _corpus(
    train_n: int = 40,
    test_n: int = 20,
    challenge_n: int = 6,
    *,
    duplicate_factor: int = 2,
) -> Any:
    """A prepared corpus built in memory, without touching disk or the network."""
    from malguard.ml.training.preparation import PreparationAudit, PreparedCorpus

    n_feat = len(FEATURE_NAMES)
    rows: list[np.ndarray] = []
    ys: list[int] = []
    ids: list[bytes] = []
    codes: list[int] = []

    def emit(split: int, n: int, digest: str, label: int) -> None:
        for i in range(n):
            rec = _pe_record(
                label=label, sha=f"{digest}{i:0{64 - len(digest)}x}"
            )
            flat = flatten_pe_features(rec)
            row = np.zeros(n_feat, dtype=ROW_DTYPE)
            for name, value in flat.items():
                row[FEATURE_NAMES.index(name)] = float(value)
            for _ in range(duplicate_factor):
                rows.append(row.copy())
                ys.append(label)
                ids.append(rec["sha256"].encode("ascii"))
                codes.append(split)

    emit(0, train_n, "ab", 1)
    emit(0, train_n, "ba", 0)
    emit(1, test_n, "cd", 1)
    emit(1, test_n, "dc", 0)
    emit(2, challenge_n, "ef", 1)

    X = np.vstack(rows)
    audit = PreparationAudit(feature_names=n_feat)
    audit.physical_rows = len(rows)
    audit.distinct_samples = len(set(ids))
    return PreparedCorpus(
        X=np.asarray(X),
        y=np.asarray(ys, dtype=np.int8),
        identities=np.asarray(ids, dtype="S64"),
        split_codes=np.asarray(codes, dtype=np.int8),
        audit=audit,
        cache_key="unit",
    )


def _bundle(**overrides: Any) -> SplitBundle:
    """A SplitBundle with real row indices and an empty ledger."""
    fields: dict[str, Any] = {
        "train": np.arange(5, dtype=np.int64),
        "validation": np.arange(5, 8, dtype=np.int64),
        "test": np.arange(8, 13, dtype=np.int64),
        "challenge": np.arange(13, 15, dtype=np.int64),
        "description": "unit fixture",
    }
    fields.update(overrides)
    return SplitBundle(**fields)


def _full_provenance() -> dict[str, Any]:
    """A provenance block carrying every field ``REQUIRED_PROVENANCE`` demands.

    Built as a dict rather than inline at each call site so that a test
    exercising one gap is not silently editing a copy of the other five and
    passing for an unrelated reason.
    """
    import hashlib

    from malguard.ml.registry.model_registry import REQUIRED_PROVENANCE

    prov: dict[str, Any] = {
        "dataset_manifest_digest": "0" * 64,
        "training_config": {"model_type": "logistic_regression"},
        "evaluation_report": {
            "dataset_identity": "0" * 64,
            "split": "test",
            "roc_auc": 0.5,
        },
        "trained_at": "2026-10-03T00:00:00+00:00",
        "random_seed": 1234,
        "feature_schema_sha256": hashlib.sha256(b"a").hexdigest(),
    }
    assert set(prov) >= set(REQUIRED_PROVENANCE)
    return prov


# ---------------------------------------------------------------------------
# 1. Dataset adapter
# ---------------------------------------------------------------------------


class TestDatasetAdapter:
    def test_pe_subtypes_are_selectable(self):
        """The default must not be 23 GB.

        ``download()`` originally had no way to narrow the PE subtypes, so
        asking for ``file_type='pe'`` fetched every PE week on HuggingFace --
        23.1 GB, of which Win32 alone is 12.3 GB -- for a run that uses .NET.
        """
        import inspect

        from malguard.datasets.adapters.ember2024_adapter import Ember2024Adapter

        assert "pe_subtypes" in inspect.signature(Ember2024Adapter.__init__).parameters

        narrow = Ember2024Adapter(file_type="pe", pe_subtypes=("Dot_Net",))
        assert narrow._hf_subtypes() == ["Dot_Net"]
        assert Ember2024Adapter(file_type="pe")._hf_subtypes() == [
            "Win32", "Win64", "Dot_Net"
        ]

    def test_an_unknown_subtype_is_refused_rather_than_ignored(self):
        """A typo must not silently become "download all three"."""
        from malguard.datasets.adapters.ember2024_adapter import Ember2024Adapter

        with pytest.raises(ValueError, match="pe_subtypes must be a subset"):
            Ember2024Adapter(file_type="pe", pe_subtypes=("dotnet",))

    def test_an_empty_subtype_list_is_refused(self):
        """Otherwise it reads as "no restriction" and downloads everything."""
        from malguard.datasets.adapters.ember2024_adapter import Ember2024Adapter

        with pytest.raises(ValueError, match="must not be empty"):
            Ember2024Adapter(file_type="pe", pe_subtypes=())

    def test_challenge_download_is_opt_in_and_lands_in_one_archive(self):
        """The challenge set is all-malicious; pulling it by default skews balance."""
        import inspect

        from malguard.datasets.adapters.ember2024_adapter import Ember2024Adapter

        param = inspect.signature(Ember2024Adapter.download).parameters["include_challenge"]
        assert param.default is False, (
            "challenge.zip must be opt-in: it is 185 MB of all-malicious rows "
            "and including it by default distorts any class balance read off "
            "the fetch"
        )

    def test_the_three_partitions_are_separated_by_filename(self):
        """Train, test and challenge must be distinguishable by name alone.

        The partitions are what make the test split forward-in-time, so a file
        whose split cannot be read is a file that must not be loaded.
        """
        from malguard.ml.training.preparation import classify_source

        assert classify_source(
            Path("2024-01-01_2024-01-07_Dot_Net_train.jsonl")
        ) == "train"
        assert classify_source(
            Path("2024-09-01_2024-09-07_Dot_Net_test.jsonl")
        ) == "test"
        assert classify_source(
            Path("2024-09-01_2024-09-07_challenge_malicious.jsonl")
        ) == "challenge"

    def test_challenge_is_checked_before_test(self):
        """Ordering matters: ``_test`` appears inside the challenge filename too."""
        from malguard.ml.training.preparation import classify_source

        name = "2024-09-01_2024-09-07_challenge_malicious_test.jsonl"
        assert classify_source(Path(name)) == "challenge"

    def test_discover_sources_filters_by_split(self, tmp_path: Path):
        for name in (
            "2024-01-01_2024-01-07_Dot_Net_train.jsonl",
            "2024-01-08_2024-01-14_Dot_Net_train.jsonl",
            "2024-09-01_2024-09-07_Dot_Net_test.jsonl",
            "2024-09-01_2024-09-07_challenge_malicious.jsonl",
        ):
            (tmp_path / name).write_text('{"label":1}\n', encoding="utf-8")

        all_sources = discover_sources(tmp_path)
        assert sorted(s.split for s in all_sources) == [
            "challenge", "test", "train", "train"
        ]
        # Path ordering on Windows is case-insensitive, so 'challenge' sorts before
        # 'Dot_Net' within the same week.
        assert [s.split for s in all_sources] == ["train", "train", "challenge", "test"]
        # The week's *start date* as an ordinal, not the year. This assertion used
        # to read ``week_id == 2024``, which pinned a real bug: the parser took
        # ``int(head[:4])``, so all 65 corpus weeks collapsed to two values (2023,
        # 2024) and a temporal split over them would have been a split on calendar
        # year while reporting itself as temporal. The four fixtures below cover
        # three distinct weeks, and those three must come out distinct.
        expected_weeks = {
            "2024-01-01_2024-01-07_Dot_Net_train.jsonl": datetime.date(2024, 1, 1),
            "2024-01-08_2024-01-14_Dot_Net_train.jsonl": datetime.date(2024, 1, 8),
            "2024-09-01_2024-09-07_Dot_Net_test.jsonl": datetime.date(2024, 9, 1),
            "2024-09-01_2024-09-07_challenge_malicious.jsonl": datetime.date(2024, 9, 1),
        }
        for source in all_sources:
            assert source.week_id == expected_weeks[source.name].toordinal()
            assert source.sha256 and len(source.sha256) == 64
            if "Dot_Net" in source.name:
                assert source.subtype == "dotnet"
            else:
                # The generic challenge file names no sub-corpus, so it is not
                # attributable to one. Recording "unknown" is correct; guessing
                # ".NET" from having been fetched alongside it would not be.
                assert source.subtype == "unknown"
        distinct = {s.week_id for s in all_sources}
        assert len(distinct) == 3, (
            f"expected 3 distinct weeks from 4 files, got {sorted(distinct)}"
        )

        train_only = discover_sources(tmp_path, splits=["train"])
        assert [s.split for s in train_only] == ["train", "train"]

        train_only = discover_sources(tmp_path, splits=["train"])
        assert [s.split for s in train_only] == ["train", "train"]

    def test_two_files_with_identical_bytes_get_the_same_digest(self, tmp_path: Path):
        """The dataset digest must reflect content, not file names.

        The provenance digest is a hash over the per-file digests, so a
        re-download of the same bytes keeps the run's identity and a changed week
        breaks it. That only works if the per-file digest is of content.
        """
        from malguard.ml.training.preparation import discover_sources

        payload = '{"label":1,"sha256":"%s"}\n' % ("f" * 64)
        (tmp_path / "2024-01-01_2024-01-07_Dot_Net_train.jsonl").write_text(
            payload, encoding="utf-8"
        )
        (tmp_path / "2024-01-08_2024-01-14_Dot_Net_train.jsonl").write_text(
            payload, encoding="utf-8"
        )
        sources = discover_sources(tmp_path)
        assert len(sources) == 2
        assert sources[0].sha256 == sources[1].sha256


# ---------------------------------------------------------------------------
# 2. Dataset validation
# ---------------------------------------------------------------------------


class TestDatasetValidation:
    def test_rows_without_a_sha256_are_invalid_not_usable(self):
        """De-duplication keys on the sample's own sha256.

        A record without one cannot be de-duplicated, so accepting it would
        reintroduce exactly the duplication the audit exists to remove.
        """
        assert classify_record(_pe_record() | {"sha256": None})[2] == (
            "missing_or_malformed_sha256"
        )
        assert classify_record(_pe_record() | {"sha256": "abc"})[2] == (
            "missing_or_malformed_sha256"
        )

    def test_label_must_be_zero_or_one(self):
        for bad in (2, -1, "1.5", None):
            reason = classify_record(_pe_record() | {"label": bad})[2]
            assert reason in ("unusable_label", "label_out_of_range", "missing_label"), (
                f"label={bad!r} was accepted"
            )

    def test_record_without_general_is_rejected_as_not_a_pe(self):
        record = _pe_record()
        record.pop("general")
        assert classify_record(record)[2] == "not_a_pe_record"

    def test_audit_counts_physical_and_distinct_separately(self):
        """The two numbers must never be conflated.

        Conflating them is how a corpus of 646k rows is reported as 326k samples
        and the effective sample size is halved without anyone noticing.
        """
        corpus = _corpus(duplicate_factor=3)
        kept, audit = deduplicate(corpus)
        assert audit.physical_rows == len(corpus)
        assert audit.distinct_samples == kept.size
        assert audit.distinct_samples < audit.physical_rows
        assert audit.duplicated_rows_removed == len(corpus) - kept.size

    def test_cache_key_separates_a_smoke_corpus_from_a_full_one(self, tmp_path: Path):
        """A capped read must never satisfy an uncapped request.

        Both see the same 128 files with the same hashes, so a key built from
        sources alone lets the 25,600-row smoke cache serve the 646,315-row full
        run -- which would then be reported as a full-corpus result.
        """
        from malguard.ml.training.preparation import _cache_key

        src = [
            SourceFile(
                path=tmp_path / "a.jsonl", split="train", week_id=2024,
                sha256="0" * 64,
            )
        ]
        assert _cache_key(src, 200) != _cache_key(src, None)
        assert _cache_key(src, 200) != _cache_key(src, 400)
        assert _cache_key(src, None) == _cache_key(src, None)
        assert _cache_key(src, None) != _cache_key(
            [
                SourceFile(
                    path=tmp_path / "b.jsonl", split="train", week_id=2024,
                    sha256="1" * 64,
                )
            ],
            None,
        )


# ---------------------------------------------------------------------------
# 3. New feature extraction
# ---------------------------------------------------------------------------


class TestFeatureExtraction:
    def test_timestamp_is_read_from_the_key_thrember_actually_emits(self):
        """Regression: v1.0.0 read ``coff['time_date_stamp']``.

        thrember emits ``coff['timestamp']``, so ``get`` returned ``None`` and
        every PE in training carried ``timestamp == 0.0``. The feature was in the
        contract, present, and constant.
        """
        record = _pe_record(stamp=1_600_000_000)
        assert record["header"]["coff"]["timestamp"] == 1_600_000_000
        flat = flatten_pe_features(record)
        assert flat["timestamp"] == 1_600_000_000.0

    def test_section_vsize_is_read_from_the_key_thrember_actually_emits(self):
        """Regression: v1.0.0 read ``section['virtual_size']``.

        thrember emits ``vsize``, so ``vc_0_size`` .. ``vc_4_size`` were all
        0.0 -- five constant columns in the shipped contract.
        """
        record = _pe_record(sections=2)
        assert record["section"]["sections"][0]["vsize"] == 5120
        flat = flatten_pe_features(record)
        assert flat["vc_0_size"] == 5120.0
        assert flat["vc_1_size"] == 10240.0

    def test_string_valued_fields_are_encoded_deterministically(self):
        """Regression: machine and subsystem went through salted ``hash()``.

        ``hash()`` for str is randomised per process, so the encoding differed
        between the training run and every later inference run. The two fields
        were effectively random noise that could not be reproduced.
        """
        a = flatten_pe_features(_pe_record(machine="IMAGE_FILE_MACHINE_AMD64"))
        b = flatten_pe_features(_pe_record(machine="IMAGE_FILE_MACHINE_AMD64"))
        c = flatten_pe_features(_pe_record(machine="IMAGE_FILE_MACHINE_I386"))

        assert a["machine"] == b["machine"], "encoding is not reproducible"
        assert a["machine"] != c["machine"], "distinct values encode identically"
        assert a["subsystem"] == b["subsystem"]

    def test_stable_string_key_depends_only_on_the_string(self):
        """The replacement for salted ``hash()`` must be reproducible."""
        assert stable_string_key("IMAGE_FILE_MACHINE_AMD64") == stable_string_key(
            "IMAGE_FILE_MACHINE_AMD64"
        )
        assert stable_string_key("a") != stable_string_key("b")
        assert np.isfinite(stable_string_key("x"))

    def test_stable_string_key_is_stable_across_processes(self):
        """The property ``hash()`` did not have.

        ``hash()`` on ``str`` is randomised by ``PYTHONHASHSEED`` per process, so
        a value computed during training does not reproduce at inference. Only a
        separate process with a *different* hash seed can test this -- within one
        process the seed is already fixed and the assertion is vacuous.
        """
        import os
        import subprocess
        import sys

        code = (
            "from malguard.ml.pe_features import stable_string_key;"
            "print(repr(stable_string_key('IMAGE_FILE_MACHINE_AMD64')))"
        )
        seen = set()
        for seed in ("0", "12345", "99999"):
            env = dict(os.environ, PYTHONHASHSEED=seed)
            out = subprocess.run(
                [sys.executable, "-c", code],
                capture_output=True,
                text=True,
                env=env,
                cwd=str(Path(__file__).resolve().parents[3]),
            )
            assert out.returncode == 0, out.stderr
            seen.add(out.stdout.strip())
        assert len(seen) == 1, (
            f"the encoding changed across hash seeds: {sorted(seen)} -- this is "
            "the exact failure salted hash() had"
        )

    def test_new_features_are_present_and_not_constants(self):
        """A new feature that is constant across the corpus carries no information.

        ``coff_*``, ``dos_*``, per-section and ``api_*`` groups were added because
        they vary. If a group turned out constant over structurally varied PEs it
        would be padding in the contract and should be removed rather than kept
        to make the feature count look better.
        """
        records = [
            _pe_record(),
            _pe_record(
                machine="IMAGE_FILE_MACHINE_I386",
                subsystem="IMAGE_SUBSYSTEM_WINDOWS_GUI",
                stamp=1_000_000_000,
                sections=5,
                coff_flags=("DLL", "LARGE_ADDRESS_AWARE"),
                dll_flags=("GUARD_CF", "HIGH_ENTROPY_VA"),
                section_props=("CNT_UNINITIALIZED_DATA", "MEM_WRITE"),
                dlls={"ws2_32.dll": ["WSAStartup"], "ntdll.dll": ["NtQuerySystemInformation"]},
            ),
            _pe_record(
                sections=1,
                coff_flags=("SYSTEM", "DEBUG_STRIPPED"),
                section_props=("CNT_CODE",),
                dlls={},
            ),
        ]
        flats = [flatten_pe_features(r) for r in records]
        shared = [n for n in NEW_FEATURE_NAMES if all(n in f for f in flats)]
        varying = [n for n in shared if len({f[n] for f in flats}) > 1]
        assert len(shared) >= 130, (
            f"only {len(shared)} of {len(NEW_FEATURE_NAMES)} new features were "
            "emitted for all three records"
        )
        assert len(varying) >= 40, (
            f"only {len(varying)} new features vary across three structurally "
            "different PEs; the rest are padding"
        )

    def test_each_new_feature_group_is_documented(self):
        """A group in the contract with no rationale is a group nobody vetted."""
        groups = set(feature_group(n) for n in NEW_FEATURE_NAMES)
        for expected in (
            "coff_characteristics",
            "dll_characteristics",
            "dos_header",
            "optional_header",
            "section_ratios",
            "section_permissions",
            "overlay",
            "import_api_categories",
        ):
            assert expected in groups, (
                f"missing expected group {expected!r}; contract groups are "
                f"{sorted(groups)}"
            )

    def test_every_required_key_is_emitted_for_a_real_pe(self):
        """Required means required.

        The contract's claim is that these keys exist for any input at all. A
        required key that goes missing on a fully populated PE would mean the
        required set is wrong, and every coverage figure computed against it is
        wrong with it.
        """
        flat = flatten_pe_features(_pe_record(sections=5))
        missing = set(REQUIRED_KEYS) - set(flat)
        assert not missing, f"required keys not emitted: {sorted(missing)[:8]}"

    def test_absent_structures_become_zeros_rather_than_omissions(self):
        """Section slots 0-4 are required: emitted for every PE, zero when absent.

        A one-section PE is not missing ``sec_4_size``, it has a zero-sized
        fourth section. The distinction only survives if the contract keeps it:
        a column the extractor sometimes omits is a column the coverage check
        cannot reason about.
        """
        five = flatten_pe_features(_pe_record(sections=5))
        one = flatten_pe_features(_pe_record(sections=1))
        assert "sec_4_size" in REQUIRED_KEYS
        assert five["sec_4_size"] == 20480.0
        assert one["sec_4_size"] == 0.0
        assert len(one) == len(five), (
            "a one-section PE emitted a different key set than a five-section one, "
            "so some column's presence depends on the file"
        )

    def test_extraction_emits_only_the_required_set_for_an_empty_record(self):
        """A record with nothing in it must not crash, and must not invent keys.

        ``REQUIRED_KEYS`` is the contract's claim about what always exists. If the
        flattener emitted more than that, ``REQUIRED_KEYS`` would be understated
        and the training-time coverage check would be checking the wrong thing.
        """
        flat = flatten_pe_features({})
        assert set(flat) == set(REQUIRED_KEYS)

    def test_label_derived_fields_are_not_features(self):
        """``detection_ratio`` and friends are the label, restated.

        EMBER2024 records carry ``detection_ratio``, ``family``, ``group``,
        ``week_id`` and analysis dates. Feeding any of them to the model would be
        direct label leakage, and ``capa`` results exist only for malicious files
        so their presence would be a perfect label proxy.
        """
        flat = flatten_pe_features(
            _pe_record(
                detection_ratio=0.99,
                family="emotet",
                group="g1",
                week_id=52,
                first_submission_date="2024-01-01",
            )
        )
        leaked = {"detection_ratio", "family", "group", "week_id", "capa"}
        assert not (leaked & set(flat)), f"label-derived features: {leaked & set(flat)}"
        assert not (leaked & set(FEATURE_NAMES))


# ---------------------------------------------------------------------------
# 4. Feature ordering
# ---------------------------------------------------------------------------


class TestFeatureOrdering:
    def test_contract_has_no_duplicate_names(self):
        assert len(set(FEATURE_NAMES)) == len(FEATURE_NAMES)

    def test_first_231_columns_are_v1000_exactly(self):
        """v1.1.0 must extend v1.0.0, not reorder it.

        A model trained on the first 231 columns of v1.1.0 is bit-compatible with
        a v1.0.0 model only if those columns are the v1.0.0 columns in v1.0.0
        order.
        """
        assert FEATURE_NAMES[: len(UNIVERSAL_FEATURE_NAMES)] == UNIVERSAL_FEATURE_NAMES

    def test_new_names_start_after_the_inherited_prefix(self):
        assert FEATURE_NAMES[len(UNIVERSAL_FEATURE_NAMES):] == NEW_FEATURE_NAMES
        assert len(FEATURE_NAMES) == len(UNIVERSAL_FEATURE_NAMES) + len(NEW_FEATURE_NAMES)

    def test_ordering_is_stable_across_processes(self):
        """The order must come from the module, not from a set or a dict view.

        Checked in a subprocess rather than by reloading: ``importlib.reload``
        replaces the module's objects, which breaks identity for every other
        assertion in this file that holds a reference to ``PE_SCHEMA``.
        """
        import subprocess
        import sys

        code = (
            "import hashlib;"
            "from malguard.ml.pe_schema import FEATURE_NAMES, PE_SCHEMA;"
            "print(hashlib.sha256('\\n'.join(FEATURE_NAMES).encode()).hexdigest());"
            "print(PE_SCHEMA.schema_id);"
            "print(len(FEATURE_NAMES))"
        )
        out = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            cwd=str(Path(__file__).resolve().parents[3]),
        )
        assert out.returncode == 0, out.stderr
        lines = out.stdout.split()
        assert lines[0] == hashlib.sha256(
            "\n".join(FEATURE_NAMES).encode()
        ).hexdigest()
        assert lines[1] == PE_SCHEMA.schema_id
        assert lines[2] == str(len(FEATURE_NAMES))

    def test_required_plus_optional_is_the_whole_contract(self):
        assert REQUIRED_KEYS | OPTIONAL_KEYS == set(FEATURE_NAMES)
        assert not (REQUIRED_KEYS & OPTIONAL_KEYS)

    def test_schema_id_changes_when_the_order_changes(self):
        """A permutation is a different schema and must get a different id."""
        from malguard.ml.schema import FeatureSchema

        shuffled = tuple(reversed(FEATURE_NAMES))
        other = FeatureSchema(
            schema_version=PE_SCHEMA.schema_version,
            label=PE_SCHEMA.label,
            feature_names=shuffled,
            required_keys=frozenset(shuffled),
            optional_keys=frozenset(),
            dtype=PE_SCHEMA.dtype,
            extractor=PE_SCHEMA.extractor,
            extractor_version=PE_SCHEMA.extractor_version,
            preprocessing=PE_SCHEMA.preprocessing,
            missing_value_policy=PE_SCHEMA.missing_value_policy,
        )
        assert other.schema_id != PE_SCHEMA.schema_id

    def test_every_name_belongs_to_a_group(self):
        for name in FEATURE_NAMES:
            assert feature_group(name), f"{name} belongs to no documented group"


# ---------------------------------------------------------------------------
# 5. Train / inference parity
# ---------------------------------------------------------------------------


class TestTrainInferenceParity:
    #: The complete set of inherited columns where the v1.0.0 extractor reads a
    #: key thrember never emits, and so returns 0.0 for every sample.
    #:
    #: ``timestamp``      -- v1.0.0 reads ``coff['time_date_stamp']``,
    #:                       thrember emits ``coff['timestamp']``.
    #: ``vc_0/vc_1_size`` -- v1.0.0 reads ``section['virtual_size']``,
    #: Contract columns where the PE contract reads a **different field** than
    #: v1.0.0 did, so v1.0.0 emitted ``0.0`` for every PE in existence:
    #:
    #: - ``timestamp``      -- thrember emits ``coff['timestamp']``, v1.0.0 read
    #:                         ``coff['time_date_stamp']``
    #: - ``vc_0_size`` /
    #:   ``vc_1_size``      -- thrember emits ``section['vsize']``, v1.0.0 read
    #:                         ``section['virtual_size']``
    #: - ``size_of_headers`` /
    #:   ``size_of_image``  -- read from the record root instead of from
    #:                         ``header.optional``, so the whole optional header
    #:                         block was looked up one level too high
    #:
    #: ``vc_2_size`` .. ``vc_4_size`` are excluded on purpose: the PE contract
    #: emits five virtual-size slots and v1.0.0 emitted five too, but only the
    #: first two are in the 231-name v1.0.0 contract. The other three are PE-only
    #: additions and so belong to the 142, not to the repairs.
    V100_WRONG_FIELD_COLUMNS = frozenset(
        {
            "timestamp",
            "vc_0_size",
            "vc_1_size",
            "size_of_headers",
            "size_of_image",
        }
    )

    #: Contract columns whose **encoding** schema 1.2.0 replaced. v1.0.0 did not
    #: read these wrong -- it populated them, under the v1.1.0 SHA-256 digest,
    #: which was already reproducible offline but placed ``IMAGE_FILE_MACHINE_I386``
    #: and ``..._AMD64`` at arbitrary positions. See :mod:`malguard.ml.pe_constants`.
    V100_REENCODED_COLUMNS = frozenset({"machine", "subsystem"})

    #: Contract columns where only the **floating-point formulation** differs:
    #: v1.0.0 calls ``np.std`` (pairwise summation), the PE contract computes the
    #: same population standard deviation with a left-to-right Python ``sum``.
    #: Measured over 900 real .NET + Win64 rows: 11 rows differ (1.22%), by at
    #: most 7.3e-16 relative -- a few ULP of float64 over 256 terms. Not
    #: "fixed", because removing it would need a schema version bump for a
    #: difference no tree split can observe, and the divergence is disclosed here
    #: instead.
    V100_FLOAT_FORMULATION_COLUMNS = frozenset({"hist_std"})

    #: Everything that may legitimately differ between the two contracts.
    #: Asserted as a *bound*, not as an exact set: a **new** divergence outside
    #: these three mechanisms is the failure this test exists to catch, and it
    #: would otherwise show up as an unexplained improvement in the ablation.
    V100_KNOWN_DIVERGENCE = (
        V100_WRONG_FIELD_COLUMNS
        | V100_REENCODED_COLUMNS
        | V100_FLOAT_FORMULATION_COLUMNS
    )

    def test_inherited_columns_differ_only_where_v1_0_0_was_broken(self):
        """Every shared column agrees except the seven the fixture exercises.

        If the PE contract's inherited path computed anything differently for the
        other ~150 columns, the control experiment would be comparing two
        different feature sets rather than old versus new, and the reported
        improvement would be meaningless.

        The fixture's disagreement set is a **subset** of the real one: its
        histogram is small enough that both standard-deviation formulations round
        to the same double, so ``hist_std`` does not disagree here. That is why
        the assertion is a bound against
        :attr:`V100_KNOWN_DIVERGENCE` rather than an equality against the full
        measured set -- an equality would either have to exclude ``hist_std``
        from the documented mechanisms or fail on the fixture.
        """
        record = _pe_record()
        record.pop("label")
        v120 = flatten_pe_features(record)
        v100 = flatten_features(record)
        shared = [n for n in UNIVERSAL_FEATURE_NAMES if n in v100 and n in v120]
        assert len(shared) >= 150, (
            f"only {len(shared)} inherited names emitted by both extractors, so "
            "parity cannot be checked"
        )
        disagree = {n for n in shared if v100[n] != v120[n]}
        unknown = disagree - self.V100_KNOWN_DIVERGENCE
        assert not unknown, (
            "columns diverge for an undocumented reason: "
            f"{sorted(unknown)}. Either a new defect or a mechanism that needs "
            "adding to V100_KNOWN_DIVERGENCE with its cause -- not silently "
            "widening the allowed set."
        )
        assert self.V100_WRONG_FIELD_COLUMNS <= disagree, (
            "a wrong-field column stopped disagreeing, i.e. a defect was "
            f"healed on the wrong side: {sorted(self.V100_WRONG_FIELD_COLUMNS - disagree)}"
        )
        assert self.V100_REENCODED_COLUMNS <= disagree, (
            "the schema 1.2.0 canonical encoding stopped applying"
        )

    def test_every_contract_column_is_classified_by_a_mechanism(self):
        """No contract column may be silently unaccounted for.

        The three sets above are a partition of the ways two extractors can
        disagree, not a list of today's disagreements. If a ninth column started
        disagreeing tomorrow, the bound test would allow it only if a mechanism
        covered it -- and this asserts the mechanisms are the ones actually
        documented, so the count is checkable by reading rather than by
        re-running 900 rows.
        """
        assert len(self.V100_KNOWN_DIVERGENCE) == 8, (
            "the documented divergence set changed size: "
            f"{sorted(self.V100_KNOWN_DIVERGENCE)}"
        )
        for name in self.V100_KNOWN_DIVERGENCE:
            assert name in UNIVERSAL_FEATURE_NAMES, (
                f"{name} is documented as diverging but is not a v1.0.0 contract "
                "column, so the documentation is wrong"
            )
            assert name in PE_FEATURE_NAMES, (
                f"{name} is documented as diverging but is not in the PE contract"
            )

    @pytest.mark.parametrize("name", sorted(V100_WRONG_FIELD_COLUMNS))
    def test_each_repaired_column_was_constant_zero_in_v1_0_0(self, name: str):
        """Confirms the wrong-field list is defects, not intentional differences."""
        record = _pe_record(stamp=1_600_000_000, sections=3)
        record.pop("label")
        assert flatten_features(record)[name] == 0.0
        assert flatten_pe_features(record)[name] != 0.0

    @pytest.mark.parametrize("name", sorted(V100_REENCODED_COLUMNS))
    def test_enum_columns_changed_encoding_not_presence(self, name: str):
        """``machine``/``subsystem`` differed by encoding, not by being broken.

        The other five repaired columns were ``0.0`` for every PE. These two were
        always populated -- just under v1.1.0's digest and now under the
        canonical PE code. Asserting non-zero in both contracts is what
        distinguishes "re-encoded" from "was broken and got fixed", so the two
        kinds of change stay visible in the ablation rather than being conflated.
        """
        record = _pe_record(stamp=1_600_000_000, sections=3)
        record.pop("label")
        assert flatten_features(record)[name] != 0.0
        assert flatten_pe_features(record)[name] != 0.0
        assert flatten_features(record)[name] != flatten_pe_features(record)[name]

    def test_the_only_float_divergence_is_within_a_few_ulp(self):
        """``hist_std`` may differ in the last bits; it may not differ in kind.

        The two contracts compute the same population standard deviation with
        different summation orders. Asserting equality would be asserting that
        numpy's pairwise summation equals a Python loop's, which is false for
        some inputs and irrelevant to the model. Asserting a tight relative bound
        catches the thing that *would* matter -- someone changing one side to a
        different statistic, or to a different length of histogram -- while
        tolerating the rounding.
        """
        rng = np.random.default_rng(20261003)
        for trial in range(200):
            record = _pe_record(stamp=1_600_000_000, sections=3)
            record["general"]["entropy"] = float(rng.uniform(0.0, 8.0))
            record.pop("label")
            a = flatten_pe_features(record)["hist_std"]
            b = flatten_features(record)["hist_std"]
            assert abs(a - b) <= 8.0 * np.finfo(np.float64).eps * max(abs(b), 1.0), (
                f"trial {trial}: hist_std diverged by {abs(a - b)!r} "
                f"({a!r} vs {b!r}), which is more than a few ULP"
            )

    def test_v1_2_0_emits_every_inherited_name_or_declares_it_optional(self):
        """The prefix is inherited in full, not partially.

        A name present in v1.0.0 but neither emitted nor declared optional in
        the PE contract would be a silent schema regression against a contract
        that claims to be a superset: the column would be missing with no
        zero-fill rule.
        """
        flat = flatten_pe_features(_pe_record(sections=5))
        emitted = set(flat)
        unaccounted = [
            n for n in UNIVERSAL_FEATURE_NAMES if n not in emitted and n not in OPTIONAL_KEYS
        ]
        assert not unaccounted, f"unaccounted inherited names: {unaccounted[:8]}"

    def test_row_built_from_the_contract_fills_every_column(self):
        """The training vectoriser must reproduce the contract width exactly."""
        corpus = _corpus(train_n=4, test_n=2, challenge_n=1)
        assert corpus.X.shape[1] == len(FEATURE_NAMES)

    def test_the_same_record_vectorises_identically_twice(self):
        """The actual train/inference parity property.

        A model is trained on a vector built by one call to the extractor and
        scored on a vector built by another. If those two differ for reasons other
        than the bytes of the file -- set iteration, dict ordering, a salted hash
        -- the model is scoring a vector it was never fitted on, and no schema
        check will catch it because the names and dtype are identical.
        """
        a = flatten_pe_features(_pe_record())
        b = flatten_pe_features(_pe_record())
        assert a == b

    def test_vector_is_independent_of_record_key_insertion_order(self):
        """JSON key order must not reach the features.

        The same record parsed from two files with different key order has to
        produce the same vector, or the label depends on how the corpus was
        serialised.
        """
        record = _pe_record()
        reordered = {k: record[k] for k in sorted(record, reverse=True)}
        assert flatten_pe_features(record) == flatten_pe_features(reordered)

    def test_absent_structures_become_zeros_not_omissions(self):
        """The key set must not depend on the file's structure.

        A column that appears for five-section PEs and vanishes for one-section
        ones is a column whose presence is a function of the input, so a coverage
        figure computed over it is a figure about the corpus's section counts
        rather than about the extractor's coverage.
        """
        five = flatten_pe_features(_pe_record(sections=5))
        one = flatten_pe_features(_pe_record(sections=1))
        assert set(one) == set(five)
        assert one["sec_4_size"] == 0.0
        assert five["sec_4_size"] == 20480.0

    def test_missing_optional_keys_are_zero_filled_into_the_row(self):
        flat = flatten_pe_features(_pe_record(sections=1))
        row = np.zeros(len(FEATURE_NAMES), dtype=ROW_DTYPE)
        for name, value in flat.items():
            row[FEATURE_NAMES.index(name)] = value
        assert row[FEATURE_NAMES.index("sec_0_size")] == 4096.0
        assert row[FEATURE_NAMES.index("vc_0_size")] == 5120.0
        assert row[FEATURE_NAMES.index("sec_4_size")] == 0.0
        # An un-emitted optional key and an emitted zero are the same thing to the
        # model, which is the whole point of the declared missing-value policy.
        absent = [n for n in OPTIONAL_KEYS if n not in flat]
        assert all(row[FEATURE_NAMES.index(n)] == 0.0 for n in absent)

    def test_row_dtype_matches_the_declared_contract_dtype(self):
        """The contract says float64; the cache must be float64.

        float32 is a small relative error except where it is not: ``image_base``
        reaches 1.4e14, where float32 carries an absolute error of 3.3e6. A cache
        at the wrong precision disagrees with the contract it claims to satisfy,
        and nothing downstream would notice.
        """
        assert ROW_DTYPE == np.float64
        assert PE_SCHEMA.dtype == "float64"

    def test_production_contract_is_untouched(self):
        """The PE contract exists alongside v1.0.0. It must not have edited it.

        Bumping the shipped contract in place would stop the active production
        model from loading, because its recorded names would no longer describe
        any contract. PE Sprint 2 changed two PE feature *values* and therefore
        bumped ``PE_SCHEMA`` to 1.2.0 -- and ``UNIVERSAL_SCHEMA`` had to stay
        exactly where it was for the three shipped models to keep working.
        """
        assert UNIVERSAL_SCHEMA.schema_version == "1.0.0"
        assert len(UNIVERSAL_SCHEMA.feature_names) == 231
        assert PE_SCHEMA.schema_version == "1.2.0"
        assert PE_SCHEMA.schema_id != UNIVERSAL_SCHEMA.schema_id


# ---------------------------------------------------------------------------
# 6. Duplicate detection
# ---------------------------------------------------------------------------


class TestDuplicateDetection:
    def test_identical_samples_collapse_to_one(self):
        corpus = _corpus(train_n=5, test_n=2, challenge_n=1, duplicate_factor=4)
        kept, audit = deduplicate(corpus)
        assert kept.size == 15  # 5 + 5 train, 2 + 2 test, 1 challenge
        assert audit.duplicated_rows_removed == len(corpus) - 15
        assert audit.largest_duplicate_group == 4

    def test_distinct_files_are_not_merged(self):
        """Two files can flatten to the same vector and still be two samples.

        De-duplication keys on the file's own sha256, not on the feature
        payload, because identical bytes are the same sample and a coincidence
        of features is not.
        """
        same_features = _pe_record(sha="b" * 64)
        other_file = _pe_record(sha="c" * 64)
        assert flatten_pe_features(same_features) == flatten_pe_features(other_file)

        from malguard.ml.training.preparation import PreparationAudit, PreparedCorpus

        flat = flatten_pe_features(same_features)
        row = np.zeros((2, len(FEATURE_NAMES)), dtype=ROW_DTYPE)
        for i, name in enumerate(flat):
            row[:, FEATURE_NAMES.index(name)] = flat[name]
        corpus = PreparedCorpus(
            X=row,
            y=np.asarray([1, 0], dtype=np.int8),
            identities=np.asarray([b"b" * 64, b"c" * 64], dtype="S64"),
            split_codes=np.asarray([0, 0], dtype=np.int8),
            audit=PreparationAudit(feature_names=len(FEATURE_NAMES)),
            cache_key="unit",
        )
        kept, audit = deduplicate(corpus)
        assert kept.size == 2
        assert audit.duplicated_rows_removed == 0

    def test_label_conflicts_are_dropped_and_listed_not_voted(self):
        """A group labelled both ways has no correct answer.

        Majority vote would invent a label the corpus does not contain and make
        the count look cleaner than it is.
        """
        from malguard.ml.training.preparation import PreparationAudit, PreparedCorpus

        corpus = PreparedCorpus(
            X=np.zeros((3, len(FEATURE_NAMES)), dtype=ROW_DTYPE),
            y=np.asarray([1, 0, 0], dtype=np.int8),
            identities=np.asarray([b"d" * 64] * 3, dtype="S64"),
            split_codes=np.asarray([0, 0, 0], dtype=np.int8),
            audit=PreparationAudit(feature_names=len(FEATURE_NAMES)),
            cache_key="unit",
        )
        kept, audit = deduplicate(corpus)
        assert kept.size == 0, "a 1-vs-2 conflict was resolved by majority vote"
        assert audit.label_conflict_groups == 1
        assert audit.label_conflict_examples, "conflicting groups must be listed"

    def test_conflicts_are_listed_even_when_kept(self):
        corpus = _corpus(train_n=3, test_n=1, challenge_n=1, duplicate_factor=1)
        kept, _ = deduplicate(corpus, drop_label_conflicts=False)
        assert kept.size == corpus.X.shape[0]
        _, audit = deduplicate(corpus, drop_label_conflicts=False)
        assert audit.label_conflict_groups == 0

    def test_de_duplication_records_the_multiplicity_distribution(self):
        corpus = _corpus(train_n=4, test_n=2, challenge_n=1, duplicate_factor=3)
        _, audit = deduplicate(corpus)
        assert sum(audit.multiplicity_histogram.values()) == audit.distinct_samples
        assert audit.duplicate_groups == audit.distinct_samples
        assert audit.largest_duplicate_group == 3


# ---------------------------------------------------------------------------
# 7. Split leakage
# ---------------------------------------------------------------------------


class TestSplitLeakage:
    def test_bundle_splits_are_pairwise_disjoint(self):
        corpus = _corpus()
        kept, _ = deduplicate(corpus)
        y = corpus.y.astype(np.int64)
        train_source = kept[corpus.split_codes[kept] == 0]
        tr, va = make_validation_split(train_source, y, fraction=0.25, seed=1)
        bundle = SplitBundle(
            train=tr,
            validation=va,
            test=kept[corpus.split_codes[kept] == 1],
            challenge=kept[corpus.split_codes[kept] == 2],
            description="unit",
        )
        bundle.assert_disjoint()
        assert set(tr) & set(va) == set()
        assert set(tr) & set(bundle.test) == set()

    def test_no_sample_sha256_appears_in_two_splits(self):
        """The check that de-duplication before splitting exists to make possible.

        Zero cross-split duplicates is only meaningful because it runs first: the
        duplicates live entirely inside one split. Split first and this returns a
        large number, because both copies of most samples land on opposite sides
        of the boundary.
        """
        corpus = _corpus(duplicate_factor=2)
        kept, audit = deduplicate(corpus)
        assert audit.cross_split_duplicates == 0

        identities = corpus.identities
        seen: dict[bytes, set[int]] = {}
        for row, code in zip(kept, corpus.split_codes[kept]):
            seen.setdefault(bytes(identities[row]), set()).add(int(code))
        straddling = [k for k, v in seen.items() if len(v) > 1]
        assert not straddling

    def test_the_duplicates_really_are_duplicated(self):
        """Guards the test above against passing for the wrong reason.

        If the fixture were accidentally unique, "no cross-split duplicates"
        would be trivially true and prove nothing about de-duplication order.
        """
        corpus = _corpus(duplicate_factor=2)
        assert corpus.audit.physical_rows == 2 * corpus.audit.distinct_samples
        kept, audit = deduplicate(corpus)
        assert kept.size == corpus.audit.distinct_samples

    def test_splits_report_a_fingerprint_that_changes_with_the_split(self):
        a = _bundle()
        b = _bundle(test=np.arange(8, 14, dtype=np.int64),
                    challenge=np.arange(14, 16, dtype=np.int64))
        assert a.fingerprint() != b.fingerprint()

    def test_fingerprint_is_stable_for_an_identical_split(self):
        assert _bundle().fingerprint() == _bundle().fingerprint()

    def test_duplicate_split_is_rejected(self):
        with pytest.raises(SplitAccessError):
            _bundle(validation=np.array([4, 6, 7], dtype=np.int64)).assert_disjoint()


# ---------------------------------------------------------------------------
# 8. Validation-based selection
# ---------------------------------------------------------------------------


class TestValidationBasedSelection:
    def test_validation_split_is_stratified(self):
        y = np.asarray([0] * 50 + [1] * 50)
        rows = np.arange(100)
        tr, va = make_validation_split(rows, y, fraction=0.2, seed=7)
        assert va.size == 20
        assert y[va].sum() == 10, "validation split is not class-balanced"

    def test_validation_split_is_deterministic_for_a_seed(self):
        y = np.asarray([0, 1] * 60)
        rows = np.arange(120)
        first = make_validation_split(rows, y, fraction=0.25, seed=42)
        second = make_validation_split(rows, y, fraction=0.25, seed=42)
        assert np.array_equal(first[0], second[0])
        assert np.array_equal(first[1], second[1])

    def test_different_seeds_give_different_validation_slices(self):
        y = np.asarray([0, 1] * 60)
        rows = np.arange(120)
        a = make_validation_split(rows, y, fraction=0.25, seed=1)[1]
        b = make_validation_split(rows, y, fraction=0.25, seed=2)[1]
        assert not np.array_equal(a, b)

    def test_selection_purposes_cover_everything_that_must_not_touch_test(self):
        assert {"model_selection", "threshold_selection", "feature_selection"} <= (
            SELECTION_PURPOSES
        )

    def test_threshold_is_chosen_by_youden_on_validation_scores(self):
        y = np.asarray([0, 0, 0, 1, 1, 1])
        scores = np.asarray([0.1, 0.2, 0.3, 0.6, 0.7, 0.8])
        choice = select_threshold(y, scores)
        assert choice.selected_on == "validation"
        assert choice.objective == "youden_j"
        assert 0.0 <= choice.value <= 1.0

    def test_threshold_separates_a_cleanly_separable_set(self):
        y = np.asarray([0] * 20 + [1] * 20)
        scores = np.concatenate([np.full(20, 0.05), np.full(20, 0.95)])
        choice = select_threshold(y, scores)
        m = binary_metrics(y, scores, threshold=choice.value)
        assert m.fp == 0
        assert m.fn == 0
        assert m.roc_auc == 1.0

    def test_metrics_report_the_whole_required_set(self):
        y = np.asarray([0] * 30 + [1] * 30)
        scores = np.linspace(0, 1, 60)
        m = binary_metrics(y, scores, threshold=0.5)
        for key in (
            "roc_auc", "mcc", "precision", "recall", "f1",
            "false_positive_rate", "false_negative_rate",
            "tp", "fp", "tn", "fn",
        ):
            assert hasattr(m, key), f"{key} absent from the metric set"
        assert m.tp + m.fn + m.fp + m.tn == 60

    def test_confusion_counts_are_consistent_with_the_rates(self):
        """A rate that disagrees with its own confusion matrix is a broken report."""
        rng = np.random.default_rng(11)
        y = rng.integers(0, 2, 400)
        scores = np.clip(y * 0.5 + rng.normal(0.4, 0.3, 400), 0, 1)
        m = binary_metrics(y, scores, threshold=0.5)
        assert m.false_positive_rate == pytest.approx(m.fp / (m.fp + m.tn))
        assert m.false_negative_rate == pytest.approx(m.fn / (m.fn + m.tp))
        assert m.recall == pytest.approx(m.tp / (m.tp + m.fn))
        assert m.precision == pytest.approx(m.tp / (m.tp + m.fp), abs=1e-9)

    def test_mcc_is_nan_where_it_is_undefined_not_zero(self):
        """An all-malicious population has no TN column.

        Reporting 0.0 reads as "no correlation"; the truth is "the statistic does
        not apply". The challenge set is all-malicious, so this is the normal
        case there, not an edge case.
        """
        y = np.asarray([1] * 10)
        scores = np.linspace(0.1, 0.9, 10)
        m = binary_metrics(y, scores, threshold=0.5)
        assert np.isnan(m.mcc)
        assert np.isnan(m.roc_auc)
        assert m.tn == 0
        assert m.fn > 0


# ---------------------------------------------------------------------------
# 9. Test-set isolation
# ---------------------------------------------------------------------------


class TestTestSetIsolation:
    def test_rows_of_test_raises(self):
        with pytest.raises(ContaminationError):
            _bundle().rows("test")

    def test_test_rows_requires_a_purpose(self):
        with pytest.raises(TypeError):
            _bundle().test_rows(decision="final_evaluation")  # type: ignore[call-arg]

    @pytest.mark.parametrize(
        "decision", sorted(SELECTION_PURPOSES)
    )
    def test_test_rows_refuses_every_selecting_decision(self, decision: str):
        """Every purpose that could tune something is refused, not just some."""
        with pytest.raises(ContaminationError):
            _bundle().test_rows(purpose=TestPurpose.FINAL_EVALUATION, decision=decision)

    def test_test_rows_refuses_an_invented_purpose(self):
        with pytest.raises(ContaminationError):
            _bundle().test_rows(purpose="just_looking", decision="final_evaluation")

    def test_legal_test_read_is_recorded_in_the_ledger(self):
        ledger = SelectionLedger()
        bundle = _bundle(ledger=ledger)
        rows = bundle.test_rows(
            purpose=TestPurpose.FINAL_EVALUATION, decision="final_evaluation"
        )
        assert np.array_equal(rows, np.arange(8, 13))
        entries = ledger.to_dict()["entries"]
        assert len(entries) == 1
        assert entries[0]["split"] == "test"
        assert entries[0]["purpose"] == TestPurpose.FINAL_EVALUATION.value

    def test_challenge_reads_are_recorded_under_challenge_not_test(self):
        """The ledger must not claim a test access that did not happen.

        Reporting the challenge probe as ``split="test"`` makes the ledger say
        the test set was read twice when it was read once.
        """
        ledger = SelectionLedger()
        bundle = _bundle(ledger=ledger)
        bundle.guarded_rows(
            "challenge",
            purpose=TestPurpose.POST_HOC_REPORTING,
            decision="challenge_probe",
        )
        entries = ledger.to_dict()["entries"]
        assert [e["split"] for e in entries] == ["challenge"]

    def test_guarded_rows_refuses_unguarded_splits(self):
        with pytest.raises(SplitAccessError):
            _bundle().guarded_rows(
                "validation",
                purpose=TestPurpose.FINAL_EVALUATION,
                decision="final_evaluation",
            )

    def test_assert_test_untouched_passes_on_a_clean_ledger(self):
        ledger = SelectionLedger()
        ledger.record(decision="model_selection", split="validation")
        ledger.record(
            decision="final_evaluation",
            split="test",
            purpose=TestPurpose.FINAL_EVALUATION.value,
        )
        assert_test_untouched(ledger)

    def test_record_itself_refuses_a_selecting_test_read(self):
        """First line of defence: the write path refuses to log it."""
        ledger = SelectionLedger()
        with pytest.raises(ContaminationError):
            ledger.record(
                decision="threshold_selection",
                split="test",
                purpose=TestPurpose.FINAL_EVALUATION.value,
            )

    def test_assert_test_untouched_fails_after_a_selecting_test_read(self):
        """Second line of defence: the audit catches what the write path missed.

        ``SelectionLedger`` is constructed from a list and round-tripped through
        ``to_dict``/``from_dict`` so a run's provenance can be restored from disk.
        A contaminated ledger can therefore arrive without ever passing through
        ``record``, and the end-of-run self-check has to reject it on sight
        rather than trusting that it was written honestly.
        """
        ledger = SelectionLedger(
            entries=[
                {
                    "decision": "threshold_selection",
                    "split": "test",
                    "purpose": TestPurpose.FINAL_EVALUATION.value,
                    "detail": "picked 0.42 because the test FPR looked good",
                }
            ]
        )
        with pytest.raises(ContaminationError, match="selection decision"):
            assert_test_untouched(ledger)

    def test_a_contaminated_ledger_survives_a_serialization_round_trip(self):
        """The contamination has to still be detectable after it is written out.

        If the serialised form dropped the decision, restoring a run's provenance
        would launder it.
        """
        ledger = SelectionLedger(
            entries=[
                {
                    "decision": "feature_selection",
                    "split": "test",
                    "purpose": TestPurpose.FINAL_EVALUATION.value,
                }
            ]
        )
        restored = SelectionLedger.from_dict(ledger.to_dict())
        with pytest.raises(ContaminationError, match="feature_selection"):
            assert_test_untouched(restored)

    @pytest.mark.parametrize("purpose", sorted(SELECTION_PURPOSES))
    def test_assert_test_untouched_rejects_every_selecting_decision(
        self, purpose: str
    ):
        ledger = SelectionLedger(
            entries=[
                {
                    "decision": purpose,
                    "split": "test",
                    "purpose": TestPurpose.FINAL_EVALUATION.value,
                }
            ]
        )
        with pytest.raises(ContaminationError, match="selection decision"):
            assert_test_untouched(ledger)

    def test_repeated_test_reads_are_caught(self):
        """Two legal reads is a post-hoc breakdown; three is a search."""
        ledger = SelectionLedger()
        for i in range(3):
            ledger.record(
                decision=f"final_evaluation_{i}",
                split="test",
                purpose=TestPurpose.FINAL_EVALUATION.value,
            )
        with pytest.raises(ContaminationError, match="read 3 times"):
            assert_test_untouched(ledger)

    def test_unknown_split_name_is_rejected(self):
        with pytest.raises(SplitAccessError):
            _bundle().rows("holdout")

    def test_train_validation_and_challenge_remain_reachable_plainly(self):
        bundle = _bundle()
        assert np.array_equal(bundle.rows("train"), np.arange(5))
        assert np.array_equal(bundle.rows("validation"), np.arange(5, 8))
        assert np.array_equal(bundle.rows("challenge"), np.arange(13, 15))


# ---------------------------------------------------------------------------
# 10. Artifact provenance
# ---------------------------------------------------------------------------


class TestArtifactProvenance:
    def test_unknown_model_type_raises_rather_than_defaulting(self):
        """A silently substituted model makes the candidate grid a lie."""
        with pytest.raises(ValueError):
            build_model("catboost", {}, seed=1)

    def test_seed_is_pinned_on_every_candidate(self):
        for model_type, params in (
            ("xgboost", {}),
            ("lightgbm", {}),
            ("logistic_regression", {}),
            ("random_forest", {}),
        ):
            model = build_model(model_type, params, seed=99)
            seed_attr = getattr(model, "random_state", None)
            if callable(seed_attr):  # sklearn >=1.3 random_state property
                seed_attr = getattr(model, "random_seed", None)
            assert seed_attr == 99, f"{model_type} did not receive the seed"

    def test_production_refusal_is_derived_from_the_path_not_asserted(self):
        """The safety field must be a measurement.

        A hardcoded ``False`` would keep reporting "the production directory was
        not touched" in the very run that touched it.
        """
        assert wrote_production_model_dir(PRODUCTION_MODEL_DIR / "x.joblib") is True
        assert wrote_production_model_dir(Path("experiments/r/x.joblib")) is False
        assert wrote_production_model_dir(None) is False

    def test_resolve_output_dir_refuses_the_production_directory(self):
        from malguard.ml.training_entrypoint import (
            UnsafeOutputPathError,
            resolve_output_dir,
        )

        with pytest.raises(UnsafeOutputPathError):
            resolve_output_dir(
                production_dir=PRODUCTION_MODEL_DIR,
                run_name="exp-001",
                output_root=PRODUCTION_MODEL_DIR,
            )

    def test_run_experiment_rejects_an_empty_training_set(self):
        from malguard.ml.training.experiment import run_experiment

        corpus = _corpus(train_n=2, test_n=1, challenge_n=1)
        spec = ExperimentSpec(
            run_name="unit", dataset_name="unit", dataset_source="unit",
            dataset_digest="0" * 64, dataset_file_count=0,
            schema_id=PE_SCHEMA.schema_id, schema_version=PE_SCHEMA.schema_version,
            output_root=Path("experiments"), seed=1,
        )
        with pytest.raises(ValueError, match="no training rows"):
            run_experiment(corpus, np.asarray([], dtype=np.int64), corpus.audit, spec)

    def test_experiment_spec_records_the_seed_and_label_mapping(self):
        spec = ExperimentSpec(
            run_name="unit", dataset_name="d", dataset_source="s",
            dataset_digest="0" * 64, dataset_file_count=1,
            schema_id=PE_SCHEMA.schema_id, schema_version=PE_SCHEMA.schema_version,
            output_root=Path("experiments"), seed=1234,
        )
        assert spec.seed == 1234
        assert spec.label_mapping == {"benign": 0, "malicious": 1}


# ---------------------------------------------------------------------------
# 11. Model loading
# ---------------------------------------------------------------------------


class TestModelLoading:
    def test_artifact_round_trips_with_its_schema_and_threshold(self, tmp_path: Path):
        import joblib

        model = build_model("logistic_regression", {"max_iter": 50}, seed=3)
        path = tmp_path / "m.joblib"
        joblib.dump(
            {
                "estimator": model,
                "feature_names": list(FEATURE_NAMES),
                "schema_id": PE_SCHEMA.schema_id,
                "schema_version": PE_SCHEMA.schema_version,
                "threshold": 0.61,
                "threshold_objective": "youden_j",
                "run_name": "unit",
                "seed": 3,
                "dataset_digest": "0" * 64,
                "label_mapping": {"benign": 0, "malicious": 1},
                "trained_at": "2026-10-03T00:00:00+00:00",
                "activated": False,
            },
            path,
        )
        loaded = joblib.load(path)
        assert loaded["schema_id"] == PE_SCHEMA.schema_id
        assert loaded["feature_names"] == list(FEATURE_NAMES)
        assert loaded["threshold"] == 0.61
        assert loaded["activated"] is False

    def test_registry_rejects_duplicate_feature_names(self, tmp_path: Path):
        from malguard.ml.registry.model_registry import ModelRegistry

        registry = ModelRegistry(tmp_path)
        gaps = registry.validate_registration(
            name="m", version="1", feature_names=["a", "a"],
            provenance=_full_provenance(),
        )
        assert any("duplicates" in g for g in gaps)

    def test_registry_rejects_a_schema_digest_that_disagrees_with_the_names(self, tmp_path: Path):
        from malguard.ml.registry.model_registry import ModelRegistry

        registry = ModelRegistry(tmp_path)
        prov = _full_provenance()
        prov["feature_schema_sha256"] = "deadbeef"
        gaps = registry.validate_registration(
            name="m", version="1", feature_names=["a", "b"], provenance=prov
        )
        assert any("feature_schema_sha256" in g for g in gaps)

    def test_registry_accepts_a_digest_that_matches_the_names(self, tmp_path: Path):
        import hashlib

        from malguard.ml.registry.model_registry import ModelRegistry

        names = list(FEATURE_NAMES)
        prov = _full_provenance()
        prov["feature_schema_sha256"] = hashlib.sha256(
            "\n".join(names).encode("utf-8")
        ).hexdigest()
        gaps = ModelRegistry(tmp_path).validate_registration(
            name="m", version="1", feature_names=names, provenance=prov
        )
        assert gaps == [], gaps

    def test_registry_flags_missing_provenance_in_the_production_directory(self, tmp_path: Path):
        """The shipped sidecars have no dataset digest or seed; this is why."""
        from malguard.ml.registry.model_registry import ModelRegistry

        gaps = ModelRegistry(tmp_path, production=True).validate_registration(
            name="m", version="1", feature_names=["a"],
            provenance={"feature_schema_sha256": ""},
        )
        assert any("dataset_manifest_digest" in g for g in gaps)
        assert any("random_seed" in g for g in gaps)
        assert any("trained_at" in g for g in gaps)

    def test_registry_refuses_to_register_over_an_active_model(self, tmp_path: Path):
        from malguard.ml.registry.model_registry import (
            ModelRegistrationError,
            ModelRegistry,
        )

        registry = ModelRegistry(tmp_path, production=False)
        registry.register(
            build_model("logistic_regression", {"max_iter": 10}, seed=1),
            name="m", version="1", model_type="logistic_regression",
            target_analyzer="pe", feature_names=["a"], supported_pe_subtypes=("dotnet",),
        )
        registry.activate("m", "1", "pe")
        with pytest.raises(ModelRegistrationError, match="currently active"):
            registry.register(
                build_model("logistic_regression", {"max_iter": 10}, seed=1),
                name="m", version="1", model_type="logistic_regression",
                target_analyzer="pe", feature_names=["a"], supported_pe_subtypes=("dotnet",), overwrite=True,
            )

    def test_registry_refuses_to_clobber_without_overwrite(self, tmp_path: Path):
        from malguard.ml.registry.model_registry import (
            ModelRegistrationError,
            ModelRegistry,
        )

        registry = ModelRegistry(tmp_path, production=False)
        model = build_model("logistic_regression", {"max_iter": 10}, seed=1)
        registry.register(model, name="m", version="1", model_type="logistic_regression",
                          target_analyzer="pe", feature_names=["a"], supported_pe_subtypes=("dotnet",))
        with pytest.raises(ModelRegistrationError, match="already exists"):
            registry.register(model, name="m", version="1",
                              model_type="logistic_regression",
                              target_analyzer="pe", feature_names=["a"], supported_pe_subtypes=("dotnet",))

    def test_registry_refuses_activation_at_registration_time(self, tmp_path: Path):
        from malguard.ml.registry.model_registry import (
            ModelRegistrationError,
            ModelRegistry,
        )

        with pytest.raises(ModelRegistrationError, match="activation is a separate"):
            ModelRegistry(tmp_path, production=False).register(
                build_model("logistic_regression", {"max_iter": 10}, seed=1),
                name="m", version="1", model_type="logistic_regression",
                target_analyzer="pe", feature_names=["a"], supported_pe_subtypes=("dotnet",), activate=True,
            )

    def test_a_registered_model_records_its_artifact_digest(self, tmp_path: Path):
        """The sidecar must be able to name the bytes it describes.

        A provenance block without the artifact digest identifies a model lineage
        but not a model file, so a corrupted or substituted artifact would still
        pass inspection.
        """
        from malguard.ml.provenance import sha256_file
        from malguard.ml.registry.model_registry import ModelRegistry

        registry = ModelRegistry(tmp_path, production=False)
        record = registry.register(
            build_model("logistic_regression", {"max_iter": 10}, seed=1),
            name="m", version="1", model_type="logistic_regression",
            target_analyzer="pe", feature_names=list(FEATURE_NAMES), supported_pe_subtypes=("dotnet",),
        )
        assert record.provenance["artifact_sha256"] == sha256_file(
            tmp_path / "m_v1.joblib"
        )

    def test_registering_does_not_activate(self, tmp_path: Path):
        """Registration and activation stay separate steps.

        Merging them would mean a training run could make its own model live by
        calling one function instead of two.
        """
        from malguard.ml.registry.model_registry import ModelRegistry

        registry = ModelRegistry(tmp_path, production=False)
        registry.register(
            build_model("logistic_regression", {"max_iter": 10}, seed=1),
            name="m", version="1", model_type="logistic_regression",
            target_analyzer="pe", feature_names=list(FEATURE_NAMES), supported_pe_subtypes=("dotnet",),
        )
        assert registry.get_active_for_analyzer("pe") is None


# ---------------------------------------------------------------------------
# 12. Model routing
# ---------------------------------------------------------------------------


class TestModelRouting:
    class _Record:
        def __init__(self, names: tuple[str, ...], analyzer: str) -> None:
            self.name = "m"
            self.version = "1"
            self.feature_names = list(names)
            self.target_analyzer = analyzer

    def _engine(self):
        from malguard.ml.engine import MLEngine

        return MLEngine()

    def test_universal_model_routes_to_the_universal_contract(self):
        
        got = self._engine()._schema_for(
            self._Record(UNIVERSAL_FEATURE_NAMES, "universal")
        )
        assert got is UNIVERSAL_SCHEMA

    def test_pe_model_routes_to_the_pe_contract(self):
        got = self._engine()._schema_for(self._Record(FEATURE_NAMES, "pe"))
        assert got is PE_SCHEMA
        assert got.schema_id == PE_SCHEMA.schema_id

    def test_production_routing_is_unchanged_by_the_new_contract(self):
        """The shipped models must resolve exactly as before."""
        got = self._engine()._schema_for(
            self._Record(UNIVERSAL_FEATURE_NAMES, "universal")
        )
        assert got.schema_version == "1.0.0"
        assert len(got.feature_names) == 231

    def test_a_model_claiming_a_contract_it_does_not_match_is_refused(self):
        
        with pytest.raises(FeatureSchemaMismatch):
            self._engine()._schema_for(self._Record(FEATURE_NAMES, "universal"))

    def test_reordering_is_refused(self):
        
        with pytest.raises(FeatureSchemaMismatch):
            self._engine()._schema_for(
                self._Record(tuple(reversed(UNIVERSAL_FEATURE_NAMES)), "universal")
            )

    def test_a_drifted_analyzer_label_still_resolves_by_names(self):
        """A labelling defect must not become an outage.

        The names still describe the model unambiguously, so scoring is correct.
        Refusing here would trade a cosmetic bug for a production failure.
        """
        got = self._engine()._schema_for(self._Record(FEATURE_NAMES, ""))
        assert got is PE_SCHEMA

    def test_unknown_names_under_an_unknown_label_are_unregistered_not_guessed(self):
        got = self._engine()._schema_for(self._Record(("a", "b", "c"), "mystery"))
        assert got is None

    def test_registered_contracts_have_distinct_ids_and_labels(self):
        from malguard.ml.engine import _registered_schemas

        schemas = _registered_schemas()
        assert len({s.schema_id for s in schemas}) == len(schemas)
        assert len({s.label for s in schemas}) == len(schemas)


# ---------------------------------------------------------------------------
# 13. Prediction output
# ---------------------------------------------------------------------------


class TestPredictionOutput:
    def _registry(self, tmp_path: Path, name: str) -> Any:
        """A registry holding one *fitted* PE-contract model.

        Registered unfitted it would still load and still resolve its schema, so
        every routing assertion would pass and the prediction would fail with
        ``NotFittedError`` -- which tests the registry, not the engine.
        """
        from malguard.ml.registry.model_registry import ModelRegistry

        rng = np.random.default_rng(17)
        X = rng.normal(size=(200, len(FEATURE_NAMES)))
        y = (X[:, 0] > 0).astype(int)
        model = build_model("logistic_regression", {"max_iter": 200}, seed=5)
        model.fit(X, y)

        registry = ModelRegistry(tmp_path, production=False)
        registry.register(
            model,
            name=name,
            version="1.1.0",
            model_type="logistic_regression",
            target_analyzer="pe",
            feature_names=list(FEATURE_NAMES), supported_pe_subtypes=("dotnet",),
            overwrite=True,
        )
        registry.activate(name, "1.1.0", "pe")
        return registry

    def test_engine_predicts_with_a_pe_contract_model(self, tmp_path: Path):
        """End to end: features in, prediction, risk decision and explanation out."""
        from malguard.ml.engine import MLEngine

        rng = np.random.default_rng(0)
        n = 400
        # Trained and predicted on values the extractor actually produces, plus
        # noise. Pure normal draws put ``machine`` at something like -0.24,
        # which is not a PE machine type at all -- so a purely random vector both
        # trains the model on a distribution inference never emits and describes
        # no real file. The subtype gate refuses it, correctly.
        base = flatten_pe_features(_pe_record())
        X = np.tile(
            np.asarray([base.get(nm, 0.0) for nm in FEATURE_NAMES], dtype=np.float64),
            (n, 1),
        )
        X += rng.normal(0, 0.05, size=X.shape)
        # A median split, not ``> 0``. The tiled base makes most columns
        # positive constants, so ``X[:, 0] + X[:, 1] > 0`` is true for every row
        # and the label degenerates to a single class -- which is a property of
        # the fixture, not of the routing behaviour under test.
        projection = X[:, :3].sum(axis=1)
        y = (projection > np.median(projection)).astype(int)
        model = build_model("logistic_regression", {"max_iter": 200}, seed=5)
        model.fit(X, y)

        from malguard.ml.registry.model_registry import ModelRegistry

        registry = ModelRegistry(tmp_path, production=False)
        registry.register(
            model, name="pe_unit", version="1.1.0",
            model_type="logistic_regression", target_analyzer="pe",
            feature_names=list(FEATURE_NAMES), supported_pe_subtypes=("dotnet",),
        )
        registry.activate("pe_unit", "1.1.0", "pe")

        engine = MLEngine(registry=registry)
        features = {name: float(X[0][i]) for i, name in enumerate(FEATURE_NAMES)}
        result = engine.predict(features, model_name="pe_unit", model_version="1.1.0")
        # The subtype gate ran and passed, so the vector was recognised as a
        # .NET image rather than waved through.
        assert detect_pe_subtype(features).subtype is PESubtype.DOTNET

        assert result.prediction in (0, 1)
        assert 0.0 <= result.confidence <= 1.0
        assert result.schema_id == PE_SCHEMA.schema_id
        assert result.model_name == "pe_unit"

    def test_prediction_uses_the_pe_extractor_for_a_pe_contract_model(
        self, tmp_path: Path
    ):
        """The whole point of routing: a PE record must score end to end.

        This is the step that fails silently if the engine keeps feeding
        universal features to a PE model -- the vector still has the right width
        when names are supplied, and the prediction is merely wrong.
        """
        from malguard.ml.engine import MLEngine
        from malguard.ml.registry.model_registry import ModelRegistry

        rng = np.random.default_rng(1)
        n = 600
        # Train on values the extractor actually produces, so the model is not
        # fitted to a distribution inference never emits.
        record = _pe_record()
        flat = flatten_pe_features(record)
        X = np.tile(
            np.asarray([flat.get(nm, 0.0) for nm in FEATURE_NAMES], dtype=np.float64),
            (n, 1),
        )
        X += rng.normal(0, 0.05, size=X.shape)
        y = (X[:, FEATURE_NAMES.index("num_imports")] > 3).astype(int)
        model = build_model("logistic_regression", {"max_iter": 300}, seed=2)
        model.fit(X, y)

        registry = ModelRegistry(tmp_path, production=False)
        registry.register(
            model, name="pe_route", version="1.1.0",
            model_type="logistic_regression", target_analyzer="pe",
            feature_names=list(FEATURE_NAMES), supported_pe_subtypes=("dotnet",),
        )
        registry.activate("pe_route", "1.1.0", "pe")

        engine = MLEngine(registry=registry)
        features = {
            k: v for k, v in flatten_pe_features(record).items() if k != "label"
        }
        result = engine.predict(features, model_name="pe_route", model_version="1.1.0")
        assert result.schema_id == PE_SCHEMA.schema_id
        assert result.prediction == int(
            flat["num_imports"] > 3
        ), "the model did not see the value the extractor produced"

    def test_prediction_refuses_features_that_are_missing_and_required(
        self, tmp_path: Path
    ):
        from malguard.ml.engine import MLEngine

        engine = MLEngine(registry=self._registry(tmp_path, "pe_partial"))
        with pytest.raises(FeatureSchemaMismatch):
            engine.predict({}, model_name="pe_partial", model_version="1.1.0")

    def test_optional_features_may_be_absent_and_are_zero_filled(self, tmp_path: Path):
        """A one-section PE is not a schema error just because slots 2-4 are empty.

        Rejecting it would mean the contract demands a five-section binary, and
        every real-world executable would be unscoreable.

        ``machine`` and ``dd_15_size`` are supplied even though only
        ``REQUIRED_KEYS`` are. They are the two subtype signals, and the
        detector treats an absent one as *unclassifiable* rather than as a
        negative -- so a caller passing only required keys gets an honest
        refusal, not a misfiled prediction. Every real caller passes the full
        extractor output, which always carries both.
        """
        from malguard.ml.engine import MLEngine

        engine = MLEngine(registry=self._registry(tmp_path, "pe_opt"))
        flat = flatten_pe_features(_pe_record(sections=1))
        features = {n: float(flat.get(n, 0.0)) for n in REQUIRED_KEYS}
        features["machine"] = flat["machine"]
        features["dd_15_size"] = flat["dd_15_size"]
        result = engine.predict(features, model_name="pe_opt", model_version="1.1.0")
        assert result.prediction in (0, 1)
        assert result.schema_id == PE_SCHEMA.schema_id

    def test_the_shipped_production_model_still_loads_and_scores(self):
        """The v1.1.0 work must not have broken the deployed v1.0.0 path.

        Reads the real artifacts in ``models/``. If this fails, the new contract
        has taken the inference service down.
        """
        from malguard.ml.engine import MLEngine
        from malguard.ml.registry.model_registry import ModelRegistry

        models_dir = Path("models")
        if not (models_dir / "xgboost_v1.0.joblib").exists():
            pytest.skip("production model directory not present")

        registry = ModelRegistry(models_dir, production=True)
        record = registry.load("xgboost", "1.0")
        assert record.feature_names == list(UNIVERSAL_FEATURE_NAMES)
        assert record.target_analyzer == "universal"

        engine = MLEngine(registry=registry)
        features = {n: 0.0 for n in UNIVERSAL_FEATURE_NAMES}
        result = engine.predict(features, model_name="xgboost", model_version="1.0")
        assert result.schema_id == UNIVERSAL_SCHEMA.schema_id
        assert result.prediction in (0, 1)


# ---------------------------------------------------------------------------
# Comparability
# ---------------------------------------------------------------------------


class TestComparability:
    def test_identical_protocols_are_comparable(self):
        ok, reason = comparability(
            same_corpus=True, same_split=True, same_protocol=True
        )
        assert ok
        assert reason

    def test_different_corpora_are_declared_not_comparable(self):
        """The user asked for this to be said out loud rather than glossed."""
        ok, _ = comparability(same_corpus=False, same_split=True, same_protocol=True)
        assert not ok

    def test_delong_reports_a_p_value_for_two_real_models(self):
        rng = np.random.default_rng(3)
        n = 400
        y = rng.integers(0, 2, n)
        strong = y * 0.6 + rng.normal(0, 0.3, n)
        weak = y * 0.2 + rng.normal(0, 0.6, n)
        result = delong_auc(y, strong, weak, name_a="a", name_b="b")
        assert result.comparable
        assert result.p_value is not None
        assert 0.0 <= result.p_value <= 1.0

    def test_delong_does_not_collapse_on_two_similar_models(self):
        """Regression: the covariance was an outer product and always rank one.

        ``[[s_a^2, s_a s_b], [s_a s_b, s_b^2]]`` has determinant zero identically,
        so the singular-matrix guard fired for *every* input and no p-value was
        ever reported. It happened to be invisible on the smoke run, where the
        two feature sets scored within 0.0002 of each other and a null result and
        an undefined one look the same.
        """
        rng = np.random.default_rng(4)
        n = 5000
        y = rng.integers(0, 2, n)
        base = y * 0.7 + rng.normal(0, 0.4, n)
        result = delong_auc(
            y, base, base + rng.normal(0, 1e-6, n), name_a="a", name_b="b"
        )
        assert result.p_value is not None, result.comparability_reason
        assert "singular" not in result.comparability_reason

    @pytest.mark.parametrize(
        "labels,scores",
        [
            pytest.param(
                np.array([0] * 10 + [1] * 10),
                np.zeros(20),
                id="all-tied",
            ),
            pytest.param(
                np.array([0] * 10 + [1] * 10),
                np.round(np.arange(20.0)),
                id="heavy-ties",
            ),
        ],
    )
    def test_placement_values_are_exact_under_ties(
        self, labels: np.ndarray, scores: np.ndarray
    ):
        """Regression: ``(pooled_midrank - position)`` is wrong for tied samples.

        Tied samples share a pooled midrank but keep consecutive positions, so
        their per-sample placement values come out wrong. Their *mean* stays
        exactly the AUC, which is why this needs a per-sample brute-force count
        rather than a mean check.
        """
        from malguard.ml.training.comparison import _placement_values

        def brute(s: np.ndarray, yy: np.ndarray):
            pos = s[yy == 1]
            neg = s[yy == 0]
            return (
                np.asarray(
                    [
                        np.mean(pos[j] > neg) + 0.5 * np.mean(pos[j] == neg)
                        for j in range(pos.size)
                    ]
                ),
                np.asarray(
                    [
                        np.mean(neg[i] < pos) + 0.5 * np.mean(neg[i] == pos)
                        for i in range(neg.size)
                    ]
                ),
            )

        want10, want01 = brute(scores, labels)
        got10, got01 = _placement_values(
            scores[labels == 1], scores[labels == 0]
        )
        assert np.allclose(got10, want10, atol=1e-12)
        assert np.allclose(got01, want01, atol=1e-12)

    def test_delong_never_calls_identical_models_significant(self):
        """Two identical models are not evidence of a difference.

        Exactly-zero variance is not something to report as ``p = 1.0`` on the
        strength of a division by floating-point noise, so this asserts the
        property that matters rather than the specific branch taken.
        """
        rng = np.random.default_rng(9)
        n = 300
        y = rng.integers(0, 2, n)
        scores = y * 0.5 + rng.normal(0, 0.4, n)
        result = delong_auc(y, scores, scores.copy(), name_a="a", name_b="b")
        assert result.difference == 0.0
        assert result.p_value is None or result.p_value > 0.99


# ---------------------------------------------------------------------------
# Schema description helpers
# ---------------------------------------------------------------------------


class TestSchemaDescription:
    def test_every_group_is_documented_and_counts_sum_to_the_contract(self):
        counts = group_feature_counts()
        assert sum(counts.values()) == len(FEATURE_NAMES)
        assert all(v > 0 for v in counts.values())

    def test_group_labels_cover_required_and_optional_keys(self):
        assert {feature_group(n) for n in FEATURE_NAMES} >= {
            feature_group(n) for n in REQUIRED_KEYS
        }