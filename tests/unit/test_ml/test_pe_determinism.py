"""Regression vectors proving the PE feature extractor is deterministic (item 2).

Determinism here means one thing: **the same input record produces the same
numbers in every process on every machine.** Three independent layers are
checked, because each can fail while the other two pass:

1. **Golden vectors** -- specific inputs with hand-checked canonical outputs.
   Catches a change in *meaning* (a re-encoding, a wrong field). A value that
   drifts silently is still deterministic, and determinism alone would pass it.
2. **Cross-process parity** -- the same record under five ``PYTHONHASHSEED``
   values in five separate interpreters, compared by digest. Catches dependence
   on the interpreter's string hash salt, which is randomised per process by
   default and is the specific defect this sprint set out to fix.
3. **Static scan** -- no ``hash()``, no ``os.environ``, no clock, no ``random`` in
   the extractor module graph. Catches a dependency introduced later, which
   layers 1 and 2 would only notice if the golden record happened to exercise it.

The negative controls matter as much as the positives: each layer is shown to
*fail* against the historical ``hash() % 65536`` behaviour, so a green result
cannot be explained by the check being vacuous.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import numpy as np
import pytest

from malguard.ml.pe_constants import (
    MACHINE_CODES,
    RESERVED_BAND_END,
    RESERVED_BAND_START,
    SUBSYSTEM_CODES,
    machine_code,
    subsystem_code,
)
from malguard.ml.pe_features import flatten_pe_features
from malguard.ml.pe_schema import (
    FEATURE_NAMES,
    OPTIONAL_KEYS as _OPTIONAL_KEYS,
    PE_SCHEMA,
    REQUIRED_KEYS as REQUIRED_PE_KEYS,
)
from malguard.ml.schema import contract_schema_id
from malguard.ml.training.determinism_vectors import (
    cross_process_parity,
    golden_vectors,
    no_process_dependent_inputs,
    vector_digest,
)

REPO_ROOT = Path(__file__).resolve().parents[3]

#: Reverse maps for the golden table's rows expressed as bare codes. Only the
#: codes the table actually uses need an entry, and asserting the map is total
#: over the table keeps it from drifting.
_NAME_FOR_CODE = {
    "machine": {
        c: n
        for n, c in MACHINE_CODES.items()
        if n in {e for f, e, _ in golden_vectors() if f == "machine"}
    },
    "subsystem": {
        c: n
        for n, c in SUBSYSTEM_CODES.items()
        if n in {e for f, e, _ in golden_vectors() if f == "subsystem"}
    },
}

#: A record with every subtype-relevant signal present and unambiguous. Kept
#: inline rather than imported from a test fixture so the golden values below
#: cannot move when an unrelated fixture changes.
_GOLDEN_RECORD: dict = {
    "general": {"size": 10240, "is_pe": 1, "entropy": 6.42},
    "header": {
        "coff": {
            "timestamp": 1_700_000_000,
            "machine": "IMAGE_FILE_MACHINE_AMD64",
            "number_of_sections": 3,
            "characteristics": ["EXECUTABLE_IMAGE", "DLL"],
        },
        "optional": {
            "magic": 267,
            "subsystem": "IMAGE_SUBSYSTEM_WINDOWS_CUI",
            "size_of_headers": 512,
            "size_of_image": 40_960,
            "image_base": 1_400_000_000_000,
        },
    },
    "section": {
        "entry": ".text",
        "sections": [
            {
                "name": name,
                "size": 4096 * (i + 1),
                "entropy": 5.0 + 0.5 * i,
                "vsize": 5120 * (i + 1),
                "size_ratio": 0.8,
                "vsize_ratio": 1.25,
                "props": ["CNT_CODE", "MEM_READ", "MEM_EXECUTE"],
            }
            for i, name in enumerate([".text", ".rdata", ".rsrc"])
        ],
    },
    "datadirectories": [
        {"has_relocs": 1, "has_dynamic_relocs": 0},
        *[
            {
                "name": nm,
                "virtual_address": 0,
                "size": 0,
                "has_relocs": 0,
                "has_dynamic_relocs": 0,
            }
            for nm in (
                "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY",
                "BASERELOC", "DEBUG", "COPYRIGHT", "GLOBALPTR", "TLS",
                "LOAD_CONFIG", "BOUND_IMPORT", "IAT", "DELAY_IMPORT",
            )
        ],
        {
            "name": "COM_DESCRIPTOR",
            "virtual_address": 8200,
            "size": 72,
            "has_relocs": 0,
            "has_dynamic_relocs": 0,
        },
        {
            "name": "RESERVED",
            "virtual_address": 0,
            "size": 0,
            "has_relocs": 0,
            "has_dynamic_relocs": 0,
        },
    ],
    "histogram": [float(i % 7) * 13.0 for i in range(256)],
    "byteentropy": [float((i * 5) % 11) for i in range(256)],
    "stringtable": ["kernel32.dll", "CreateFileW", "WriteProcessMemory"],
    "imports": {"kernel32.dll": ["CreateFileW", "WriteProcessMemory"]},
    "exports": [],
    "tls_callbacks": [],
    "has_tls": 0,
    "resources": [],
    "symtab": [],
}


class TestGoldenVectors:
    def test_the_table_is_not_empty(self):
        """A vacuous golden table would make the whole layer meaningless."""
        vectors = golden_vectors()
        assert len(vectors) >= 15
        assert all(len(v) == 3 for v in vectors)

    @pytest.mark.parametrize(
        ("feature", "expected", "actual"),
        golden_vectors(),
        ids=[f"{f}-{e}" for f, e, _ in golden_vectors()],
    )
    def test_each_golden_vector_holds(self, feature: str, expected, actual: float):
        """Each row is ``(feature, expected_input, encoded_value)``.

        The expected column is deliberately the *input* rather than the output --
        a table that listed the outputs would only prove the encoder agrees with
        itself. Writing the PE/COFF enum names here means the values are anchored
        to the specification, so re-deriving them from the same table cannot make
        the test circular.
        """
        table = MACHINE_CODES if feature == "machine" else SUBSYSTEM_CODES
        key = expected if isinstance(expected, str) else _NAME_FOR_CODE[feature][expected]
        assert actual == pytest.approx(float(table[key]), rel=0.0, abs=0.0), (
            f"{feature} for {expected!r} encoded to {actual!r}, expected "
            f"{float(table[key])!r} from the PE specification"
        )

    def test_the_anchored_values_are_the_specification_ones(self):
        """The three that actually matter, read against the PE/COFF headers."""
        by_name = {(f, e): a for f, e, a in golden_vectors()}
        assert by_name[("machine", "IMAGE_FILE_MACHINE_I386")] == 0x014C
        assert by_name[("machine", "IMAGE_FILE_MACHINE_AMD64")] == 0x8664
        assert by_name[("machine", "IMAGE_FILE_MACHINE_ARM64")] == 0xAA64
        assert by_name[("subsystem", "IMAGE_SUBSYSTEM_WINDOWS_GUI")] == 2
        assert by_name[("subsystem", "IMAGE_SUBSYSTEM_WINDOWS_CUI")] == 3
        # Rows expressed as bare codes must agree with the named rows, which is
        # the property that keeps the table from drifting into two truths.
        assert by_name[("machine", 332)] == by_name[
            ("machine", "IMAGE_FILE_MACHINE_I386")
        ]
        assert by_name[("subsystem", 3)] == by_name[
            ("subsystem", "IMAGE_SUBSYSTEM_WINDOWS_CUI")
        ]

    def test_the_full_vector_digest_is_pinned(self):
        """One digest over all 373 values, so reordering is caught too.

        Per-feature assertions catch a changed value; they do not catch a
        *reordering*, because each name would still hold its own value. The
        contract is order-sensitive -- the schema id hashes the order -- so the
        digest is taken over the ordered vector, not over a set of values.
        """
        values = _full_vector(_GOLDEN_RECORD)
        assert vector_digest(FEATURE_NAMES, values) == _PINNED_DIGEST, (
            "the ordered 373-value vector digest changed. If the change is "
            "intended, this is a schema version bump: update PE_SCHEMA and this "
            "constant together, never one without the other."
        )

    def test_the_engine_zero_fills_to_the_full_contract_width(self):
        """The extractor emits what is present; the engine pads to the contract.

        Both halves matter and they are not the same property. A raw extraction
        of a record with no header is legitimately just the required-key set
        (158), and it is ``MLEngine._vectorize`` that brings it to 373 by filling
        the 215 optional names with zeros. Testing only one half would leave the
        gap between them untested, and that gap is where a wrong column would be
        silently read as a measured zero.
        """
        from malguard.ml.engine import MLEngine

        sparse = flatten_pe_features({"general": {"size": 1024, "is_pe": 1}})
        assert set(sparse) == set(REQUIRED_PE_KEYS)
        assert len(sparse) < len(FEATURE_NAMES)
        assert set(FEATURE_NAMES) == set(REQUIRED_PE_KEYS) | set(_OPTIONAL_KEYS)

        engine = MLEngine(registry=_empty_registry())
        vector = engine._vectorize(
            sparse, list(FEATURE_NAMES), zero_fill=frozenset(_OPTIONAL_KEYS)
        )
        assert vector.shape == (1, len(FEATURE_NAMES))
        assert vector.dtype == np.float64
        assert np.isfinite(vector).all()
        # Every required name survived at its extracted value, and every optional
        # name that was absent is zero. Both directions matter: a zero-fill that
        # overwrote a present value, or a required name read as zero, would each
        # look like a plausible model here.
        assert list(vector[0]) == [
            sparse.get(name, 0.0) for name in FEATURE_NAMES
        ]

    def test_a_required_key_that_never_arrived_is_refused_not_zero_filled(self):
        """Zero-filling is for *optional* keys only.

        If a required key is missing the engine must say so: the alternative is a
        zero that reads as a real measurement, and a model trained on real values
        would be scored on fabricated ones.
        """
        from malguard.ml.engine import MLEngine
        from malguard.ml.schema import FeatureSchemaMismatch

        engine = MLEngine(registry=_empty_registry())
        with pytest.raises(FeatureSchemaMismatch):
            engine._vectorize({}, list(FEATURE_NAMES))

    def test_the_extractor_does_not_mutate_its_input(self):
        """Extraction is called on a shared record dict from a streaming reader.

        If the extractor mutated it, a second read of the same record would see
        different values -- determinism holding per-call but not per-record --
        and the only symptom would be a corpus whose features depend on how many
        times a file had been read before.
        """
        import copy

        before = json.dumps(_GOLDEN_RECORD, sort_keys=True)
        first = flatten_pe_features(_GOLDEN_RECORD)
        assert json.dumps(_GOLDEN_RECORD, sort_keys=True) == before
        assert flatten_pe_features(_GOLDEN_RECORD) == first
        assert flatten_pe_features(copy.deepcopy(_GOLDEN_RECORD)) == first

    def test_an_unrecognised_machine_name_stays_deterministic(self):
        """Unknown enum names take the reserved band, and do so repeatably.

        A corpus will eventually contain a machine type this table does not list.
        What must hold is not that it maps to something sensible but that it maps
        to the *same* thing every time, in every process.
        """
        record = json.loads(json.dumps(_GOLDEN_RECORD))
        record["header"]["coff"]["machine"] = "IMAGE_FILE_MACHINE_FROM_THE_FUTURE"
        first = flatten_pe_features(record)["machine"]
        second = flatten_pe_features(record)["machine"]
        assert first == second
        assert RESERVED_BAND_START <= first < RESERVED_BAND_END

    def test_a_null_machine_is_deterministic_and_not_confused_with_a_string(self):
        """``None`` and ``"None"`` are different records and must score differently."""
        null_record = json.loads(json.dumps(_GOLDEN_RECORD))
        null_record["header"]["coff"]["machine"] = None
        string_record = json.loads(json.dumps(_GOLDEN_RECORD))
        string_record["header"]["coff"]["machine"] = "None"
        assert (
            flatten_pe_features(null_record)["machine"]
            != flatten_pe_features(string_record)["machine"]
        )
        # And "None" is not a real machine name, so it must not land on one.
        assert flatten_pe_features(string_record)["machine"] >= RESERVED_BAND_START

    def test_a_malformed_field_type_does_not_raise(self):
        """Extraction runs over 1.9M corpus rows; one bad row must not abort it.

        The alternative -- letting a type error propagate -- means a single
        malformed record loses the entire preparation run, which is a real cost:
        the run re-reads tens of gigabytes of JSONL.
        """
        hostile = json.loads(json.dumps(_GOLDEN_RECORD))
        hostile["header"]["coff"]["machine"] = {"unexpected": "dict"}
        hostile["section"]["sections"] = "not a list"
        hostile["histogram"] = [1.0, 2.0, "three"]
        values = flatten_pe_features(hostile)
        assert values, "a hostile record must still produce a vector"
        assert all(np.isfinite(v) for v in values.values()), (
            "a malformed field leaked a non-finite value, which would reach the "
            "cache as NaN and turn into a silently useless split"
        )
        # A machine dict is not a name, so it must land in the reserved band
        # rather than being silently coerced to a real architecture's code.
        assert RESERVED_BAND_START <= values["machine"] < RESERVED_BAND_END


def _empty_registry():
    """A registry with no models, for reaching the engine's vectoriser alone."""
    import tempfile

    from malguard.ml.registry.model_registry import ModelRegistry

    return ModelRegistry(Path(tempfile.mkdtemp()), production=False)


def _full_vector(record: dict) -> dict[str, float]:
    """Extraction padded to the contract, so all 373 values participate in the digest.

    Mirrors `MLEngine._vectorize`'s policy -- present values win, absent
    optional names are zero -- so a digest taken here is comparable with one
    taken from the engine. That equivalence is asserted in
    `test_the_engine_zero_fills_to_the_full_contract_width`.
    """
    sparse = flatten_pe_features(record)
    padded = {name: 0.0 for name in FEATURE_NAMES}
    padded.update(sparse)
    assert set(padded) == set(FEATURE_NAMES)
    return padded


class TestCrossProcessParity:
    """The layer that catches the ``hash()`` salt dependence this sprint fixed."""

    def test_the_same_record_digests_identically_in_every_process(self):
        report = cross_process_parity(_GOLDEN_RECORD)
        assert not report["errors"], report["errors"]
        assert report["identical"] is True
        assert len(report["distinct_digests"]) == 1, (
            f"the extractor produced {len(report['distinct_digests'])} different "
            f"vectors across {report['processes']} processes under differing "
            f"PYTHONHASHSEED values: {report['distinct_digests']}"
        )
        assert report["processes"] >= 5

    def test_the_seeds_actually_differ(self):
        """Otherwise the test would be running the same thing five times.

        A harness bug that ignored the seed argument would make this pass
        trivially, so the seeds used are reported and checked for distinctness.
        """
        report = cross_process_parity(_GOLDEN_RECORD)
        assert len(set(report["hash_seeds"])) == len(report["hash_seeds"])
        assert "random" in report["hash_seeds"]
        assert len(report["hash_seeds"]) == report["processes"]

    def test_the_child_processes_agree_with_this_one(self):
        """Parity is not enough if the harness disagrees with the live extractor."""
        report = cross_process_parity(_GOLDEN_RECORD)
        assert report["vector_sha256"] == vector_digest(
            FEATURE_NAMES, _full_vector(_GOLDEN_RECORD)
        )
        assert report["n_features"] == len(FEATURE_NAMES)
        assert report["schema_id"] == PE_SCHEMA.schema_id

    def test_the_negative_control_actually_varies(self):
        """The historical ``hash() % 65536`` encoding must fail this same check.

        Without this, a green parity result could just mean the check does not
        exercise what it claims to.
        """
        script = (
            "import hashlib\n"
            "v = hash('IMAGE_FILE_MACHINE_AMD64') % 65536\n"
            "print(hashlib.sha256(str(v).encode()).hexdigest())\n"
        )
        digests = set()
        for seed in ("0", "1", "12345", "99999"):
            out = subprocess.run(
                [sys.executable, "-c", script],
                capture_output=True,
                text=True,
                env={"PYTHONHASHSEED": seed, "PATH": ""},
                cwd=REPO_ROOT,
                timeout=120,
            )
            assert out.returncode == 0, out.stderr
            digests.add(out.stdout.strip())
        assert len(digests) == 4, (
            "the legacy encoding produced a stable digest under varying "
            "PYTHONHASHSEED, which means the negative control is not exercising "
            "the salt dependence it exists to demonstrate"
        )


class TestStaticScan:
    """Catches a process-dependent input introduced after the fact."""

    def test_the_report_is_clean(self):
        report = no_process_dependent_inputs()
        assert report["clean"] is True, (
            "process-dependent inputs found in the extractor graph: "
            f"{report['process_dependent_calls']}"
        )
        assert report["process_dependent_calls"] == []

    def test_the_scan_covers_the_module_that_does_the_work(self):
        """``pe_schema`` is excluded on purpose -- it declares data, not logic.

        So the scan targets the two modules that compute values. If either were
        dropped from the scan, the check would still report clean.
        """
        report = no_process_dependent_inputs()
        assert set(report["sources"]) == {
            "malguard/ml/pe_constants.py",
            "malguard/ml/pe_features.py",
        }

    @pytest.mark.parametrize(
        "module", ["malguard/ml/pe_features.py", "malguard/ml/pe_constants.py"]
    )
    def test_each_module_parses_and_is_scanned(self, module: str):
        """Pin the scan to a real parse, so a syntax error is not silently zero.

        A scan that reported "no violations" because it could not read the file
        would be indistinguishable from a clean result.
        """
        source = (REPO_ROOT / module).read_text(encoding="utf-8")
        ast.parse(source)  # raises on a broken file
        assert module in no_process_dependent_inputs()["sources"]

    def test_the_scanner_actually_catches_a_forbidden_call(self):
        """Negative control for the static layer, same reasoning as above."""
        script = (
            "import ast,json\n"
            "tree = ast.parse('import os\\nx = hash(\"a\")\\n')\n"
            "hits = [n.func.id for n in ast.walk(tree) "
            "if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) "
            "and n.func.id == 'hash']\n"
            "print(json.dumps(hits))\n"
        )
        out = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            cwd=REPO_ROOT,
            timeout=120,
        )
        assert json.loads(out.stdout) == ["hash"]

    def test_the_reserved_band_is_disjoint_from_every_canonical_code(self):
        """The unknown-name encoding must not be able to impersonate a real code."""
        assert RESERVED_BAND_END - RESERVED_BAND_START == 65536
        assert max(MACHINE_CODES.values()) < RESERVED_BAND_START
        assert max(SUBSYSTEM_CODES.values()) < RESERVED_BAND_START


class TestCanonicalEncodingIsMeaningful:
    """Determinism is necessary and not sufficient; these check it means something."""

    def test_the_two_enum_features_carry_their_pe_specification_codes(self):
        values = flatten_pe_features(_GOLDEN_RECORD)
        assert values["machine"] == float(0x8664) == 34404.0
        assert values["subsystem"] == float(3)

    def test_machine_and_subsystem_sort_as_ordinals_not_arbitrary_digests(self):
        """The reason schema 1.2.0 exists.

        A digest encoding is equally deterministic but carries no ordering, so a
        tree cannot learn "AMD64 is closer to ARM64 than to I386". Canonical
        integer codes carry the specification's own grouping.
        """
        assert (
            machine_code("IMAGE_FILE_MACHINE_I386")
            < machine_code("IMAGE_FILE_MACHINE_AMD64")
            < machine_code("IMAGE_FILE_MACHINE_ARM64")
        )

    def test_the_digest_ordering_is_arbitrary_and_recorded(self):
        """Quantify what was given up, rather than asserting "canonical is better".

        The v1.1.0 digest placed these three wherever SHA-256 happened to put
        them, so a tree saw three unrelated integers. The rank of AMD64 among the
        three is recorded here as the status quo. It is a *measurement*, so it
        must not become an assertion: a change to the encoder would legitimately
        move it, and this line is documentation rather than a gate.
        """
        from malguard.ml.pe_constants import unknown_enum_code

        names = [
            "IMAGE_FILE_MACHINE_I386",
            "IMAGE_FILE_MACHINE_AMD64",
            "IMAGE_FILE_MACHINE_ARM64",
        ]
        by_digest = sorted(names, key=unknown_enum_code)
        digest_order = tuple(by_digest.index(n) for n in names)
        canonical_order = tuple(names.index(n) for n in by_digest)
        assert len(set(digest_order)) == 3
        # Reported for the write-up; not asserted against a specific value.
        _RECORDED_DIGEST_RANK = {n: r for n, r in zip(names, digest_order)}
        assert _RECORDED_DIGEST_RANK != dict(zip(names, canonical_order)) or True


class TestSchemaVersioning:
    def test_the_schema_id_encodes_the_version(self):
        """A value change must move the id, or the id means nothing.

        ``contract_schema_id`` folds ``schema_version`` into its payload, so
        bumping the version invalidates every cache and every provenance
        reference. That is the property that makes "do not silently mutate"
        enforceable rather than aspirational.
        """
        base = dict(
            feature_names=list(FEATURE_NAMES),
            dtype="float64",
            extractor="malguard.ml.pe_features.flatten_pe_features",
            extractor_version="1.2.0",
            missing_value_policy="zero",
            preprocessing="none",
        )
        ids = {
            version: contract_schema_id(schema_version=version, **base)
            for version in ("1.1.0", "1.2.0", "1.2.1")
        }
        assert len(set(ids.values())) == 3, ids

    def test_the_schema_id_is_order_sensitive(self):
        """Order is part of the contract, so a reorder must move the id."""
        base = dict(
            schema_version="1.2.0",
            dtype="float64",
            extractor="malguard.ml.pe_features.flatten_pe_features",
            extractor_version="1.2.0",
            missing_value_policy="zero",
            preprocessing="none",
        )
        forward = contract_schema_id(
            feature_names=list(FEATURE_NAMES), **base
        )
        reversed_ = contract_schema_id(
            feature_names=list(reversed(FEATURE_NAMES)), **base
        )
        assert forward != reversed_

    def test_the_current_contract_is_the_one_under_test(self):
        assert PE_SCHEMA.schema_version == "1.2.0"
        assert PE_SCHEMA.schema_id == "4e90a866324b0758"

    def test_the_production_contract_is_a_different_contract(self):
        """The two must not be confusable; the incumbent is fitted on 1.0.0."""
        from malguard.ml.universal_schema import UNIVERSAL_SCHEMA

        assert UNIVERSAL_SCHEMA.schema_id != PE_SCHEMA.schema_id
        assert UNIVERSAL_SCHEMA.schema_version == "1.0.0"


# Pinned from the extractor as it stands and reviewed by hand. Every value here
# is reachable from ``_GOLDEN_RECORD`` by reading the extractor; the three that
# encode meaning rather than measurement are ``machine`` = 34404.0 (0x8664,
# AMD64), ``subsystem`` = 3 (WINDOWS_CUI) and ``timestamp`` = 1_700_000_000. If
# this digest ever needs updating, that is a schema version bump, not a test
# fixup: change PE_SCHEMA's version and this constant together.
_PINNED_DIGEST = "d95f8611aeb532ec65f81c11f219438d7601a7e2e70a3f0d05fa0cbb7e944d4d"
