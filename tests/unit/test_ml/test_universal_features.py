from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import numpy as np

from malguard.ml.universal_features import (
    extract_universal_features,
    flatten_features,
    required_feature_keys,
    safe_float,
    stable_string_key,
)
from tests.conftest import requires_models  # noqa: E402

#: This module asserts properties of the shipped deployment, not of the
#: source. The guard skips it where those artefacts are absent -- a clean
#: checkout and every CI runner -- and asserts normally where they exist.
pytestmark = requires_models

REPO_ROOT = Path(__file__).resolve().parents[3]
MODEL_METADATA = REPO_ROOT / "models" / "xgboost_v1.0.json"

#: The only two features whose value comes from a non-numeric string, and so
#: are the only ones that cannot reproduce the salted ``hash()`` training used.
STRING_DERIVED_FEATURES = frozenset({"machine", "subsystem"})


def test_frozen_thrember_signify_legacy_name_is_compatible() -> None:
    import signify.authenticode as authenticode
    from signify.authenticode.signed_file import SignedPEFile

    original = getattr(authenticode, "SignedPEFile", None)
    try:
        if hasattr(authenticode, "SignedPEFile"):
            delattr(authenticode, "SignedPEFile")

        from malguard.ml.universal_features import (
            _ensure_thrember_signify_compatibility,
        )

        _ensure_thrember_signify_compatibility()

        assert authenticode.SignedPEFile is SignedPEFile
    finally:
        if original is None:
            if hasattr(authenticode, "SignedPEFile"):
                delattr(authenticode, "SignedPEFile")
        else:
            setattr(authenticode, "SignedPEFile", original)

def _raw_corpus() -> list[dict]:
    return [
        {},
        {"general": {"size": 1024, "entropy": 6.5, "is_pe": 1, "start_bytes": [77, 90]}},
        {"histogram": list(range(64)), "byteentropy": list(range(0, 640, 10))},
        {"histogram": [], "byteentropy": []},
        {"histogram": "not-a-list"},
        {
            "strings": {
                "numstrings": 12,
                "avlength": 4.5,
                "printables": 99,
                "entropy": 5.0,
                "printabledist": list(range(10)),
                "string_counts": {"http://": 2, "password": 1, "unlisted": 7},
            }
        },
        {"strings": {}},
        {
            "datadirectories": [
                {"size": i, "virtual_address": i * 16} for i in range(20)
            ]
        },
        {"datadirectories": []},
        {
            "header": {
                "coff": {"machine": "IMAGE_FILE_MACHINE_AMD64", "number_of_sections": 3},
                "optional": {
                    "magic": 523,
                    "subsystem": "IMAGE_SUBSYSTEM_WINDOWS_GUI",
                    "dll_characteristics": ["NX_COMPAT", "DYNAMIC_BASE"],
                    "image_base": 140737488355328,
                    "section_alignment": 4096,
                    "file_alignment": 512,
                    "checksum": 1234,
                },
            }
        },
        {"header": {}},
        {
            "section": {
                "sections": [
                    {"size": 100, "entropy": 4.2, "virtual_size": 200} for _ in range(7)
                ],
                "overlay": {"size": 55},
            }
        },
        {"section": {}},
        {"imports": {"a.dll": ["f1", "f2"], "b.dll": ["f3"]}},
        {"exports": ["e1", "e2", "e3"]},
        {"authenticode": {"num_certs": 2, "self_signed": 0, "parse_error": 0}},
        {"richheader": [{"id": 1}], "pefilewarnings": ["w1", "w2"]},
    ]


class TestTrainingParity:
    def test_flatten_features_matches_the_training_script(
        self, training_pipeline
    ) -> None:
        """The shipped extractor must be the extractor the models were fitted on."""
        _, training_flatten = training_pipeline
        for raw in _raw_corpus():
            reference = training_flatten(raw)
            ours = flatten_features(raw)
            assert set(reference) == set(ours), sorted(set(reference) ^ set(ours))
            differing = {
                key for key in reference if float(reference[key]) != float(ours[key])
            }
            assert differing <= STRING_DERIVED_FEATURES, sorted(differing)

    def test_safe_float_matches_training_for_numeric_and_list_inputs(
        self, training_pipeline
    ) -> None:
        training_safe_float, _ = training_pipeline
        for value in (0, 7, -3, 2.5, True, False, [], [1, 2], "1.25", None, {}):
            assert safe_float(value) == training_safe_float(value)
        assert np.isnan(safe_float(float("nan")))

    def test_string_fallback_is_stable_where_training_used_a_salted_hash(self) -> None:
        assert stable_string_key("IMAGE_FILE_MACHINE_AMD64") == stable_string_key(
            "IMAGE_FILE_MACHINE_AMD64"
        )
        assert 0.0 <= stable_string_key("anything") < 65536.0


class TestDeterminism:
    def _run(self, code: str, hash_seed: str) -> str:
        env = dict(os.environ)
        env["PYTHONHASHSEED"] = hash_seed
        completed = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return completed.stdout.strip()

    def test_training_string_hash_changed_between_processes(self) -> None:
        """Why the deterministic fallback exists: ``hash()`` is per-process."""
        code = "print(hash('IMAGE_FILE_MACHINE_AMD64') % 65536)"
        assert self._run(code, "1") != self._run(code, "987654321")

    def test_stable_string_key_is_identical_across_processes(self) -> None:
        code = (
            "import sys; sys.path.insert(0, '.')\n"
            "from malguard.ml.universal_features import stable_string_key\n"
            "print(stable_string_key('IMAGE_FILE_MACHINE_AMD64'))\n"
            "print(stable_string_key('IMAGE_SUBSYSTEM_WINDOWS_CUI'))\n"
        )
        assert self._run(code, "1") == self._run(code, "987654321")


class TestContractKeys:
    def test_required_keys_are_the_training_defaults(self, training_pipeline) -> None:
        _, training_flatten = training_pipeline
        assert required_feature_keys() == frozenset(training_flatten({}).keys())

    def test_required_keys_are_a_subset_of_the_model_schema(self) -> None:
        names = json.loads(MODEL_METADATA.read_text(encoding="utf-8"))["feature_names"]
        assert required_feature_keys() <= set(names)


class TestExtraction:
    def test_realistic_pe_yields_every_required_key(self, realistic_pe_bytes: bytes) -> None:
        features = extract_universal_features(realistic_pe_bytes)
        assert not (required_feature_keys() - set(features))
        assert features["is_pe"] == 1.0

    def test_non_pe_bytes_still_yield_every_required_key(self) -> None:
        features = extract_universal_features(b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n")
        assert not (required_feature_keys() - set(features))
        assert features["is_pe"] == 0.0

    def test_unreadable_input_produces_no_features(self) -> None:
        """No features means the schema guard rejects; nothing is invented."""
        assert extract_universal_features(b"") == {}

    def test_extraction_is_deterministic(self, realistic_pe_bytes: bytes) -> None:
        first = extract_universal_features(realistic_pe_bytes)
        second = extract_universal_features(realistic_pe_bytes)
        assert first == second
