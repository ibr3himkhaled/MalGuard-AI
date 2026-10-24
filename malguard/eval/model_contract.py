"""Authoritative production classifier input contract (M33).

Derived from ``malguard/ml/universal_features.py`` (training/inference mirror)
and ``train_universal.py`` (training source). Not inferred from filenames or
isolated sub-extractor lists.

Critical finding: `FastStringExtractor.raw_features` (77 patterns) is ONLY
the `StringExtractor` subcomponent of the `thrember` feature assembly.
The full classifier input is the flattened numeric vector produced by
`flatten_features()`` over `thrember.PEFeatureExtractor` outputs.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

CONTRACT_VERSION = "thrember-0.1.0-flat-v1"
MODEL_IDENTITY = "thrember.PEFeatureExtractor -> universal_flatten -> XGB/LGB/RF"
FEATURE_EXTRACTOR = "thrember.PEFeatureExtractor"


def contract_digest() -> str:
    payload = json.dumps({
        "contract_version": CONTRACT_VERSION,
        "model_identity": MODEL_IDENTITY,
        "feature_extractor": FEATURE_EXTRACTOR,
        "feature_dtype": "float64",
        "complete_input_components": [
            "general",
            "histogram",
            "byteentropy",
            "strings",
            "sections",
        ],
        "string_component_subname": "StringExtractor (fast 77-pattern batch)",
        "full_input_is_flattened_vector": True,
        "flatten_source": "malguard/ml/universal_features.py:flatten_features",
        "training_mirror_source": "train_universal.py:flatten_features",
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class ModelInputContract:
    contract_version: str
    model_identity: str
    feature_extractor: str
    feature_dtype: str
    complete_input_components: list[str]
    string_subcomponent: str
    full_input_is_flattened: bool
    flatten_source: str
    digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "model_identity": self.model_identity,
            "feature_extractor": self.feature_extractor,
            "feature_dtype": self.feature_dtype,
            "complete_input_components": self.complete_input_components,
            "string_subcomponent": self.string_subcomponent,
            "full_input_is_flattened": self.full_input_is_flattened,
            "flatten_source": self.flatten_source,
            "digest": self.digest,
        }


CURRENT_CONTRACT = ModelInputContract(
    contract_version=CONTRACT_VERSION,
    model_identity=MODEL_IDENTITY,
    feature_extractor=FEATURE_EXTRACTOR,
    feature_dtype="float64",
    complete_input_components=[
        "general", "histogram", "byteentropy", "strings", "sections",
    ],
    string_subcomponent="StringExtractor (fast 77-pattern batch, M28)",
    full_input_is_flattened=True,
    flatten_source="malguard/ml/universal_features.py:flatten_features",
    digest=contract_digest(),
)
