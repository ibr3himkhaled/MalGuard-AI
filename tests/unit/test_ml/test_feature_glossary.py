"""Feature definitions and contract metadata for the explanation explorer.

A displayed value is only auditable when the reader can see what it measures.
Every feature in the legacy PowerPoint contract has a recorded definition; an
unknown schema has no metadata and must be reported as absent.
"""

from __future__ import annotations

from malguard.ml.engine import registered_schema_metadata
from malguard.ml.feature_glossary import definitions_for
from malguard.ml.powerpoint_schema import PPT_SCHEMA, PPTX_SCHEMA


def test_every_powerpoint_feature_has_a_definition() -> None:
    definitions = definitions_for(PPT_SCHEMA.feature_names)

    assert set(definitions) == set(PPT_SCHEMA.feature_names)
    assert all(text.strip() for text in definitions.values())
    assert "entropy" in definitions["ppt_entropy_mean"].lower()


def test_definition_lookup_never_invents_unknown_features() -> None:
    definitions = definitions_for(["ppt_stream_count", "not_a_real_feature"])

    assert set(definitions) == {"ppt_stream_count"}


def test_registered_metadata_names_the_extractor() -> None:
    metadata = registered_schema_metadata(PPT_SCHEMA.schema_id)

    assert metadata is not None
    assert metadata["schema_id"] == PPT_SCHEMA.schema_id
    assert metadata["extractor"] == PPT_SCHEMA.extractor
    assert metadata["extractor_version"] == PPT_SCHEMA.extractor_version
    assert metadata["feature_count"] == len(PPT_SCHEMA.feature_names)
    assert metadata["label"] == PPT_SCHEMA.label


def test_unknown_schema_has_no_metadata() -> None:
    assert registered_schema_metadata("0000000000000000") is None
    assert registered_schema_metadata(None) is None
    # PPTX is registered, so its id resolves even though no definition is
    # recorded for its feature names yet.
    assert registered_schema_metadata(PPTX_SCHEMA.schema_id) is not None
    assert definitions_for(PPTX_SCHEMA.feature_names) == {}
