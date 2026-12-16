"""IOC evidence keeps the observed bytes and separates weak context.

The reference extraction published certificate CRL URLs with a trailing DER
byte (``…RootR46.crl0``) and lost the original trailing ``#`` in the evidence
reference because the normalized value replaced it. A schema identifier was
reported as a network IOC, and every extracted URL looked equally confirmed.
"""

from __future__ import annotations

from malguard.security_intelligence.evidence import EvidenceCollector, EvidenceStore
from malguard.security_intelligence.ioc import IOC, ExtractionSource, IOCExtractor
from malguard.security_intelligence.ioc.extractor import (
    _is_schema_identifier_url,
    _url_tags,
)
from malguard.security_intelligence.pipeline import SecurityIntelligenceService

SOURCE = ExtractionSource(analyzer="test")


def test_microsoft_settings_schema_is_not_a_network_indicator() -> None:
    value = "http://schemas.microsoft.com/SMI/2016/WindowsSettings"
    assert _is_schema_identifier_url(value) is True
    iocs = IOCExtractor().extract_from_text(value, SOURCE)
    assert not [i for i in iocs if i.indicator_type == "url"]


def test_certificate_infrastructure_is_classified_as_informational() -> None:
    tags = _url_tags("http://crl.sectigo.com/SectigoPublicCodeSigningRootR46.crl")
    assert "certificate_infrastructure" in tags
    assert "informational" in tags


def test_evidence_reference_keeps_the_original_value_not_the_normalized_one() -> None:
    store = EvidenceStore(analysis_id="a1")
    collector = EvidenceCollector(analysis_id="a1")
    original = "http://crt.sectigo.com/RootR46.p7c0#"
    ioc = IOC(
        indicator_type="url",
        original_value=original,
        normalized_value="http://crt.sectigo.com/RootR46.p7c0",
        file_offset=2544332,
    )
    SecurityIntelligenceService._add_ioc_evidence(
        store, collector, "a1", "b" * 64, [ioc]
    )
    evidence = store.all()[0]
    assert evidence.indicator_value == original
    assert evidence.raw_evidence_reference.endswith(original)
    assert "informational" in evidence.tags
    assert "ioc" in evidence.tags


def test_only_really_equivalent_indicators_are_deduplicated() -> None:
    store = EvidenceStore(analysis_id="a1")
    collector = EvidenceCollector(analysis_id="a1")
    duplicate = dict(
        indicator_type="url",
        original_value="http://example.test/a",
        normalized_value="http://example.test/a",
        file_offset=10,
    )
    other_offset = dict(duplicate, file_offset=99)
    distinct = dict(duplicate, original_value="http://example.test/b",
                    normalized_value="http://example.test/b")
    SecurityIntelligenceService._add_ioc_evidence(
        store,
        collector,
        "a1",
        "b" * 64,
        [IOC(**duplicate), IOC(**duplicate), IOC(**other_offset), IOC(**distinct)],
    )
    # One row per equivalent indicator; a different URL stays separate.
    assert [e.indicator_value for e in store.all()] == [
        "http://example.test/a",
        "http://example.test/b",
    ]
