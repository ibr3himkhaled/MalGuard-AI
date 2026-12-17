"""IOC evidence keeps the observed bytes and separates weak context.

The reference extraction published certificate CRL URLs with a trailing DER
byte (``…RootR46.crl0``) and lost the original trailing ``#`` in the evidence
reference because the normalized value replaced it. A schema identifier was
reported as a network IOC, and every extracted URL looked equally confirmed.

Certificate-infrastructure classification now requires source provenance. A
host prefix or a file suffix is only a weak hint: an arbitrary ``.crl`` URL on
an unrelated host stays an ordinary network indicator, and an attacker host
beginning with ``crl.`` receives no confirmed-infrastructure tag.
"""

from __future__ import annotations

from malguard.security_intelligence.evidence import EvidenceCollector, EvidenceStore
from malguard.security_intelligence.ioc import IOC, ExtractionSource, IOCExtractor
from malguard.security_intelligence.ioc.extractor import (
    _is_schema_identifier_url,
    _pe_certificate_range,
    _url_tags,
)
from malguard.security_intelligence.pipeline import SecurityIntelligenceService

SOURCE = ExtractionSource(analyzer="test")

CONFIRMED = "certificate_infrastructure"
POTENTIAL = "potential_certificate_infrastructure"


def _tags(value: str, provenance: str | None = None) -> list[str]:
    return _url_tags(value, provenance=provenance)


def _url_ioc(value: str, *, provenance: str | None = None) -> IOC | None:
    iocs = IOCExtractor().extract_from_text(
        value, SOURCE, source_region=provenance
    )
    return next((i for i in iocs if i.indicator_type == "url"), None)


def _pe_with_certificate(url: str, *, outside_url: str | None = None) -> bytes:
    """A minimal PE32 header with a SECURITY directory entry and one URL."""
    payload = url.encode("ascii") + b"\x00"
    cert_offset = 0x200
    data = bytearray(cert_offset + len(payload) + 16)
    data[0:2] = b"MZ"
    pe_offset = 0x80
    data[0x3C:0x40] = pe_offset.to_bytes(4, "little")
    data[pe_offset:pe_offset + 4] = b"PE\x00\x00"
    optional = pe_offset + 24
    data[optional:optional + 2] = (0x10B).to_bytes(2, "little")
    directories = optional + 96
    security = directories + 4 * 8  # SECURITY is data-directory index 4
    data[security:security + 4] = cert_offset.to_bytes(4, "little")
    data[security + 4:security + 8] = len(payload).to_bytes(4, "little")
    data[cert_offset:cert_offset + len(payload)] = payload
    if outside_url is not None:
        raw = outside_url.encode("ascii")
        data[0x50:0x50 + len(raw)] = raw
    return bytes(data)


def test_microsoft_settings_schema_is_not_a_network_indicator() -> None:
    value = "http://schemas.microsoft.com/SMI/2016/WindowsSettings"
    assert _is_schema_identifier_url(value) is True
    iocs = IOCExtractor().extract_from_text(value, SOURCE)
    assert not [i for i in iocs if i.indicator_type == "url"]


def test_sectigo_endpoint_is_confirmed_only_with_certificate_provenance() -> None:
    value = "http://crl.sectigo.com/SectigoPublicCodeSigningRootR46.crl"
    assert CONFIRMED in _tags(value, "certificate_table")
    assert "informational" in _tags(value, "certificate_table")


def test_usertrust_endpoint_is_confirmed_only_with_certificate_provenance() -> None:
    value = "http://crl.usertrust.com/USERTrustRSACertificationAuthority.crl"
    assert CONFIRMED in _tags(value, "certificate_table")


def test_attacker_host_with_a_certificate_prefix_is_not_confirmed() -> None:
    for value in (
        "https://crl.attacker.example/download",
        "https://ocsp.attacker.example/status",
    ):
        tags = _tags(value)
        assert CONFIRMED not in tags
        assert "network" in tags
        assert tags.count(POTENTIAL) <= 1


def test_arbitrary_crl_path_is_an_ordinary_network_indicator() -> None:
    tags = _tags("https://attacker.example/payload.crl")
    assert CONFIRMED not in tags
    assert "network" in tags


def test_arbitrary_cer_and_der_paths_stay_network_indicators() -> None:
    for value in (
        "https://unrelated.example/file.cer",
        "https://unrelated.example/file.der",
    ):
        tags = _tags(value)
        assert CONFIRMED not in tags
        assert "network" in tags


def test_generic_url_without_certificate_metadata_is_network() -> None:
    assert _tags("https://example.test/landing") == ["network"]


def test_certificate_url_in_ordinary_strings_is_only_potential() -> None:
    value = "http://crl.sectigo.com/SectigoPublicCodeSigningRootR46.crl"
    ioc = _url_ioc(value)
    assert ioc is not None
    assert CONFIRMED not in ioc.tags
    assert POTENTIAL in ioc.tags
    assert "informational" in ioc.tags


def test_same_certificate_url_with_verified_provenance_is_confirmed() -> None:
    value = "http://crl.sectigo.com/SectigoPublicCodeSigningRootR46.crl"
    ioc = _url_ioc(value, provenance="certificate_table")
    assert ioc is not None
    assert CONFIRMED in ioc.tags
    assert "informational" in ioc.tags


def test_pe_security_directory_marks_an_in_range_url_as_confirmed() -> None:
    value = "http://crl.sectigo.com/SectigoPublicCodeSigningRootR46.crl"
    data = _pe_with_certificate(
        value, outside_url="https://attacker.example/payload.crl"
    )
    assert _pe_certificate_range(data) is not None
    iocs = IOCExtractor().extract_from_bytes(data, SOURCE)
    by_value = {
        i.original_value: i for i in iocs if i.indicator_type == "url"
    }
    assert CONFIRMED in by_value[value].tags
    outside = by_value["https://attacker.example/payload.crl"]
    assert CONFIRMED not in outside.tags
    assert outside.tags == ["network"]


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
    distinct = dict(
        duplicate,
        original_value="http://example.test/b",
        normalized_value="http://example.test/b",
    )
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


def test_same_normalized_indicator_from_different_origins_stays_separate() -> None:
    store = EvidenceStore(analysis_id="a1")
    collector = EvidenceCollector(analysis_id="a1")
    original = dict(
        indicator_type="url",
        original_value="http://example.test/a",
        normalized_value="http://example.test/a",
    )
    SecurityIntelligenceService._add_ioc_evidence(
        store,
        collector,
        "a1",
        "b" * 64,
        [
            IOC(**original, content_origin="original"),
            IOC(**original, content_origin="decoded"),
        ],
    )
    assert len(store.all()) == 2
    assert {
        e.raw_evidence_reference.split(":")[1] for e in store.all()
    } == {"original", "decoded"}
