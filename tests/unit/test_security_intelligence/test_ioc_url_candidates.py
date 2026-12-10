"""URL candidate quality: bounded, validated, classified, offset-exact.

The reported MSI Afterburner analysis produced 28 URL findings, including
XAML namespace identifiers joined to adjacent binary strings
(``…/xaml\\x04\\x00…clr-namespace:…``). A candidate must stop at the first
byte that cannot belong to a URL, be syntactically valid, and never turn an
identifier registry into a network indicator.
"""

from __future__ import annotations

from malguard.security_intelligence.ioc import ExtractionSource, IOCExtractor
from malguard.security_intelligence.ioc.models import IndicatorType

SOURCE = ExtractionSource(analyzer="test")


def _urls(text: str) -> list[str]:
    iocs = IOCExtractor().extract_from_text(text, SOURCE)
    return [i.original_value for i in iocs if i.indicator_type == IndicatorType.URL]


def test_binary_run_after_a_namespace_is_not_part_of_the_candidate() -> None:
    blob = (
        "http://schemas.microsoft.com/winfx/2006/xaml\x04\x00\x01\x00"
        "clr-namespace:System;assembly=mscorlib"
    )

    assert _urls(blob) == []


def test_xaml_namespace_identifier_is_not_a_network_indicator() -> None:
    assert _urls("http://schemas.microsoft.com/winfx/2006/xaml/presentation") == []


def test_xml_schema_registries_are_identifiers() -> None:
    assert _urls("http://schemas.openxmlformats.org/wordprocessingml/2006/main") == []
    assert _urls("http://schemas.xmlsoap.org/soap/envelope/") == []


def test_an_ordinary_vendor_reference_is_retained() -> None:
    urls = _urls(
        "See https://www.msi.com/page/privacy-policy and "
        "https://www.nortonlifelock.com/tw/zh/privacy/privacy-notices"
    )
    assert urls == [
        "https://www.msi.com/page/privacy-policy",
        "https://www.nortonlifelock.com/tw/zh/privacy/privacy-notices",
    ]


def test_a_url_ending_in_a_slash_is_retained() -> None:
    assert _urls("home https://www.msi.com/ now") == ["https://www.msi.com/"]


def test_invalid_host_is_rejected() -> None:
    assert _urls("http://-not-a-host-/payload") == []


def test_control_character_terminates_the_candidate() -> None:
    # The trailing resource data is not part of the URL; the valid URL stays.
    assert _urls("https://www.msi.com\x01\x02 more") == ["https://www.msi.com"]


def test_email_and_bare_identifiers_are_not_urls() -> None:
    assert _urls("clr-namespace:System;assembly=mscorlib") == []
    assert _urls("mailto:someone@example.com") == []


def test_byte_offsets_are_exact_for_binary_prefixed_content() -> None:
    extractor = IOCExtractor()
    data = b"\xff\xfe\x00http://example.com/beacon"
    iocs = extractor.extract_from_bytes(data, SOURCE)

    urls = [i for i in iocs if i.indicator_type == IndicatorType.URL]
    assert len(urls) == 1
    assert urls[0].file_offset == 3


def test_lookalike_microsoft_domain_is_not_a_schema_exclusion() -> None:
    # ``evil-microsoft.com`` ends with the vendor label but is a different
    # domain; it must remain an extracted indicator.
    url = "http://evil-microsoft.com/winfx/2006/xaml"
    assert _urls(url) == [url]


def test_repeated_urls_are_deduplicated_by_normalized_value() -> None:
    text = "http://example.com/a then http://example.com/a again"
    assert _urls(text) == ["http://example.com/a"]


def test_legal_and_privacy_links_are_classified_as_references() -> None:
    iocs = IOCExtractor().extract_from_text(
        "https://www.msi.com/page/privacy-policy", SOURCE
    )
    urls = [i for i in iocs if i.indicator_type == IndicatorType.URL]

    assert urls[0].tags == ["reference"]


def test_a_potential_network_endpoint_keeps_the_network_tag() -> None:
    iocs = IOCExtractor().extract_from_text(
        "http://example.com/callback", SOURCE
    )
    urls = [i for i in iocs if i.indicator_type == IndicatorType.URL]

    assert "network" in urls[0].tags