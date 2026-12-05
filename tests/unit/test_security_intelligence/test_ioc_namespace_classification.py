"""An XML namespace is an identifier, not a network indicator.

``http://schemas.microsoft.com/SMI/2005/WindowsSettings`` is a schema constant
embedded in ordinary Office/PowerShell content. It is a well-formed URL and
passes URL validation, but extracting it as an IOC invents network intent and
adds threat evidence for a non-behaviour. The exclude list is exact so the
same host on any other path is still extracted.
"""

from __future__ import annotations

from malguard.security_intelligence.ioc import ExtractionSource, IOCExtractor
from malguard.security_intelligence.ioc.models import (
    IOC,
    IndicatorType,
    ValidationStatus,
)
from malguard.security_intelligence.ioc.validator import IOCValidator

NAMESPACE = "http://schemas.microsoft.com/SMI/2005/WindowsSettings"


def _extract(text: str) -> list[IOC]:
    return IOCExtractor().extract_from_text(text, ExtractionSource(analyzer="test"))


def test_namespace_url_is_not_reported_as_an_ioc() -> None:
    iocs = _extract(f'<w:settings xmlns:w="{NAMESPACE}"/>')
    assert [i for i in iocs if i.indicator_type == IndicatorType.URL] == []
    # The domain inside the URL must not leak through the domain scan either.
    assert [i for i in iocs if i.indicator_type == IndicatorType.DOMAIN] == []


def test_namespace_match_ignores_case_and_surrounding_whitespace() -> None:
    bare = NAMESPACE.upper()
    spaced = f"  {NAMESPACE}  \n"
    for text in (bare, spaced):
        iocs = _extract(text)
        assert [i for i in iocs if i.indicator_type == IndicatorType.URL] == []


def test_same_host_with_another_path_is_still_extracted() -> None:
    other_path = f"{NAMESPACE}/payload"
    iocs = _extract(other_path)
    urls = [i.original_value for i in iocs if i.indicator_type == IndicatorType.URL]
    assert urls == [other_path]


def test_namespace_url_is_still_a_wellformed_valid_url() -> None:
    """The classifier is separate from validation.

    The URL is valid, it is simply not threat evidence. This pins the
    distinction between an extracted string and a validated indicator.
    """
    ioc = IOC(indicator_type=IndicatorType.URL, original_value=NAMESPACE)
    validated = IOCValidator().validate(ioc)
    assert validated.validation_status == ValidationStatus.VALID


def test_other_indicators_in_the_same_text_are_unaffected() -> None:
    text = (
        f'<w:settings xmlns:w="{NAMESPACE}"/> '
        "callback http://malguard-test.invalid/payload "
        # A routable address: documentation ranges (203.0.113.0/24) are
        # reserved/private in the stdlib and are correctly not IOCs.
        "resolver 93.184.216.34"
    )
    iocs = _extract(text)
    values = {(i.indicator_type, i.original_value) for i in iocs}
    assert (IndicatorType.URL, "http://malguard-test.invalid/payload") in values
    assert (IndicatorType.IPV4, "93.184.216.34") in values
    assert all(i.original_value.lower() != NAMESPACE.lower() for i in iocs)


def test_loopback_and_private_endpoints_are_not_network_indicators() -> None:
    text = (
        "connect http://127.0.0.1:8080/api\n"
        "callback http://192.168.1.10/internal\n"
        "bind 10.0.0.5 and 127.0.0.1\n"
        "service http://localhost:3000/health\n"
        "tunnel http://machine.local/ping\n"
    )
    iocs = _extract(text)

    assert [i for i in iocs if i.indicator_type == IndicatorType.URL] == []
    assert [i for i in iocs if i.indicator_type == IndicatorType.IPV4] == []


def test_source_filenames_are_not_domains() -> None:
    text = "import routes.py and database.py, then run setup.sh and tool.pl"
    iocs = _extract(text)

    assert [i for i in iocs if i.indicator_type == IndicatorType.DOMAIN] == []


def test_a_url_whose_path_ends_in_a_source_extension_is_still_extracted() -> None:
    url = "http://93.184.216.34/download/update.py"
    iocs = _extract(url)

    urls = [i.original_value for i in iocs if i.indicator_type == IndicatorType.URL]
    assert urls == [url]


def test_a_routable_endpoint_is_still_extracted_next_to_local_ones() -> None:
    text = "local 127.0.0.1 remote 93.184.216.34 and routes.py"
    iocs = _extract(text)

    values = {(i.indicator_type, i.original_value) for i in iocs}
    assert (IndicatorType.IPV4, "93.184.216.34") in values
    assert (IndicatorType.IPV4, "127.0.0.1") not in values
