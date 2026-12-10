"""M20: the batched EMBER2024 keyword-regex scan (``strings`` feature).

thrember's ``StringExtractor.raw_features`` ran every keyword regex against
every extracted ASCII string -- ``re.search`` per (string, pattern) pair (~350k
Python-level regex calls on a 2 MB sample, ~315 ms). The production extractor
now substitutes a batched subclass that runs one ``finditer`` per pattern over
the joined string corpus and attributes matches to their owning strings.

These tests pin the two things that make that substitution safe:

1. **exact equivalence** -- the batched ``raw_features`` dict equals the
   original implementation's dict exactly (values, key sets, and, since
   ``string_counts`` is an ``OrderedDict(sorted(...))`` in both, its order)
   on real PE bytes, adversarial boundary corpora, and malformed inputs;
2. **separator safety** -- the equivalence proof relies on no thrember pattern
   being able to match or span the ``\\n`` corpus separator; an audit guards
   the property against future thrember pattern changes.
"""

from __future__ import annotations

import re

import pytest

from malguard.ml.universal_features import (
    _fast_string_extractor,
    _get_extractor,
    extract_universal_features,
)


def _original_string_extractor():
    # The recovered EMBER2024 thrember wheel imports
    # ``signify.authenticode.SignedPEFile`` at module scope, which signify 0.9.3
    # (the pinned Authenticode version) no longer exports. Production uses the
    # local batched extractor; this reference implementation is only available
    # where thrember's own import contract is satisfied.
    try:
        from thrember.features import StringExtractor
    except ImportError as exc:  # pragma: no cover - environment dependent
        pytest.skip(
            "recovered thrember is not importable under the pinned signify: "
            f"{exc}"
        )
    return StringExtractor()


def _boundary_corpus() -> dict[str, bytes]:
    """Corpora engineered to stress the equivalence proof's edge cases."""
    return {
        # trivial / degenerate
        "empty": b"",
        "mz_only": b"MZ",
        "no_strings": b"\x00" * 4096,
        "short_only": b"ab\x00cd",  # below the 5-char minimum, never extracted
        "exact5": b"abcde",
        "half_pe": b"MZ\x90\x00" + b"\x00" * 512,  # truncated header
        # separator hazards: bare-dot pattern (".click"), \b anchors at the
        # first/last string edge, IGNORECASE literals, multi-key strings
        "dot_click_prefix": b"XclickY\x00click\x00clickme",
        "boundary_words": b"XYinternetZ\x00file\x00system\x00internet",
        "ipv4_edges": b"1.2.3.4\x00192.168.0.1xx\x00a1.2.3.4",
        "url_like": b"XY http://a.b/c\x00https://d.e/f://g\x00ftp://h",
        "btc_edge": (
            b"1A2b3C4d5E6f7G8h9I0jK1lL2mM3nN4oO5pP6qQ7\x00"
            b"1B2b3C4d5E6f7G8h9I0jK1lL2mM3nN4oO5pP6q"
        ),
        "base64_corridor": (
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/\x00"
            b"xxABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+y"
        ),
        "crlf_neighbors": b"abcde\x00\r\nfghij\x00\nklmno",
        "dense_repeats": (b"aXinternet " * 300) + b"\x00" + (b"YZ https://x.io/p " * 200),
    }


def test_batched_raw_features_equal_original_on_boundary_corpora() -> None:
    original = _original_string_extractor()
    batched = _fast_string_extractor()
    for label, blob in _boundary_corpus().items():
        reference = original.raw_features(blob, None)
        ours = batched.raw_features(blob, None)
        assert ours == reference, f"mismatch on corpus {label!r}"


def test_batched_raw_features_equal_original_on_realistic_pe(
    realistic_pe_bytes: bytes,
) -> None:
    import pefile

    original = _original_string_extractor()
    batched = _fast_string_extractor()
    pe = pefile.PE(data=realistic_pe_bytes)
    reference = original.raw_features(realistic_pe_bytes, pe)
    ours = batched.raw_features(realistic_pe_bytes, pe)
    assert ours == reference
    # the production pipeline really goes through the batched implementation
    strings = _get_extractor_raw_bytes(realistic_pe_bytes)
    assert strings["string_counts"] == ours["string_counts"]
    assert strings["numstrings"] == ours["numstrings"]


def _get_extractor_raw_bytes(bytez: bytes) -> dict:
    """The ``strings`` entry the production extractor emits for ``bytez``."""
    raw = _get_extractor().raw_features(bytez)
    return raw["strings"]


class TestStringsProducesKeywords:
    """End-to-end through ``extract_universal_features`` (production path)."""


    def test_keyword_counts_reach_the_flat_vector(self) -> None:
        blob = (
            b"!aX internet\x00"  # string 1 contains "internet"
            b"more internet\x00"  # string 2 contains "internet"
            b"download me\x00"  # string 3 contains "download"
            b"plain words\x00"
        )
        features = extract_universal_features(blob)
        assert features["str_internet"] == 2.0
        assert features["str_download"] == 1.0
        assert features["str_password"] == 0.0
        assert features["num_strings"] == 4.0


def test_production_extractor_uses_the_batched_strings_implementation() -> None:
    from thrember.features import StringExtractor

    extractor = _get_extractor()
    strings_features = [
        feature for feature in extractor.features if feature.name == "strings"
    ]
    assert len(strings_features) == 1  # exactly one strings feature, still
    feature = strings_features[0]
    assert isinstance(feature, StringExtractor)  # protocol/dim/name preserved
    assert type(feature) is not StringExtractor  # ...but the batched subclass

    # process_raw_features is inherited untouched: same output space
    raw = feature.raw_features(b"XY internet Z", None)
    processed = feature.process_raw_features(raw)
    assert processed.shape == (feature.dim,)  # 5 + 96 + 76
    assert extractor.dim == sum(fe.dim for fe in extractor.features)


def test_no_pattern_in_production_candidate_regexes_spans_the_separator() -> None:
    """Static audit of the equivalence proof's core property.

    For every pattern the production implementation scans with: it must not
    match the ``\\n`` separator itself, must not be able to match a string
    that contains the separator as *part of the match* (no DOTALL, no
    negated classes, no ``\\s``/``\\S``/``\\W`` -- all denylists of things
    that could swallow ``\\n``), and must agree with its per-string
    containment over two-string corpora.
    """
    batched = _fast_string_extractor()
    for key, pattern in batched._regexes.items():
        assert re.search(pattern, "\n") is None, key
        assert pattern.flags & re.DOTALL == 0, key
        assert not re.search(r"\[\^", pattern.pattern), key
        for token in ("\\s", "\\S", "\\W", "\\D"):
            assert token not in pattern.pattern, key
        # cross-boundary agreement: a match anywhere in "a\nb" must imply a
        # match in "a" or in "b" alone, and vice versa
        for left, right in (
            ("Xclick", "clickY"),
            ("internet", "Xinternet"),
            ("http://", "ahttp://b"),
            ("1.2.3.4", "x1.2.3.4"),
        ):
            corpus = f"{left}\n{right}"
            found_in_corpus = pattern.search(corpus) is not None
            found_in_parts = (
                pattern.search(left) is not None or pattern.search(right) is not None
            )
            assert found_in_corpus == found_in_parts, (key, corpus)


def test_batched_scan_is_order_independent_and_stateless() -> None:
    """No intermediate state survives a call, whatever the call order."""
    batched = _fast_string_extractor()
    a, b = b"aXinternet Y\x00https://z.io/q", b"download this tool XY"
    direct_a, direct_b = batched.raw_features(a, None), batched.raw_features(b, None)
    again_b, again_a = batched.raw_features(b, None), batched.raw_features(a, None)
    assert again_a == direct_a
    assert again_b == direct_b
    # and each call's returned counts are independent objects
    assert direct_a["string_counts"] is not again_a["string_counts"]


def test_original_implementation_and_batched_agree_on_ignorable_suffixes() -> None:
    """Trailing separator bytes must not perturb either implementation."""
    original = _original_string_extractor()
    batched = _fast_string_extractor()
    blob = b"internetX\x00fileY"
    for extra in (b"", b"\n", b"\n\n"):
        reference = original.raw_features(blob + extra, None)
        ours = batched.raw_features(blob + extra, None)
        # numstrings counts extracted strings, not separators, in both
        assert ours["numstrings"] == reference["numstrings"] == 2
        assert ours == reference
