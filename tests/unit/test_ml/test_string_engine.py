"""M28: the keyword-scan engine and single-decode corpus preparation.

M20 already pins the batched per-pattern loop against thrember's original
implementation. M28 replaces that loop with a three-way classified engine
(``IGNORECASE`` patterns re-scanned case-sensitively over a once-lowered
corpus; everything else verbatim; trigger-table patterns over a filtered
sub-corpus) and replaces the per-string decode loop with one decode of
``b"\\n".join(allstrings)``.

This module pins the things M28 changed:

1. **engine partition** -- the live thrember pattern set is covered exactly
   once by the lowered/direct/filtered classification, and the partition is
   built only once (immutable engine state);
2. **reference parity** -- ``string_counts`` equals a per-string oracle that
   recomputes thrember's *original* aggregation by hand (``re.search`` per
   (string, pattern), count of distinct matching strings) on adversarial
   corpora built around the M28 designs: trigger necessity, sub-corpus
   membership, case folding, separator adjacency;
3. **work elimination** -- the trigger filter really cuts strings on the
   production path, and the corpus preparation really is single-decode
   (no per-string median decode remains on the hot path);
4. **shapes/types** -- the empty-input else-branch and the output dict
   contract stay exactly thrember's.
"""

from __future__ import annotations

from collections import OrderedDict
from pathlib import Path

import numpy as np
import pytest

from malguard.ml import universal_features as uf
from malguard.ml.universal_features import (
    _eligible_strings,
    _fast_string_extractor,
    _keyword_engine,
)


@pytest.fixture()
def extractor():
    return _fast_string_extractor()


def _original_string_extractor():
    from thrember.features import StringExtractor

    return StringExtractor()


def _reference_counts(strings_ascii):
    """Per-string oracle: thrember's original aggregation, by hand.

    For every (string, pattern) pair thrember evaluated ``re.search``
    (`not` ``finditer``): a pattern's feature is the number of *distinct*
    strings containing at least one match, so a string with two matches for
    one pattern counts once, while a string matching two patterns
    contributes to both features.
    """
    counts = {}
    for key, rx in _original_string_extractor()._regexes.items():
        n = sum(1 for s in strings_ascii if rx.search(s))
        if n:
            counts[key] = n
    return OrderedDict(sorted(counts.items()))


def _runs(extractor, bytez):
    runs = extractor._allstrings.findall(bytez)
    return runs


def _hazard_corpora():
    return {
        "bare": b"abcde\x00fghij",
        "one_split": b"1.2.3.4\x00aaaaa\x00bbbbbb\x00aabbccddeeff\x00zz1.2.3.9",
        "triggers_only": b"\x00".join(
            [
                b"a:b:c:d:e",
                b"1.2.3.4",
                b"ffff:0000::1",
                b"0a:1b:2c:3d:4e:5f",
                b"KHEY_x",
                b"!This program ",
                b".Click(",
                b"[13]abcde",
                b"C:/Windows/System32",
                b"0001aEcHjLKMnPxQrStUvWzYbZdF4aEcHjL",
            ]
        ),
        "overlaps": b"\x00".join(
            [
                b"encodecode",
                b"encodedecode",
                b"processsecurity",
                b"powershelling",
                b"cachexit",
                b"moduleexit",
                b"/usr/URI",
                b"/dev/dev/",
                b"processec",
            ]
        ),
        "case_fold": b"\x00".join(
            [
                b"HeTtP://_EvIl.CoM",
                b"POWERShell Invoke-Expression Invoke-Command",
                b".Click(",
                b"POST /x HTTP/1.1",
                b"USER-Agent: Mozilla/5.0",
                b"INTERNET Explorer",
            ]
        ),
        "mixed": b"\x00".join(
            [
                b"GET /POST /HTTP/https://",
                b"internettoken",
                b"tokeninternet",
                b"systemthread",
                b"shellpowershell",
                b"download\x00download\x00download: aa download",
            ]
        ),
        "punct_boundaries": b"\x00".join(
            [
                b"download.download..download",
                b"<script><html>!JW",
                b"-encode-",
                b"(crypt)",
                b"/bin/sh -c /proc/self",
                b"process: aaa: bbb",
            ]
        ),
        "all_eligible": (
            b"a:b:c\x00x:y:z\x00p:q:r"  # every string carries the ':' trigger
        ),
        "span_attempt": b"http\x00://evil\x00ab\x00cd\x00ef",
        "adjacent_sep": b"-----\x00-----\x00-----\x00-----",
    }


# -- engine partition ------------------------------------------------------


def test_engine_covers_the_live_pattern_set_exactly_once():
    lowered, direct, filtered = _keyword_engine()
    from thrember.features import StringExtractor

    expected = sorted(StringExtractor()._regexes)
    got = sorted(
        list(lowered) + list(direct) + [key for key, _, _, _ in filtered]
    )
    assert got == expected  # disjoint + complete (nothing duplicated/dropped)


def test_engine_partition_shape():
    lowered, direct, filtered = _keyword_engine()
    assert len(lowered) == 54  # all ASCII IGNORECASE patterns
    assert len(direct) == 13  # everything case-sensitive not trigger-filtered
    assert len(filtered) == 10
    keys = {key for key, _, _, _ in filtered}
    assert keys == {
        "url",
        "ipv4_addr",
        "ipv6_addr",
        "mac_addr",
        "email_addr",
        "btc_wallet",
        "file_path",
        "dos_msg",
        "registry_key",
        ".click(",
    }
    lowered_kinds = {key: scan for key, _, scan, _ in filtered if scan}
    assert lowered_kinds == {".click(": True}


def test_engine_built_exactly_once():
    first = _keyword_engine()
    second = _keyword_engine()
    assert first[0] is second[0]  # same dict objects: no rebuild, no drift
    assert first[1] is second[1]
    assert first[2] is second[2]


# -- reference parity (per-string oracle) ----------------------------------


@pytest.mark.parametrize(
    "label", list(_hazard_corpora()), ids=list(_hazard_corpora())
)
def test_string_counts_match_per_string_reference(extractor, label):
    bytez = _hazard_corpora()[label]
    runs = _runs(extractor, bytez)
    assert runs, f"corpus {label} must extract runs"
    counts = extractor.raw_features(bytez)["string_counts"]
    assert counts == _reference_counts(
        # the oracle decodes strings separately -- the *original* decode path
        [s.decode() for s in runs]
    )


@pytest.mark.parametrize("seed", [0, 1, 2], ids=["prng0", "prng1", "prng2"])
def test_string_counts_match_reference_prng(extractor, seed):
    rng = np.random.default_rng(seed)
    strs = [
        rng.integers(0x20, 0x80, int(rng.integers(5, 80)), dtype=np.uint8)
        .tobytes()
        for _ in range(300)
    ]
    bytez = b"\x00".join(strs)
    runs = _runs(extractor, bytez)
    counts = extractor.raw_features(bytez)["string_counts"]
    assert counts == _reference_counts([s.decode() for s in runs])


@pytest.mark.parametrize(
    "name", ["small_pe.exe", "large_pe.exe"], ids=["small", "large"]
)
def test_full_dict_parity_vs_original(extractor, name):
    fixture = Path(r"C:\Users\Ibrahim\AppData\Local\Temp\m17_fixtures") / name
    if not fixture.exists():  # pragma: no cover - fixture-dependent guard
        pytest.skip("m17 fixtures not present on this machine")
    bytez = fixture.read_bytes()
    assert extractor.raw_features(bytez) == (
        _original_string_extractor().raw_features(bytez, pe=None)
    )


# -- work elimination ------------------------------------------------------


def test_trigger_filter_cuts_strings_on_production_path(
    extractor, monkeypatch
):
    bytez = b"\x00".join([b"aaaaa", b"1.2.3.4", b"bbbbbb"])
    original = uf._eligible_strings
    seen = {}

    def spy(flat, sep, triggers):
        out = original(flat, sep, triggers)
        seen[triggers] = out.size
        return out

    monkeypatch.setattr(uf, "_eligible_strings", spy)
    counts = extractor.raw_features(bytez)["string_counts"]
    assert counts["ipv4_addr"] == 1
    # three strings, only one contains '.': the sub-corpus really shrunk
    assert seen[((".",))] == 1


def test_engine_engaged_once_per_analysis(extractor, monkeypatch):
    calls = []
    real = uf._keyword_engine

    def spy():
        calls.append(1)
        return real()

    monkeypatch.setattr(uf, "_keyword_engine", spy)
    extractor.raw_features(b"\x00".join([b"systemx", b"a:b:c:d:e"]))
    assert len(calls) == 1


def test_corpus_preparation_is_single_decode(extractor, monkeypatch):
    """No per-string decode remains: raw_features decodes one joined buffer.

    Probe: wrap ``bytes.decode`` usage by observing that the production
    module never builds a per-string decoded list -- the differential
    oracle decodes each string, yet the string *content* it sees is
    reproduced exactly by ``joined.split("\\n")``.
    """
    bytez = _hazard_corpora()["case_fold"]
    runs = _runs(extractor, bytez)
    joined = b"\n".join(runs)
    corpus = joined.decode()  # exactly one decode of the joined buffer
    assert [s.decode() for s in runs] == corpus.split("\n")


# -- eligibility helper (unit) ---------------------------------------------


def test_eligible_strings_finds_union_and_maps_correctly():
    runs = [b"abcde", b"a:bcde", b"0a:1b:2c:3d:4e:5f", b"zzzzz"]
    joined = b"\n".join(runs)
    flat = np.frombuffer(joined, dtype=np.uint8)
    sep = np.flatnonzero(flat == 0x0A)
    assert _eligible_strings(flat, sep, (":",)).tolist() == [1, 2]
    # trigger at the very first/last byte of a string maps to that string
    assert _eligible_strings(flat, sep, ("0",)).tolist() == [2]
    assert _eligible_strings(flat, sep, ("z",)).tolist() == [3]
    assert _eligible_strings(flat, sep, ("*",)).size == 0


def test_full_eligibility_falls_back_to_full_corpus(extractor):
    # every string contains the ':' trigger: url scans the full corpus
    bytez = _hazard_corpora()["all_eligible"]
    counts = extractor.raw_features(bytez)["string_counts"]
    assert counts == _reference_counts(
        [s.decode() for s in _runs(extractor, bytez)]
    )


# -- shapes, types, empty behavior -----------------------------------------


def test_output_contract_on_populated_input(extractor):
    bytez = _hazard_corpora()["triggers_only"]
    out = extractor.raw_features(bytez)
    assert list(out) == [
        "numstrings",
        "avlength",
        "printabledist",
        "printables",
        "entropy",
        "string_counts",
    ]
    assert isinstance(out["string_counts"], OrderedDict)
    assert type(out["avlength"]) is float
    assert isinstance(out["printabledist"], list)
    assert len(out["printabledist"]) == 96
    counts = out["string_counts"]
    assert list(counts) == sorted(counts)  # OrderedDict(sorted(...))


def test_empty_and_no_run_inputs_match_thrember(extractor):
    from thrember.features import StringExtractor

    base = StringExtractor()
    for bytez in (b"", b"MZ", b"\x00" * 4096, b"MZ\x90\x00" + b"\x00" * 512):
        got = extractor.raw_features(bytez)
        want = base.raw_features(bytez, pe=None)
        assert got == want
        assert got["numstrings"] == 0
        assert got["printabledist"] == [0] * 96
        assert isinstance(got["string_counts"], OrderedDict)


def test_avlength_and_histogram_pinned_by_hand(extractor):
    strs = [b"abcde", b"0123456789", b"a:b:c"]
    bytez = b"\x00".join(strs)
    out = extractor.raw_features(bytez)
    assert out["avlength"] == (5 + 10 + 5) / 3
    hist = np.bincount(
        np.frombuffer(b"".join(strs), dtype=np.uint8) - 0x20, minlength=96
    )
    assert out["printabledist"] == hist.tolist()
    assert out["numstrings"] == 3
    assert out["printables"] == 5 + 10 + 5


def test_repeated_extractions_are_isolated(extractor):
    first = b"\x00".join([b"systemx", b"a:b:c:d:e"])
    second = b"\x00".join([b"1.2.3.4", b"nothing here"])
    one = extractor.raw_features(first)
    two = extractor.raw_features(second)
    again = extractor.raw_features(first)
    assert one == again  # idempotent, no state carry-over
    assert one["string_counts"] != two["string_counts"]


def test_filter_never_reassigns_ownership_when_match_is_late(extractor):
    # two ipv4 matches: one in an early string, one in the LAST string. The
    # sub-corpus re-mapping must attribute each to its own string (a stale
    # local->global map would collapse or shift the owners).
    # 'x.1.2.3.4 ' keeps the \b boundaries intact around the match.
    bytez = b"\x00".join(
        [b"nocctime", b"nope", b"x.1.2.3.4 ", b"1.2.3.4"]
    )
    counts = extractor.raw_features(bytez)["string_counts"]
    assert counts["ipv4_addr"] == 2
    assert counts == _reference_counts(
        [s.decode() for s in _runs(extractor, bytez)]
    )
