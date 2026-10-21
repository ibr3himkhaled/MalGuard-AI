"""Hostile static-parser inputs must be measured or refused, never fatal.

Adversarial-input coverage for the two parsers whose byte-level boundary an
upload crosses before anything else sees it: the PE extractor chain (the only
ML-active format) and the PDF byte scanner. Synthetic bytes only -- nothing
here is executed; every case asserts the *parsing contract*:

* extraction never raises for arbitrary bytes, however truncated,
  over-declaring or contradictory;
* the extractor output carries only finite numbers, so a later model call
  can never receive NaN/inf through a coercion;
* over-declared structure (a claimed page/object count, a bogus ``e_lfanew``)
  can only be ignored, never turn into allocation, looping or a verdict.

One verified finding drives one characterization test: the universal feature
chain *fabricates* a contract-shaped vector from any non-empty bytes (193 of
231 keys, all marked ``is_pe = 0.0``) and the schema guard accepts it, so
keeping non-PE bytes out of the model is the job of ``PEAnalyzer.validate`` --
pinned here so neither layer can drift silently.
"""

from __future__ import annotations

import hashlib
import math
import tempfile
from pathlib import Path

import pytest

from malguard.analyzers.pdf.features import extract_pdf_features
from malguard.analyzers.pe.analyzer import PEAnalyzer
from malguard.analyzers.script.features import extract_script_features
from malguard.ml.schema import check_feature_schema
from malguard.ml.universal_features import extract_universal_features
from malguard.ml.universal_schema import UNIVERSAL_SCHEMA


def _deterministic_noise(size: int, seed: bytes = b"adversarial") -> bytes:
    """Pseudo-random but reproducible bytes (no PRNG runtime state)."""
    out: list[bytes] = []
    block = seed
    while sum(len(b) for b in out) < size:
        block = hashlib.sha256(block).digest()
        out.append(block)
    return b"".join(out)[:size]


def _all_finite(features: dict) -> None:
    bad = [
        name
        for name, value in features.items()
        if isinstance(value, (int, float))
        and not isinstance(value, bool)
        and not math.isfinite(float(value))
    ]
    assert not bad, f"non-finite feature values: {bad}"


# ------------------------------------------------------------------ PE boundary


def test_pe_validation_is_the_boundary_that_refuses_the_fabrications(
    tmp_path: Path,
) -> None:
    """The upload path cannot serve garbage to the model: the analyzer's own
    validation rejects a bogus-header MZ before extraction happens. This test
    lives next to the fabrication characterization above because together they
    name the real defense layer for non-PE bytes."""
    from malguard.analyzers.pe.validator import validate_pe

    for case in ("mz-e_lfanew-past-eof", "mz-header-only", "garbage-text"):
        path = tmp_path / f"{case}.exe"
        path.write_bytes(HOSTILE_PE_INPUTS[case])
        result = validate_pe(path)
        assert not result.valid, f"{case} must be refused by PE validation"


def _pseudo_pe(e_lfanew: int = 0x40, header: bytes = b"PE\x00\x00") -> bytes:
    mz = bytearray(b"MZ" + b"\x00" * 60)
    mz[0x3C : 0x40] = e_lfanew.to_bytes(4, "little")
    return bytes(mz) + header


HOSTILE_PE_INPUTS = {
    "empty": b"",
    "two-byte-mz": b"MZ",
    "mz-header-only": _pseudo_pe(header=b""),
    "mz-e_lfanew-past-eof": _pseudo_pe(e_lfanew=0xFFFFFFF0),
    "mz-e_lfanew-zero": _pseudo_pe(e_lfanew=0),
    "garbage-text": "This is not a program, honest.".encode() * 40,
    "compressed-noise": _deterministic_noise(2048),
}


@pytest.mark.parametrize("case", sorted(HOSTILE_PE_INPUTS))
def test_hostile_pe_bytes_never_raise_and_stay_finite(case: str) -> None:
    features = extract_universal_features(HOSTILE_PE_INPUTS[case])
    _all_finite(features)
    assert not features or isinstance(features, dict)


@pytest.mark.parametrize("case", sorted(HOSTILE_PE_INPUTS))
def test_the_schema_guard_refuses_what_an_empty_extraction_produced(case: str) -> None:
    """Only the empty case is refused outright at the contract.

    The deeper boundary (verified, and worth stating in test form): for every
    *non-empty* hostile input ``thrember`` fabricates a complete-enough raw
    dict, ``flatten_features`` turns it into 193 of 231 keys, and the universal
    contract -- whose 55 required keys are all covered by the fabricated
    defaults -- **accepts** it (see the characterization test below). The
    uploaded path never reaches that guard with garbage because
    ``PEAnalyzer.validate`` refuses anything the type detector or LIEF cannot
    confirm; the schema guard is not the layer that keeps non-PE bytes out of
    the model. The fabricated vectors are marked ``is_pe = 0.0``, which is
    characterised below as the unused per-vector discriminator.
    """
    features = extract_universal_features(HOSTILE_PE_INPUTS[case])
    report = check_feature_schema(
        features,
        list(UNIVERSAL_SCHEMA.feature_names),
        model_label="shipped universal",
        required_names=UNIVERSAL_SCHEMA.required_keys,
    )
    if features:
        assert report.compatible, (
            f"{case}: thrember fabricated a vector the guard refused; if the"
            f" extractor changed, re-read the coverage story ({report.describe()})"
        )
    else:
        assert not report.compatible


def test_fabricated_vectors_from_garbage_are_accepted_but_marked() -> None:
    """Characterization of the verified fabrication behavior.

    ``thrember`` does not refuse non-PE bytes: text, noise, a truncated MZ all
    yield the same 193-key vector shape, built entirely from defaults, that the
    shipped universal contract accepts. Two consequences, both pinned:

    * defense-in-depth relies on PE validation, not the schema guard;
    * the fabricated vector carries ``is_pe = 0.0`` -- an honest per-vector
      marker that nothing currently consumes. Gating PE-typed scoring on it
      (after measuring it on the real EMBER PE rows) is a recorded
      recommendation in the sprint report, deliberately not implemented.
    """
    trash = extract_universal_features(b"MZ" + b"\x00" * 62)
    assert len(trash) == 193
    assert trash["is_pe"] == 0.0
    report = check_feature_schema(
        trash,
        list(UNIVERSAL_SCHEMA.feature_names),
        model_label="shipped universal",
        required_names=UNIVERSAL_SCHEMA.required_keys,
    )
    assert report.compatible
    assert report.coverage == pytest.approx(193 / 231)


@pytest.mark.parametrize("case", sorted(HOSTILE_PE_INPUTS))
def test_the_pe_analyzer_uses_the_same_boundaries(case: str, tmp_path: Path) -> None:
    analyzer = PEAnalyzer()
    path = tmp_path / "hostile.bin"
    path.write_bytes(HOSTILE_PE_INPUTS[case])
    features = analyzer.extract_features(path)
    assert isinstance(features, dict)
    _all_finite(features)


# ----------------------------------------------------------------- PDF boundary


MALFORMED_PDF_INPUTS = {
    "header-only": b"%PDF-1.7\n%%EOF",
    "xref-garbage": b"%PDF-1.7\n" + b"xref\xff\xfe\n0000000000 65535 f\n junk" * 30,
    "overdeclared-pages": b"%PDF-1.7\n/Pages /Count 999999999\n/Type /Catalog %%EOF",
    "overdeclared-xref": b"%PDF-1.7\nstartxref 999999999 %%EOF " * 20,
    "contradictory-tail": b"%PDF-1.7\n1 0 obj<</JS (eval) >> endobj\n"
    + b"%%EOF\n%PDF-1.0 new body " * 10,
    "huge-hex-run": b"%PDF-1.7\n<" + b"A" * 4096 + b"> %%EOF",
}


@pytest.mark.parametrize("case", sorted(MALFORMED_PDF_INPUTS))
def test_malformed_pdf_is_measured_never_fatal(case: str, tmp_path: Path) -> None:
    path = tmp_path / "malformed.pdf"
    path.write_bytes(MALFORMED_PDF_INPUTS[case])
    features = extract_pdf_features(path)
    _all_finite(features)
    again = extract_pdf_features(path)
    assert features == again, f"{case}: extraction must be deterministic"


OVERDECLARED_PDF = MALFORMED_PDF_INPUTS["overdeclared-pages"]
OBSERVED_PDF = b"%PDF-1.7\n" + b"1 0 obj\n" * 7 + b"/Type /Page\n" * 4 + b"%%EOF"


def test_overdeclared_pdf_counts_are_ignored_not_honoured(tmp_path: Path) -> None:
    """A claimed ``/Count 999999999`` must not manufacture pages or allocate.
    The extractor counts *observed* page objects; the fake declares none."""
    path = tmp_path / "overdeclared.pdf"
    path.write_bytes(OVERDECLARED_PDF)
    features = extract_pdf_features(path)
    assert features["num_objects"] == 0
    assert features["has_javascript"] is False


def test_pdf_extraction_of_a_real_shaped_declaration_counts_observations(
    tmp_path: Path,
) -> None:
    path = tmp_path / "observed.pdf"
    path.write_bytes(OBSERVED_PDF)
    features = extract_pdf_features(path)
    assert features["num_objects"] == 7
    assert features["num_pages"] == 4


# -------------------------------------------------------------- script boundary


def test_hostile_script_body_is_bounded_and_honest() -> None:
    """A megabyte of base64 soup plus IEX bait: extraction finishes, stays
    finite, and reports the bait it actually saw (evasion-relevant: the
    indicators cannot be silenced by size while the parser cannot be worn
    down by it either)."""
    body = b"iex " + (b"A" * 80 + b"=") * 1024 + b"iex (Invoke-Expression)"
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "soup.ps1"
        path.write_bytes(body)
        features = extract_script_features(path)
    _all_finite(features)
    assert features["has_iex"] is True
    assert features["has_encoded_payload"] is True
    assert features["obfuscation_score"] >= 0
    assert features["char_count"] == len(body.decode("utf-8", errors="replace"))
