"""Same-hash PDF static-pipeline reproducibility.

The reported ``T318_TMA_Others.pdf`` is a hybrid-reference document:
``startxref`` points at a classic ``xref\\r\\n0 0`` section whose trailer
declares ``/XRefStm``, and the entries live in a Flate-compressed xref stream.
Two analyses of the identical SHA-256 disagreed because older code assumed
``xref\\n`` (marking the table invalid) and scored whole-file compression
entropy as packing (+19.3). This fixture reproduces that shape and pins the
corrected path: validated structure, compressed-content context at +0.0, and
identical output when the same pipeline runs repeatedly.
"""

from __future__ import annotations

import hashlib
import zlib
from pathlib import Path

from malguard.analyzers.pdf.features import extract_pdf_features
from malguard.risk.engine import RiskEngine
from malguard.validation.pdf import validate_pdf
from malguard.validation.result import StructuralStatus


def _emit(buf: bytearray, obj_num: int, body: bytes) -> int:
    offset = len(buf)
    buf += f"{obj_num} 0 obj\r\n".encode() + body + b"\r\nendobj\r\n"
    return offset


def _deterministic_bytes(size: int) -> bytes:
    return b"".join(hashlib.sha256(f"pdf-{index}".encode()).digest() for index in range(size // 32))


def _build_hybrid_pdf() -> bytes:
    """``0 0`` classic subsection + declared /XRefStm + Flate streams."""
    content = zlib.compress(_deterministic_bytes(32 * 1024), 9)
    buf = bytearray(b"%PDF-1.5\r\n")
    offsets = {
        1: _emit(buf, 1, b"<< /Type /Catalog /Pages 2 0 R >>"),
        2: _emit(buf, 2, b"<< /Type /Pages /Kids [] /Count 0 >>"),
    }
    offsets[3] = _emit(
        buf,
        3,
        b"<< /Length %d /Filter /FlateDecode >>\r\nstream\r\n" % len(content)
        + content
        + b"\r\nendstream",
    )
    offsets[4] = len(buf)
    rows = b"".join(
        bytes([1]) + offsets[num].to_bytes(4, "big") + b"\x00\x00"
        if num
        else b"\x00" + b"\x00" * 4 + b"\xff\xff"
        for num in range(5)
    )
    xref_stream = zlib.compress(rows, 9)
    _emit(
        buf,
        4,
        b"<< /Type /XRef /Size 5 /W [1 4 2] /Root 1 0 R "
        b"/Filter /FlateDecode /Length %d >>\r\nstream\r\n"
        % len(xref_stream)
        + xref_stream
        + b"\r\nendstream",
    )
    classic_offset = len(buf)
    buf += b"xref\r\n0 0\r\ntrailer\r\n"
    buf += (
        b"<</Size 5/Root 1 0 R/XRefStm %d>>\r\n" % offsets[4]
        + b"startxref\r\n"
        + str(classic_offset).encode()
        + b"\r\n%%EOF\r\n"
    )
    return bytes(buf)


def _static_snapshot(path: Path) -> tuple:
    """Structural and static-risk output with no timestamps or identifiers."""
    structural = validate_pdf(path)
    features = dict(extract_pdf_features(path))
    risk = RiskEngine().compute(features, None)
    return (
        structural.status,
        structural.complete,
        structural.downstream_eligible,
        tuple((check.name, check.passed, check.evidence) for check in structural.checks),
        tuple(sorted(features.items())),
        risk.score,
        risk.level,
        tuple(
            (
                finding.factor_name,
                finding.contribution,
                finding.severity,
                finding.description,
            )
            for finding in risk.breakdown
        ),
    )


def test_hybrid_reference_compression_is_context_not_packing(tmp_path: Path) -> None:
    sample = tmp_path / "hybrid.pdf"
    sample.write_bytes(_build_hybrid_pdf())

    result = validate_pdf(sample)
    assert result.status is StructuralStatus.VALIDATED
    assert result.downstream_eligible

    features = extract_pdf_features(sample)
    assert features["entropy"] > 6.0
    assert features["pdf_standard_filter_count"] >= 1
    assert not features["has_javascript"]
    assert not features["has_launch_action"]
    assert not features["has_open_action"]
    assert not features["has_embedded_files"]

    risk = RiskEngine().compute(features, None)
    assert risk.score == 0.0
    assert not any(f.factor_name == "High Entropy" for f in risk.breakdown)
    context = [f for f in risk.breakdown if f.factor_name == "Compressed PDF Content"]
    assert len(context) == 1
    assert context[0].contribution == 0.0


def test_repeated_static_pipeline_is_deterministic(tmp_path: Path) -> None:
    sample = tmp_path / "hybrid.pdf"
    sample.write_bytes(_build_hybrid_pdf())

    assert _static_snapshot(sample) == _static_snapshot(sample)
