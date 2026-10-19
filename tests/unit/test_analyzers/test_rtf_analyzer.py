"""RTF static analysis: content-first detection, bounded scan, honest features.

All fixtures here are harmless locally built byte strings. Nothing is
executed, decoded to disk or fetched; the scanner reads structure only. The
games the fixtures play (binary-region payloads, body-region markers) are
paired with the exact behaviors the scanner must and must not exhibit.
"""

from __future__ import annotations

from malguard.analyzers.rtf.features import extract_rtf_features
from malguard.core.file_type_detector import file_type_detector

RTF_HEADER = rb"{\rtf1"
VALID_BODY = rb"\ansi\deff0{\fonttbl{\f0 Arial;}}\f0\fs20 Hello MalGuard AI.\par}"
FULL_VALID = RTF_HEADER + VALID_BODY

PLAIN_TEXT = b"just some plain text document\n"
BODY_MARKER = rb"Lorem ipsum ordinary text with {\rtf1 inside a body region"


def _features(tmp_path, data: bytes) -> dict:
    path = tmp_path / "probe.rtf"
    path.write_bytes(data)
    features = extract_rtf_features(path)
    assert features["analysis_mode"] == "static_heuristic"
    return features


class TestDetectionContract:
    """Content decides RTF; the extension cannot talk the detector out of it."""

    def test_valid_rtf_is_detected(self) -> None:
        verdict = file_type_detector.detect_from_bytes(FULL_VALID, "report.rtf")
        assert verdict.file_type == "rtf"
        assert verdict.valid is True
        assert verdict.mime_type == "application/rtf"

    def test_plain_text_named_rtf_is_refused(self) -> None:
        verdict = file_type_detector.detect_from_bytes(PLAIN_TEXT, "notes.rtf")
        assert verdict.file_type == "unknown"
        assert verdict.valid is False
        assert "RTF document header" in (verdict.error or "")

    def test_body_region_marker_without_header_is_never_rtf(self) -> None:
        # "{\rtf1" appears only inside the body: arbitrary text, not structure.
        verdict = file_type_detector.detect_from_bytes(BODY_MARKER, "lorem.rtf")
        assert verdict.file_type == "unknown"

    def test_pe_content_named_rtf_routes_as_pe(self) -> None:
        # Rule 1: strong signatures decide the family; .rtf cannot override MZ.
        verdict = file_type_detector.detect_from_bytes(b"MZ" + b"\x00" * 64, "payload.rtf")
        assert verdict.file_type == "pe"

    def test_pdf_content_named_rtf_is_refused_not_blindly_accepted(self) -> None:
        # The PDF family requires its own signature; a lying .rtf name must
        # not create an RTF out of it either.
        verdict = file_type_detector.detect_from_bytes(b"not a pdf at all\n", "trap.rtf")
        assert verdict.file_type == "unknown"

    def test_empty_and_truncated_fail_safely(self) -> None:
        empty = file_type_detector.detect_from_bytes(b"", "empty.rtf")
        assert empty.file_type == "unknown"
        truncated = file_type_detector.detect_from_bytes(
            RTF_HEADER + rb"\ansi\deff0{", "truncated.rtf"
        )
        assert truncated.file_type == "rtf"  # header present: analyze, warn
        assert truncated.valid is True

    def test_oversized_content_is_still_detected_within_window(self, tmp_path) -> None:
        from malguard.ml.document_features import ANALYSIS_WINDOW

        path = tmp_path / "huge.rtf"
        padding = b"%" * (ANALYSIS_WINDOW + 1024)
        path.write_bytes(RTF_HEADER + padding + VALID_BODY + b"}")
        features = extract_rtf_features(path)
        assert features["window_truncated"] is True
        assert features["rtf_header_valid"] is True

    def test_generic_zip_named_rtf_is_an_archive(self) -> None:
        # A different supported format renamed to .rtf: content decides.
        import io
        import zipfile

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("notes.txt", "plain archive\n")
        verdict = file_type_detector.detect_from_bytes(buffer.getvalue(), "zip.rtf")
        assert verdict.file_type == "archive"


class TestStaticIndicators:
    """Measured observations on harmless fixtures, and what is NOT invented."""

    def test_valid_harmless_document_is_clean(self, tmp_path) -> None:
        features = _features(tmp_path, FULL_VALID)
        assert features["rtf_header_valid"] is True
        assert features["rtf_structure_complete"] is True
        assert features["group_count"] >= 2  # font table group + root
        assert features["max_group_depth"] == 2
        assert features["distinct_control_word_count"] > 0
        assert features["has_object_group"] is False
        assert features["has_field_group"] is False
        assert features["has_pict_group"] is False
        assert features["url_reference_total"] == 0
        assert features["num_embedded_files"] == 0
        assert features["network_indicators"] == 0

    def test_object_group_is_counted_not_opened(self, tmp_path) -> None:
        data = RTF_HEADER + rb"{\object\objemb{\objdata 4d45545a}}\par}"
        features = _features(tmp_path, data)
        assert features["has_object_group"] is True
        assert features["embedded_object_count"] == 1
        assert features["object_control_total"] == 3  # \object \objemb \objdata
        assert features["num_embedded_files"] == 1

    def test_field_instruction_is_measured(self, tmp_path) -> None:
        data = (
            RTF_HEADER
            + rb'{\field{\*\fldinst HYPERLINK "http://example.invalid/x"}{\fldrslt x}}}'
        )
        features = _features(tmp_path, data)
        assert features["has_field_group"] is True
        assert features["field_control_total"] == 3  # \field \fldinst \fldrslt
        # URL-like references in the live text region: counted, never resolved.
        assert features["url_reference_total"] == 1
        assert features["network_indicators"] == 1

    def test_binary_declaration_is_counted(self, tmp_path) -> None:
        data = RTF_HEADER + rb"\bin4" + b"\xd0\xcf\x11\xe0" + rb"\par}"
        features = _features(tmp_path, data)
        assert features["binary_declaration_total"] == 1
        assert features["binary_declared_bytes_total"] == 4

    def test_strings_inside_binary_regions_are_not_structure(self, tmp_path) -> None:
        # 12 bytes of "payload" containing object markers and a URL; the
        # scanner must not treat payload bytes as RTF structure.
        data = RTF_HEADER + rb"\bin12" + rb"\objdatahttp://evil.x" + rb"}"
        features = _features(tmp_path, data)
        assert features["binary_declaration_total"] == 1
        assert features["binary_declared_bytes_total"] == 12
        assert features["url_reference_total"] == 0  # payload, not live text
        assert features["object_control_total"] == 0
        assert features["distinct_control_word_count"] == 0

    def test_picture_group_is_measured(self, tmp_path) -> None:
        data = RTF_HEADER + rb"{\pict{\*\picprop}\pngblip}}"
        features = _features(tmp_path, data)
        assert features["has_pict_group"] is True
        assert features["pict_control_total"] == 1  # \pict itself
        assert features["group_count"] >= 2

    def test_truncated_document_is_flagged_not_scored_extra(self, tmp_path) -> None:
        truncated = RTF_HEADER + rb"\ansi{\fonttbl{\f0 Arial;"
        features = _features(tmp_path, truncated)
        assert features["rtf_header_valid"] is True
        assert features["rtf_structure_complete"] is False
        # Malformed-ness is recorded, never weaponised into a verdict weight.
        assert "malformation" not in features
        assert features["num_embedded_files"] == 0

    def test_pathological_nesting_costs_linear_scan_not_stack(self, tmp_path) -> None:
        depth = 2000
        data = RTF_HEADER + b"{" * depth + b"}" * depth + rb"\par}"
        import time

        started = time.perf_counter()
        features = _features(tmp_path, data)
        elapsed = time.perf_counter() - started
        assert features["group_count"] == depth
        assert features["max_group_depth"] == 64  # tracked depth is capped
        assert elapsed < 5.0  # linear scan, generous bound on slow CI hardware

    def test_unknown_control_words_are_bounded(self, tmp_path) -> None:
        words = b" ".join(b"\\" + b"w%d" % i + b"1" for i in range(400))
        data = RTF_HEADER + words + rb"\par}"
        features = _features(tmp_path, data)
        assert features["distinct_control_word_count"] <= 256


class TestRiskProportions:
    """Existing engine keys consume the measurement; no new weights."""

    def _engine(self):
        from malguard.risk.engine import risk_engine

        return risk_engine

    def test_one_object_gets_the_engine_one_embedded_object_factor(self, tmp_path) -> None:
        features = dict(_features(tmp_path, RTF_HEADER + rb"{\object{\objdata 00}}"))
        risk = self._engine().compute(features, None)
        embedded = [f for f in risk.breakdown if f.factor_name == "Embedded Objects"]
        assert len(embedded) == 1
        assert embedded[0].contribution == 3.0
        assert risk.level == "low"

    def test_urls_get_the_existing_network_factor_only(self, tmp_path) -> None:
        features = dict(
            _features(
                tmp_path,
                RTF_HEADER + rb'{\fldinst HYPERLINK "http://a.invalid" "http://b.invalid"}',
            )
        )
        risk = self._engine().compute(features, None)
        network = [f for f in risk.breakdown if f.factor_name == "Network Indicators"]
        assert len(network) == 1
        assert network[0].contribution == 8.0  # 2 x 4.0, the engine's own rule
        # objects + URLs cannot conjur a verdict: score stays LOW/inconclusive.
        assert risk.level == "low"
