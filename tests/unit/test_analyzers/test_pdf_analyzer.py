from __future__ import annotations

from pathlib import Path

from malguard.analyzers.pdf.analyzer import PDFAnalyzer
from malguard.analyzers.pdf.features import (
    SUSPICIOUS_JS_KEYWORDS,
    SUSPICIOUS_PDF_KEYWORDS,
    extract_pdf_features,
)
from malguard.common.constants import PDF_EXTENSIONS


class TestPDFAnalyzer:
    def test_file_type(self) -> None:
        assert PDFAnalyzer().file_type == "pdf"

    def test_supported_extensions(self) -> None:
        analyzer = PDFAnalyzer()
        assert ".pdf" in analyzer.supported_extensions
        assert analyzer.supported_extensions == PDF_EXTENSIONS


class TestPDFFeatures:
    def test_keywords_populated(self) -> None:
        assert "eval" in SUSPICIOUS_JS_KEYWORDS
        assert "/JavaScript" in SUSPICIOUS_PDF_KEYWORDS
        assert len(SUSPICIOUS_JS_KEYWORDS) > 10
        assert len(SUSPICIOUS_PDF_KEYWORDS) > 5

    def test_stream_count_excludes_endstream(self, tmp_path: Path) -> None:
        path = tmp_path / "sample.pdf"
        path.write_bytes(
            b"%PDF-1.4\n1 0 obj\n<< /Length 0 >>\nstream\n\nendstream\nendobj\n"
        )
        features = extract_pdf_features(path)

        assert features["num_streams"] == 1
        assert features["has_encoded_streams"] is False
        assert features["pdf_standard_filter_count"] == 0

    def test_standard_filter_count_is_context(self, tmp_path: Path) -> None:
        path = tmp_path / "filtered.pdf"
        path.write_bytes(
            b"%PDF-1.7\n1 0 obj\n<< /Filter/FlateDecode /Length 0 >>\n"
            b"stream\n\nendstream\nendobj\n2 0 obj\n<< /Filter/DCTDecode >>\n"
        )
        features = extract_pdf_features(path)

        assert features["pdf_standard_filter_count"] == 2

    def test_extract_basic_pdf(self, tmp_path: Path) -> None:
        file_path = tmp_path / "test.pdf"
        content = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n%%EOF"
        file_path.write_bytes(content)
        features = extract_pdf_features(file_path)
        assert features["file_size"] == len(content)
        assert features["num_objects"] > 0

    def test_extract_pdf_with_javascript(self, tmp_path: Path) -> None:
        file_path = tmp_path / "malicious.pdf"
        content = b"%PDF-1.4\n/JavaScript << /JS (eval(unescape())) >>\n"
        file_path.write_bytes(content)
        features = extract_pdf_features(file_path)
        assert features["has_javascript"] is True
        assert features["suspicious_js_keywords"] > 0

    def test_extract_pdf_with_embedded(self, tmp_path: Path) -> None:
        file_path = tmp_path / "embedded.pdf"
        content = b"%PDF-1.4\n/EmbeddedFile << >>\n/EmbeddedFiles << >>\n"
        file_path.write_bytes(content)
        features = extract_pdf_features(file_path)
        assert features["has_embedded_files"] is True
        assert features["num_embedded_files"] > 0

    def test_extract_pdf_open_action(self, tmp_path: Path) -> None:
        file_path = tmp_path / "action.pdf"
        content = b"%PDF-1.4\n/OpenAction << /S /Launch >>\n"
        file_path.write_bytes(content)
        features = extract_pdf_features(file_path)
        assert features["has_open_action"] is True

    def test_extract_nonexistent(self) -> None:
        features = extract_pdf_features(Path("/nonexistent/test.pdf"))
        assert features["file_size"] == 0
        assert features["num_objects"] == 0

    def test_entropy_computed(self, tmp_path: Path) -> None:
        file_path = tmp_path / "test.pdf"
        file_path.write_bytes(b"\\x00" * 1000)
        features = extract_pdf_features(file_path)
        assert features["entropy"] >= 0
