from __future__ import annotations

import math
import re
from pathlib import Path

from malguard.common.types import FeatureAccumulator, FeatureVector
from malguard.common.utils.logger import get_logger

logger = get_logger("pdf_features")

SUSPICIOUS_JS_KEYWORDS: set[str] = {
    "eval", "unescape", "escape", "execScript",
    "execCommand", "CreateObject", "ActiveXObject",
    "WScript.Shell", "Shell.Application",
    "ADODB.Stream", "FileSystemObject",
    "Write", "SaveToFile", "OpenAsTextStream",
    "Run", "Exec", "GetObject",
}

SUSPICIOUS_PDF_KEYWORDS: set[str] = {
    "/JavaScript", "/JS", "/Action", "/Launch",
    "/EmbeddedFile", "/EmbeddedFiles",
    "/OpenAction", "/AA", "/URI",
    "/SubmitForm", "/ImportData",
    "/AcroForm", "/RichMedia",
}

#: Standard content filters. A PDF whose whole-file entropy is explained by
#: these streams is compressed, not packed; the risk engine uses the count as
#: context instead of treating compression as an obfuscation signal.
STANDARD_PDF_FILTERS: tuple[bytes, ...] = (
    b"/FlateDecode",
    b"/DCTDecode",
    b"/JPXDecode",
    b"/CCITTFaxDecode",
    b"/LZWDecode",
)

#: Static PDF security observations outside the 231-feature model contract.
#: They remain independently valuable evidence and must never be reported as
#: schema violations.
PDF_ANALYZER_EXTENSION_NAMES: tuple[str, ...] = (
    "has_acroform",
    "has_embedded_files",
    "has_encoded_streams",
    "has_javascript",
    "has_launch_action",
    "has_obfuscated_hex",
    "has_open_action",
    "js_size",
    "num_embedded_files",
    "num_objects",
    "num_pages",
    "num_streams",
    "num_suspicious_keywords",
    "pdf_standard_filter_count",
    "suspicious_js_keywords",
)


def extract_pdf_features(file_path: Path) -> FeatureVector:
    try:
        file_size = file_path.stat().st_size
    except OSError:
        file_size = 0
    features: FeatureAccumulator = {
        "file_size": file_size,
        "num_objects": 0,
        "num_streams": 0,
        "has_javascript": False,
        "js_size": 0,
        "suspicious_js_keywords": 0,
        "has_embedded_files": False,
        "num_embedded_files": 0,
        "has_open_action": False,
        "has_launch_action": False,
        "num_suspicious_keywords": 0,
        "has_acroform": False,
        "num_pages": 0,
        "entropy": 0.0,
        "has_obfuscated_hex": False,
        "pdf_standard_filter_count": 0,
        "has_encoded_streams": False,
    }

    try:
        raw = file_path.read_bytes()
    except OSError as e:
        logger.warning(f"Cannot read {file_path}: {e}")
        return features

    features["entropy"] = round(_shannon_entropy(raw), 4)
    features["pdf_standard_filter_count"] = sum(
        raw.count(filter_name) for filter_name in STANDARD_PDF_FILTERS
    )

    raw_str = raw.decode("latin-1")

    obj_matches = re.findall(r"\b(\d+)\s+(\d+)\s+obj\b", raw_str)
    features["num_objects"] = len(obj_matches)

    stream_matches = re.findall(rb"(?<!end)stream\s", raw)
    features["num_streams"] = len(stream_matches)

    endstream_matches = re.findall(r"endstream", raw_str)
    if endstream_matches:
        features["has_encoded_streams"] = len(stream_matches) > len(endstream_matches) * 1.5

    features["has_javascript"] = "/JavaScript" in raw_str or "/JS" in raw_str
    if features["has_javascript"]:
        js_blocks = re.findall(
            r"/JavaScript\s*<<.*?>>", raw_str, re.DOTALL
        ) + re.findall(r"/JS\s*\((.+?)\)", raw_str, re.DOTALL)
        for block in js_blocks:
            features["js_size"] += len(block)

        js_keywords_found = 0
        for kw in SUSPICIOUS_JS_KEYWORDS:
            if kw in raw_str:
                js_keywords_found += 1
        features["suspicious_js_keywords"] = js_keywords_found

    embedded = re.findall(r"/EmbeddedFile\b", raw_str)
    features["has_embedded_files"] = len(embedded) > 0
    features["num_embedded_files"] = len(embedded)

    features["has_open_action"] = "/OpenAction" in raw_str
    features["has_launch_action"] = "/Launch" in raw_str

    suspicious_count = 0
    for kw in SUSPICIOUS_PDF_KEYWORDS:
        if kw in raw_str:
            suspicious_count += 1
    features["num_suspicious_keywords"] = suspicious_count

    features["has_acroform"] = "/AcroForm" in raw_str

    pages = re.findall(r"/Type\s*/Page[^s]", raw_str)
    features["num_pages"] = len(pages) or 1

    hex_patterns = re.findall(r"<[0-9A-Fa-f]{20,}>", raw_str)
    features["has_obfuscated_hex"] = len(hex_patterns) > 5

    return features


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    entropy = 0.0
    for x in range(256):
        p_x = data.count(x) / len(data)
        if p_x > 0:
            entropy += -p_x * math.log2(p_x)
    return entropy
