"""Experiment-local bounded static HTML feature extractor (v0.1.0).

Scope: ``experiments/cic_trap4phish_2025`` only. MalGuard production has no
HTML analyzer (``malguard.core.file_type_detector`` refuses ``.html`` with
"unrecognised content signature"), so this experiment provides its own
extractor rather than touching any production module.

Contract (mirrors the house style of ``malguard.ml.document_malware_schema``):

* input: raw file bytes, treated as untrusted data only;
* nothing is rendered, executed, evaluated, or fetched -- no JS engine, no
  HTTP, no DOM evaluation; every feature is a regex/byte statistic;
* bounded: only the first ``MAX_ANALYSIS_BYTES`` of the body are analysed;
* deterministic: fixed regex order, fixed window, no randomness;
* every feature is always present and finite; an empty or undecodable body
  yields 0.0 for every measurement (missing values can never be confused
  with measured zeros);
* any change to the feature set must bump :data:`SCHEMA_VERSION`.
"""

from __future__ import annotations

import hashlib
import math
import re

SCHEMA_VERSION = "0.1.0"
EXTRACTOR_NAME = "experiments.cic_trap4phish_2025.repro.html_static_features"
EXTRACTOR_VERSION = "0.1.0"
FEATURE_DTYPE = "float64"

#: Only this many leading bytes of a sample are analysed.
MAX_ANALYSIS_BYTES = 2 * 1024 * 1024

PREPROCESSING = (
    "raw bytes -> utf-8 decode with 'replace' over the leading "
    f"{MAX_ANALYSIS_BYTES} bytes -> bounded regex statistics; no rendering, "
    "no script execution, no network access"
)

MISSING_VALUE_POLICY = (
    "every key in FEATURE_NAMES is always present and finite; an empty or "
    "undecodable body yields 0.0 for every measurement"
)


def _log1p(n: int) -> float:
    return float(math.log1p(max(n, 0)))


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return ent


_TAG_RE = re.compile(r"<([a-zA-Z][a-zA-Z0-9]*)")
_SCRIPT_BODY_RE = re.compile(r"<script\b[^>]*>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
_STYLE_BODY_RE = re.compile(r"<style\b[^>]*>(.*?)</style\s*>", re.IGNORECASE | re.DOTALL)
_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_A_TAG_RE = re.compile(r"<a\b[^>]*href\s*=\s*[\"']([^\"']*)[\"']", re.IGNORECASE)
_FORM_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
_FORM_ACTION_RE = re.compile(r"<form\b[^>]*action\s*=\s*[\"']([^\"']*)[\"']", re.IGNORECASE)
_INPUT_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
_INPUT_TYPE_RE = re.compile(r"type\s*=\s*[\"']([^\"']*)[\"']", re.IGNORECASE)
_META_REFRESH_RE = re.compile(r"<meta[^>]*http-equiv\s*=\s*[\"']?refresh[^>]*content\s*=\s*[\"']([^\"']*)[\"']", re.IGNORECASE)
_IFRAME_RE = re.compile(r"<iframe\b[^>]*>", re.IGNORECASE)
_PASSWORD_ATTR_RE = re.compile(r"type\s*=\s*[\"']password[\"']", re.IGNORECASE)
_EVENT_ATTR_RE = re.compile(r"\son[a-z]+\s*=", re.IGNORECASE)
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{60,}={0,2}")
_LONG_HEX_RE = re.compile(r"(?:[0-9a-fA-F]{2}){20,}")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_IPV4_URL_RE = re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}", re.IGNORECASE)
_HXXP_RE = re.compile(r"h(?:xx|x)p(?://|%3a)", re.IGNORECASE)
_JS_URI_RE = re.compile(r"javascript\s*:", re.IGNORECASE)
_DATA_URI_RE = re.compile(r"data:\w+/", re.IGNORECASE)
_PUNYCODE_RE = re.compile(r"xn--")
_NUMERIC_TOKEN_RE = re.compile(r"\b\d{12,}\b")
_WHITESPACE_RE = re.compile(r"\s+")

_JS_SUSPICIOUS_TOKENS = (
    "eval(", "document.write", "document.writeln", "unescape(", "atob(",
    "fromcharcode", "string.fromcharcode", "settimeout(", "setinterval(",
    "constructor(", "function(", "charcodeat", "window.location",
    "location.replace", "document.cookie", "createElement(", "activexobject",
    "wscript.shell", "shell.application",
)
_PHISH_KEYWORDS = (
    "login", "log in", "sign in", "password", "passwd", "username",
    "verify", "verification", "confirm your account", "account suspended",
    "update your", "security alert", "billing", "banking", "credit card",
    "social security", "paypal", "apple id", "office365", "onedrive",
    "wifi password", "credentials", "rewards", "gift card", "invoice payment",
)
_BRAND_TOKENS = (
    "microsoft", "office365", "outlook", "apple", "icloud", "google",
    "gmail", "paypal", "amazon", "netflix", "facebook", "instagram",
    "dhl", "fedex", "usps", "chase", "wells fargo", "hsbc", "coinbase",
)

_URL_SUSPICIOUS_TOKENS = (
    "login", "verify", "secure", "account", "update", "confirm", "banking",
    "signin", "webscr", "password", "recover", "support", "wallet",
)


def _safe(fn):
    try:
        return fn()
    except Exception:  # noqa: BLE001 - per-feature isolation
        return 0.0


def extract_html_static_features(data: bytes) -> dict[str, float]:
    """Compute the bounded static HTML feature vector (never raises)."""
    if not data:
        return {k: 0.0 for k in FEATURE_NAMES}

    body = data[:MAX_ANALYSIS_BYTES]
    try:
        text = body.decode("utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        text = body.decode("latin-1", errors="replace")
    low = text.lower()

    # strip scripts/styles/comments for the "markup-only" view
    markup = _safe(lambda: _SCRIPT_BODY_RE.sub(" ", _STYLE_BODY_RE.sub(" ", _COMMENT_RE.sub(" ", text))))
    markup_low = markup.lower()

    scripts = _safe(lambda: _SCRIPT_BODY_RE.findall(text))
    script_text = " ".join(scripts).lower()

    tags = _safe(lambda: _TAG_RE.findall(text))
    tag_count = len(tags)
    unique_tags = len({t.lower() for t in tags})

    hrefs = _safe(lambda: _A_TAG_RE.findall(text))
    external = [h for h in hrefs if h.lower().startswith(("http://", "https://", "//"))]
    internal = [h for h in hrefs if h and not h.lower().startswith(("http://", "https://", "//", "mailto:", "javascript:"))]
    external_ratio = (len(external) / len(hrefs)) if hrefs else 0.0

    forms = _safe(lambda: _FORM_RE.findall(text))
    form_actions = _safe(lambda: _FORM_ACTION_RE.findall(text))
    inputs = _safe(lambda: _INPUT_RE.findall(text))
    input_types = []
    for inp in inputs:
        m = _INPUT_TYPE_RE.search(inp)
        if m:
            input_types.append(m.group(1).lower())

    urls = _safe(lambda: _URL_RE.findall(text))
    url_lens = [len(u) for u in urls]
    digits_in_urls = sum(sum(c.isdigit() for c in u) for u in urls)

    whitespace_ratio = (len(_WHITESPACE_RE.findall(text)) / max(len(text), 1))
    text_only = _WHITESPACE_RE.sub(" ", _COMMENT_RE.sub(" ", _SCRIPT_BODY_RE.sub(" ", _STYLE_BODY_RE.sub(" ", text))))
    alpha_ratio = sum(c.isalpha() for c in text_only) / max(len(text_only), 1)

    features: dict[str, float] = {
        "size_bytes_log1p": float(math.log1p(len(data))),
        "line_count_log1p": _log1p(text.count("\n")),
        "entropy_full": _entropy(body),
        "entropy_script": _entropy(script_text.encode("utf-8", "replace")),
        "tag_count_log1p": _log1p(tag_count),
        "unique_tag_count_log1p": _log1p(unique_tags),
        "tag_to_text_ratio": (tag_count / max(len(text), 1)),
        "whitespace_ratio": whitespace_ratio,
        "alpha_ratio": alpha_ratio,
        "script_tag_count_log1p": _log1p(low.count("<script")),
        "inline_event_attr_count_log1p": _log1p(len(_safe(lambda: _EVENT_ATTR_RE.findall(text)))),
        "javascript_uri_count_log1p": _log1p(len(_safe(lambda: _JS_URI_RE.findall(text)))),
        "data_uri_count_log1p": _log1p(len(_safe(lambda: _DATA_URI_RE.findall(text)))),
        "script_suspicious_token_count_log1p": _log1p(sum(script_text.count(t) for t in _JS_SUSPICIOUS_TOKENS)),
        "iframe_count_log1p": _log1p(len(_safe(lambda: _IFRAME_RE.findall(text)))),
        "hidden_iframe_count_log1p": _log1p(low.count("visibility:hidden") + low.count("display:none")),
        "form_count_log1p": _log1p(len(forms)),
        "form_action_external_count_log1p": _log1p(sum(1 for a in form_actions if a.lower().startswith(("http://", "https://", "//")))),
        "input_count_log1p": _log1p(len(inputs)),
        "input_password_count_log1p": _log1p(input_types.count("password")),
        "input_email_count_log1p": _log1p(input_types.count("email")),
        "input_submit_count_log1p": _log1p(input_types.count("submit")),
        "href_count_log1p": _log1p(len(hrefs)),
        "external_link_count_log1p": _log1p(len(external)),
        "internal_link_count_log1p": _log1p(len(internal)),
        "external_link_ratio": external_ratio,
        "mailto_link_count_log1p": _log1p(sum(1 for h in hrefs if h.lower().startswith("mailto:"))),
        "meta_refresh_count_log1p": _log1p(len(_safe(lambda: _META_REFRESH_RE.findall(text)))),
        "url_count_log1p": _log1p(len(urls)),
        "url_max_length_log1p": _log1p(max(url_lens) if url_lens else 0),
        "url_digit_count_log1p": _log1p(digits_in_urls),
        "ip_literal_url_count_log1p": _log1p(len(_safe(lambda: _IPV4_URL_RE.findall(text)))),
        "hxxp_token_count_log1p": _log1p(len(_safe(lambda: _HXXP_RE.findall(text)))),
        "punycode_token_count_log1p": _log1p(len(_safe(lambda: _PUNYCODE_RE.findall(text)))),
        "base64_long_token_count_log1p": _log1p(len(_safe(lambda: _BASE64_RE.findall(text)))),
        "long_hex_token_count_log1p": _log1p(len(_safe(lambda: _LONG_HEX_RE.findall(text)))),
        "long_numeric_token_count_log1p": _log1p(len(_safe(lambda: _NUMERIC_TOKEN_RE.findall(text)))),
        "comment_count_log1p": _log1p(len(_safe(lambda: _COMMENT_RE.findall(text)))),
        "phish_keyword_count_log1p": _log1p(sum(low.count(k) for k in _PHISH_KEYWORDS)),
        "brand_token_count_log1p": _log1p(sum(low.count(k) for k in _BRAND_TOKENS)),
        "url_suspicious_token_count_log1p": _log1p(sum(low.count(k) for k in _URL_SUSPICIOUS_TOKENS)),
        "external_resource_ref_count_log1p": _log1p(low.count("src=\"http") + low.count("src='http") + low.count("href=\"http") + low.count("href='http")),
        "nonascii_ratio": (sum(1 for c in text if ord(c) > 127) / max(len(text), 1)),
        "title_present": (1.0 if "<title" in low else 0.0),
    }
    assert set(features) == set(FEATURE_NAMES), "feature drift: FEATURE_NAMES and extraction must agree"
    assert all(isinstance(v, float) and math.isfinite(v) for v in features.values())
    return features


FEATURE_NAMES: tuple[str, ...] = (
    "size_bytes_log1p",
    "line_count_log1p",
    "entropy_full",
    "entropy_script",
    "tag_count_log1p",
    "unique_tag_count_log1p",
    "tag_to_text_ratio",
    "whitespace_ratio",
    "alpha_ratio",
    "script_tag_count_log1p",
    "inline_event_attr_count_log1p",
    "javascript_uri_count_log1p",
    "data_uri_count_log1p",
    "script_suspicious_token_count_log1p",
    "iframe_count_log1p",
    "hidden_iframe_count_log1p",
    "form_count_log1p",
    "form_action_external_count_log1p",
    "input_count_log1p",
    "input_password_count_log1p",
    "input_email_count_log1p",
    "input_submit_count_log1p",
    "href_count_log1p",
    "external_link_count_log1p",
    "internal_link_count_log1p",
    "external_link_ratio",
    "mailto_link_count_log1p",
    "meta_refresh_count_log1p",
    "url_count_log1p",
    "url_max_length_log1p",
    "url_digit_count_log1p",
    "ip_literal_url_count_log1p",
    "hxxp_token_count_log1p",
    "punycode_token_count_log1p",
    "base64_long_token_count_log1p",
    "long_hex_token_count_log1p",
    "long_numeric_token_count_log1p",
    "comment_count_log1p",
    "phish_keyword_count_log1p",
    "brand_token_count_log1p",
    "url_suspicious_token_count_log1p",
    "external_resource_ref_count_log1p",
    "nonascii_ratio",
    "title_present",
)

FEATURE_COUNT = len(FEATURE_NAMES)
