"""Redaction for public surfaces (API, dashboard, PDF).

Analyses run against files stored under the host's own directories. That
absolute path (and the host user name embedded in it) is internal audit
provenance, not analysis output, and must not be published. The scanner is
deliberately narrow: it rewrites absolute Windows/POSIX file-system paths and
leaves hashes, rule ids, URLs and relative references untouched.

Internal storage keeps the raw path; callers redact only at the presentation
boundary.
"""

from __future__ import annotations

import re
from typing import Any

#: Windows drive-absolute path. Character class stops at separators that
#: cannot occur inside an ordinary path, so trailing prose is not swallowed.
_WIN_PATH_RE = re.compile(
    r"(?i)\b[A-Za-z]:\\[A-Za-z0-9 _.~$%()\[\]{}@#+=\\-]*"
)
#: Common absolute POSIX locations used by Linux/macOS deployments. Keep the
#: preceding-character guard so URL path segments (for example
#: https://example.com/tmp/file) are not mistaken for host filesystem paths.
_POSIX_ABSOLUTE_RE = re.compile(
    r"(?<![A-Za-z0-9_.:/])/(?:home|Users|tmp|var|opt|srv|mnt|app|workspace|root|etc|usr|run|data)/"
    r"[A-Za-z0-9._~\- ]+(?:/[A-Za-z0-9._~\- ]+)*"
)


def _replace(match: re.Match[str]) -> str:
    path = match.group(0).strip()
    base = re.split(r"[\\/]", path)[-1] if path else ""
    return f"<local>/{base}" if base else "<local-path>"


def redact_host_paths(value: str) -> str:
    """Redact absolute host paths and embedded user names from one string."""
    redacted = _WIN_PATH_RE.sub(_replace, value)
    return _POSIX_ABSOLUTE_RE.sub(_replace, redacted)


def redact_paths(value: Any) -> Any:
    """Recursively redact string values in dicts/lists; return other values."""
    if isinstance(value, str):
        return redact_host_paths(value)
    if isinstance(value, dict):
        return {key: redact_paths(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_paths(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_paths(item) for item in value)
    return value
