#!/usr/bin/env python
"""Repair oscrypto 1.3.0's OpenSSL version regex so it works on Linux.

The problem
-----------
``malguard.ml.universal_features`` lazily imports ``thrember`` to build the
EMBER2024 feature vector for a PE file. ``thrember`` imports ``signify`` for
Authenticode parsing, and ``signify`` imports ``oscrypto``. On Linux,
``oscrypto/util.py`` selects the OpenSSL backend unconditionally --

    if sys.platform == 'darwin':  from ._mac.util import rand_bytes
    elif sys.platform == 'win32':  from ._win.util import rand_bytes
    else:                          from ._openssl.util import rand_bytes

-- so there is no environment variable, config file or backend flag that avoids
the system libcrypto on Linux. ``oscrypto/_openssl/_libcrypto_cffi.py`` then
detects the library version with::

    re.search(r'\\b(\\d\\.\\d\\.\\d[a-z]*)\\b', version_string)

which requires a SINGLE-DIGIT patch version. Debian bookworm ships OpenSSL
3.0.22, so the engine matches ``3.0.2``, ``[a-z]*`` matches nothing, and the
trailing ``\\b`` fails because the next character is ``2`` -- a word character.
The match returns ``None`` and oscrypto raises::

    LibraryNotFoundError: Error detecting the version of libcrypto

This is not a packaging mistake that better flags can fix: ``oscrypto`` 1.3.0 is
the final release (January 2021) and is unmaintained, so there is no upstream
fix to pull. The only alternatives are downgrading OpenSSL to a version old
enough to have a single-digit patch -- trading a real CVE exposure in a malware
analysis product for a version-parsing convenience -- or correcting the regex.

Why this is safe here
---------------------
The replacement only widens the accepted version syntax from ``3 digits`` to
``one or more digits`` per component. It cannot change which library is opened:
the path still comes from ``oscrypto._ffi.get_library`` and is still dlopened
through cffi. Nothing is loosened about certificate validation, signature
checking or key handling -- those are unaffected by how the version string is
parsed.

The other two oscrypto backends are untouched. ``_mac`` and ``_win`` are not
patched, and the Windows development environment never reaches this code because
``util.py`` takes the ``_win`` branch there, so the test environment and the
image behave identically for every path the test suite exercises.

Scope and maintenance
---------------------
Only the two ``_openssl`` loaders are touched. The script is idempotent: a
second run reports "already applied" and exits 0. ``--check`` asserts the fix is
present without writing, which is how the image build and the regression test
both confirm it.

The image therefore does not match ``requirements.lock.txt`` byte for byte. That
is deliberate and is recorded in docs/deployment/SECURITY_LIMITATIONS.md and
docs/deployment/DOCKER_DEPLOYMENT.md; deleting this patch reintroduces a silent
failure in which every PE analysis yields an empty feature vector instead of
raising, because ``extract_raw_features`` catches the exception and returns {}.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# The three version components as they appear in oscrypto's own source text,
# which is itself an escaped non-raw string literal.
OLD_PATTERN = r"\\d\\.\\d\\.\\d"
NEW_PATTERN = r"\\d+\\.\\d+\\.\\d+"

RELATIVE_TARGETS = (
    Path("oscrypto/_openssl/_libcrypto_cffi.py"),
    Path("oscrypto/_openssl/_libcrypto_ctypes.py"),
)

#: Version strings the patched regex must accept and the ones it must not.
ACCEPT = (
    "OpenSSL 3.0.22 25 Aug 2026",  # Debian bookworm today; the reported failure
    "OpenSSL 3.0.7 20 Sep 2022",  # single-digit patch: already worked before
    "OpenSSL 1.1.1n  31 Mar 2020",  # letter suffix: already worked before
    "OpenSSL 3.0.0 7 sep 2021",
)
REJECT = (
    "OpenSSL",  # no version at all
    "some totally unrelated string",
)


def _regex_now_matches(version_string: str) -> re.Match[str] | None:
    """Run the post-patch regex the way oscrypto does, from the source text."""
    source = NEW_PATTERN
    # The pattern is embedded in a Python string literal in oscrypto's source,
    # so evaluate it exactly as interp would.
    literal = '"' + source.replace('"', '\\"') + '"'
    compiled = re.compile(eval(literal))  # noqa: S307 - fixed literal, no input
    return compiled.search(version_string)


def site_packages() -> Path:
    for entry in sys.path:
        if entry and (Path(entry) / "oscrypto" / "_openssl").is_dir():
            return Path(entry)
    raise SystemExit(
        "FATAL: could not locate the installed oscrypto package on sys.path. "
        "Run this from the environment that has requirements.lock.txt installed."
    )


def check(root: Path) -> int:
    failures = 0
    for rel in RELATIVE_TARGETS:
        target = root / rel
        if not target.is_file():
            print(f"MISSING {rel}")
            failures += 1
            continue
        text = target.read_text(encoding="utf-8")
        if NEW_PATTERN in text:
            print(f"ok (patched) {rel}")
        elif OLD_PATTERN in text:
            print(f"NOT PATCHED {rel}")
            failures += 1
        else:
            print(f"UNRECOGNISED {rel}: neither pattern present")
            failures += 1
    for version in ACCEPT:
        if _regex_now_matches(version) is None:
            print(f"REGEX REGRESSION: patched regex rejects {version!r}")
            failures += 1
    for version in REJECT:
        if _regex_now_matches(version) is not None:
            print(f"REGEX TOO LOOSE: patched regex accepts {version!r}")
            failures += 1
    return failures


def apply(root: Path) -> int:
    changed = 0
    for rel in RELATIVE_TARGETS:
        target = root / rel
        if not target.is_file():
            raise SystemExit(f"FATAL: expected {target} to exist.")
        text = original = target.read_text(encoding="utf-8")
        if NEW_PATTERN in text:
            print(f"already applied: {rel}")
            continue
        occurrences = text.count(OLD_PATTERN)
        if occurrences != 1:
            raise SystemExit(
                f"FATAL: expected exactly 1 occurrence of the version regex in "
                f"{rel}, found {occurrences}. Refusing to patch a file whose "
                f"shape is not the one this script was written against."
            )
        target.write_text(text.replace(OLD_PATTERN, NEW_PATTERN), encoding="utf-8")
        if target.read_text(encoding="utf-8") == original:
            raise SystemExit(f"FATAL: writing {rel} did not change it.")
        print(f"patched: {rel}")
        changed += 1
    print(f"patched {changed} file(s)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify the patch is present; do not write",
    )
    args = parser.parse_args()

    root = site_packages()
    if args.check:
        failures = check(root)
        if failures:
            print(f"FATAL: {failures} problem(s); see messages above.")
            return 1
        print("oscrypto OpenSSL 3 compatibility patch verified")
        return 0
    apply(root)
    return check(root)


if __name__ == "__main__":
    raise SystemExit(main())
