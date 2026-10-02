"""Generate a value suitable for ``MALGUARD_SECRET_KEY``.

    python -m malguard.security.generate_secret

Prints one 64-character URL-safe token. It is written to stdout only -- never
to the log file, never to an argument list -- so it cannot end up in shell
history. Paste it into ``.env`` and keep that file out of version control.
"""

from __future__ import annotations

import argparse
import secrets
import sys

#: Matches ``config.settings.MIN_SECRET_LENGTH`` with room to spare.
DEFAULT_BYTES = 48


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m malguard.security.generate_secret",
        description="Generate a random MALGUARD_SECRET_KEY value.",
    )
    parser.add_argument(
        "--bytes",
        type=int,
        default=DEFAULT_BYTES,
        help=f"Entropy in bytes (default {DEFAULT_BYTES}, ~{DEFAULT_BYTES * 8} bits)",
    )
    args = parser.parse_args(argv)
    if args.bytes < 32:
        print("error: --bytes must be at least 32", file=sys.stderr)  # noqa: T201
        return 2
    print(secrets.token_urlsafe(args.bytes))  # noqa: T201 - CLI output by design
    return 0


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    raise SystemExit(main())
