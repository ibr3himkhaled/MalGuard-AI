"""Create a MalGuard administrator from the command line.

This is the recommended first-run path: it works with the HTTP setup endpoint
disabled, and it never puts a password on a command line where it would be
kept in shell history.

    python -m malguard.security.create_admin
    python -m malguard.security.create_admin --username analyst --role analyst

Passwords are entered interactively (hidden input) unless ``--password-stdin``
is used, and are only ever persisted as Argon2id hashes.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from getpass import getpass as _hidden_prompt

from config.settings import settings
from malguard.common.utils.logger import get_logger, setup_logging
from malguard.security.user_store import user_store

logger = get_logger("security.create_admin")


def _read_password(confirm: bool) -> str:
    if sys.stdin.isatty():
        password = _hidden_prompt("Password: ")
        if confirm and password != _hidden_prompt("Confirm password: "):
            raise SystemExit("passwords do not match")
        return password
    print("Password (stdin): ", end="", flush=True)  # noqa: T201 - interactive CLI
    return sys.stdin.readline().rstrip("\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m malguard.security.create_admin",
        description="Create a MalGuard user (recommended first-run step).",
    )
    parser.add_argument("--username", help="Username (prompted when omitted)")
    parser.add_argument(
        "--role",
        choices=("admin", "analyst"),
        default="admin",
        help="Role to grant (default: admin)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Create the user even if other users already exist",
    )
    args = parser.parse_args(argv)

    setup_logging()
    print(f"MalGuard user store: {settings.users_path}")  # noqa: T201 - interactive CLI

    username = args.username
    if not username:
        try:
            username = input("Username: ").strip()
        except EOFError:
            print("No username supplied; nothing to do.", file=sys.stderr)  # noqa: T201
            return 2

    existing = user_store.count()
    if existing and not args.force:
        print(  # noqa: T201 - interactive CLI
            f"{existing} user(s) already exist. Re-run with --force to add another.",
            file=sys.stderr,
        )
        return 1

    try:
        user_store.validate_username(username)
        password = _read_password(confirm=True)
        user_store.validate_password(password)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)  # noqa: T201 - interactive CLI
        return 2

    user = user_store.create(username, password, args.role)

    # A fingerprint of the *stored* hash is printed so the operator can confirm
    # which record landed on disk -- never the hash itself, and never the
    # password. Hashing the password again here would print a digest that
    # correlates with nothing.
    stored = (user_store.get(user["id"]) or {}).get("password_hash", "")
    fingerprint = hashlib.sha256(stored.encode("utf-8")).hexdigest()[:16]
    print(  # noqa: T201 - interactive CLI
        f"created {args.role} '{user['username']}' (id {user['id'][:8]}..., "
        f"argon2id hash fingerprint {fingerprint})"
    )
    print("Store the password now; it cannot be recovered from the store.")  # noqa: T201
    return 0


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    raise SystemExit(main())
