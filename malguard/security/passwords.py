"""Password hashing for MalGuard.

Argon2id is used through the maintained ``argon2-cffi`` bindings. The
parameters are the OWASP Password Storage Cheat Sheet recommendation for
Argon2id (m = 19456 KiB, t = 2, p = 1), which keeps a login well under 50 ms
while remaining memory-hard.

Nothing here ever handles a stored plaintext password: callers pass the raw
password straight in and only the encoded hash leaves this module.
"""

from __future__ import annotations

import threading

from argon2 import PasswordHasher
from argon2.exceptions import (
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)

#: OWASP-recommended Argon2id parameters.
_TIME_COST = 2
_MEMORY_COST = 19456  # KiB
_PARALLELISM = 1
_HASH_LEN = 32
_SALT_LEN = 16

_hasher = PasswordHasher(
    time_cost=_TIME_COST,
    memory_cost=_MEMORY_COST,
    parallelism=_PARALLELISM,
    hash_len=_HASH_LEN,
    salt_len=_SALT_LEN,
)

_dummy_lock = threading.Lock()
_dummy_hash: str | None = None


def hash_password(password: str) -> str:
    """Return a self-describing Argon2id hash. Raises on an empty password."""
    if not password:
        raise ValueError("password must not be empty")
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Constant-behaviour verification.

    A malformed or unknown hash returns ``False`` instead of raising, and a
    missing user is verified against a throw-away hash by the caller so that
    "no such user" and "wrong password" cost the same wall-clock time.
    """
    if not password_hash or not password:
        return False
    try:
        return bool(_hasher.verify(password_hash, password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False
    except Exception:  # noqa: BLE001 - never let a bad hash 500 a login
        return False


def needs_rehash(password_hash: str) -> bool:
    """True when the stored hash predates the current parameters."""
    try:
        return bool(_hasher.check_needs_rehash(password_hash))
    except Exception:  # noqa: BLE001
        return True


def dummy_verify() -> None:
    """Burn the same CPU as a real verification for an unknown username."""
    global _dummy_hash
    with _dummy_lock:
        if _dummy_hash is None:
            _dummy_hash = hash_password("malguard-timing-equaliser")
    verify_password(_dummy_hash, "malguard-timing-equaliser")
