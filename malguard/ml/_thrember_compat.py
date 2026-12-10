"""Compatibility alias for the recovered EMBER2024 ``thrember`` package.

``thrember`` (the frozen reference extractor in ``artifacts/``) imports
``SignedPEFile`` from the ``signify.authenticode`` package root. The pinned
``signify`` 0.9.x keeps the class in ``signify.authenticode.signed_file`` and
no longer re-exports it, so importing the reference fails before any feature
runs. Restore the public alias; no signature-verification behaviour changes.

This is a name-only compatibility shim for an optional reference dependency.
If ``signify`` changes again, the alias simply does not install and the caller
keeps its existing failure behaviour.
"""

from __future__ import annotations


def ensure_thrember_compat() -> None:
    """Expose ``signify.authenticode.SignedPEFile`` when the class exists."""
    try:
        import signify.authenticode as authenticode
    except Exception:  # noqa: BLE001 - signify is optional
        return
    if hasattr(authenticode, "SignedPEFile"):
        return
    try:
        from signify.authenticode.signed_file import SignedPEFile
    except Exception:  # noqa: BLE001 - nothing to restore
        return
    setattr(authenticode, "SignedPEFile", SignedPEFile)


__all__ = ["ensure_thrember_compat"]
