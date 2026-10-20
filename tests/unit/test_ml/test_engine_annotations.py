"""Guarantee that MalGuard's engine module annotations always resolve.

Regression (found by Ruff F821 / mypy ``name-defined``): ``malguard.ml.engine``
used ``Any`` inside the annotations of ``_registered_schemas`` without ever
importing it. With ``from __future__ import annotations`` in force the module
imports fine, so nothing caught it at runtime -- until a caller (mypy, an
IDE, or anything touching ``typing.get_type_hints``) actually evaluated the
annotation and hit ``NameError: Any``.

The test deliberately evaluates the annotations for real instead of trusting
the import, which is the exact operation that failed.
"""

from __future__ import annotations

import inspect
import typing

from malguard.ml import engine


def test_engine_module_annotations_resolve() -> None:
    """Every annotation ``engine`` declares must evaluate without NameError."""
    for name, obj in inspect.getmembers(engine, inspect.isfunction):
        if obj.__module__ != engine.__name__:
            continue
        # Fails with ``NameError: name 'Any' is not defined`` when an
        # annotation references a name the module never imported.
        typing.get_type_hints(obj)
