"""Settings and database-target resolution.

A package directory with an ``__init__.py`` like every other one in the tree. It
was previously an implicit namespace package, which imports fine at runtime but
gives mypy two candidate module names for ``config/settings.py`` ("settings" and
"config.settings") and aborts the whole run with "Source file found twice under
different module names" before it checks anything.

This is not installed into site-packages: ``pyproject.toml`` declares
``include = ["malguard*"]``. ``config`` is importable because the repository root
is on the path -- in development as the working directory, in the image because
``PYTHONPATH=/srv/app``. That is a deliberate, already-odd arrangement, called
out in docs/deployment/DOCKER_DEPLOYMENT.md; adding this file does not change it.
"""
