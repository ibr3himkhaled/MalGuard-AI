"""Development entrypoint.

Kept for `uvicorn main:app` and for the test suite's unauthenticated-client
checks. Production does not run this module: the container's entrypoint is
``python -m malguard.api.server_entry``, which forces migration off, prints the
resolved database target, and serves a single worker without ``--reload``.

``app`` is re-exported deliberately even though nothing here references it. The
name is the import path every external caller uses, and a linter cannot tell the
difference between an unused import and an unused export.
"""

from __future__ import annotations

import uvicorn

from config.settings import settings
from malguard.api.server import app

__all__ = ["app"]

if __name__ == "__main__":
    uvicorn.run(
        "malguard.api.server:app",
        host=settings.host,
        port=settings.port,
        reload=settings.debug,
    )
