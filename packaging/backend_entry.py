"""Desktop backend entry point (source and frozen).

The desktop host launches this module's frozen form as
``MalGuardBackend.exe``. It has two roles:

* default: run the existing FastAPI application under Uvicorn on the loopback
  address and port supplied by the desktop host;
* ``--malguard-worker``: re-enter the packaged executable as an analysis
  worker. Frozen builds cannot use ``python -m malguard.execution.worker``, so
  ``WorkerPool.worker_command`` passes this flag instead.

Nothing here re-implements the application: it imports the same
``malguard.api.server:app`` used by ``main.py`` and the container entrypoint.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

WORKER_FLAG = "--malguard-worker"

# Source runs: packaging/ is one level below the repository root.
if getattr(sys, "frozen", False):
    if WORKER_FLAG not in sys.argv:
        # Server: runtime paths in the existing APK/experimental code are
        # relative to the repository root, which is _MEIPASS when frozen.
        # Workers keep the parent-provided MALGUARD_WORKER_CWD so they never
        # write into the install directory.
        os.chdir(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
else:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def _run_worker() -> int:
    # Imported only in worker mode so the API stack is not loaded into a
    # process that never serves HTTP.
    from malguard.execution.worker import main as worker_main

    return worker_main()


def _run_server(host: str | None, port: int | None, check_only: bool) -> int:
    import uvicorn

    from config.database import resolve_database
    from config.settings import settings
    from malguard.api.server import app

    if check_only:
        from malguard.mobile import load_v030_model

        resolved = resolve_database()
        apk = load_v030_model()
        print(f"database={resolved.path or resolved.url}")
        print(f"model_dir={settings.model_path}")
        print(f"upload_dir={settings.upload_path}")
        print(f"apk_model={apk.artifact_path.name} profile={apk.artifact_profile}")
        return 0

    config = uvicorn.Config(
        app,
        host=host or settings.host,
        port=port or settings.port,
        log_level=settings.log_level.lower(),
        access_log=True,
        # Loopback, direct: no proxy headers are trusted.
        proxy_headers=False,
        server_header=False,
        # The application's own lifespan drain is 30s; leave room for it.
        timeout_graceful_shutdown=60,
        workers=1,
    )
    server = uvicorn.Server(config)
    # The desktop shutdown route flips this flag instead of raising SIGINT,
    # which a windowless process cannot rely on.
    app.state.uvicorn_server = server
    server.run()
    return 0


def main(argv: list[str] | None = None) -> int:
    # Frozen bundles re-enter this executable for multiprocessing children,
    # used by the LAMDA APK extractor. Must run before argument parsing.
    import multiprocessing

    multiprocessing.freeze_support()

    if WORKER_FLAG in sys.argv:
        return _run_worker()

    parser = argparse.ArgumentParser(description="MalGuard desktop backend")
    parser.add_argument("--host", default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args(argv)
    return _run_server(args.host, args.port, args.check_only)


if __name__ == "__main__":
    os.environ.setdefault("PYTHONUNBUFFERED", "1")
    sys.exit(main())
