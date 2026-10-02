#!/usr/bin/env python
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

_project_root = Path(__file__).parent.absolute()

# Auto-detect and re-execute inside the project venv
_venv_python = _project_root / ".venv" / "Scripts" / "python.exe"
if _venv_python.is_file() and sys.executable.lower() != str(_venv_python).lower():
    print(f"Re-executing with: {_venv_python}")
    sys.exit(subprocess.run([str(_venv_python), __file__, *sys.argv[1:]]).returncode)

if str(_project_root) not in sys.path:
    sys.path.insert(0, str(_project_root))

try:
    import uvicorn

    from config.settings import settings
except ImportError as e:
    print(f"ERROR: {e}")
    print(f"Project root: {_project_root}")
    print(f"Python: {sys.executable}")
    print("Try activating the virtual environment: .venv\\Scripts\\activate")
    sys.exit(1)

if __name__ == "__main__":
    host = settings.host
    port = settings.port
    reload = settings.debug

    print("  MalGuard AI  ".center(60, "="))
    print(f"  http://{host}:{port}  ".center(60, "="))
    print(f"  Dashboard: http://{host}:{port}/dashboard  ".center(60, "="))
    print(f"  API docs:  http://{host}:{port}/docs  ".center(60, "="))
    print("=" * 60)

    uvicorn.run(
        "malguard.api.server:app",
        host=host,
        port=port,
        reload=reload,
    )
