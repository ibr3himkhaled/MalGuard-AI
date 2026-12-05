# Windows Desktop Packaging Implementation Plan

> **For agentic workers:** Execute this plan inline. Steps use checkbox (`- [ ]`) syntax for tracking. The user explicitly asked for independent execution, so do not pause for per-task approval.

**Goal:** Ship `MalGuard-Setup.exe`, which installs a self-contained `MalGuard.exe` that starts the existing FastAPI backend on loopback, serves the existing React console, and launches analysis workers with no Python/Node/manual step.

**Architecture:** PyInstaller one-folder backend (`MalGuardBackend.exe`) plus Tauri 2 shell (`MalGuard.exe`). Tauri owns the backend process, assigns it to a Windows job object, waits for `/api/v1/health/live`, then loads the SPA from the backend so cookies and CSRF stay same-origin. Install files live under the per-user install directory; mutable data lives under `%LOCALAPPDATA%\MalGuard`.

**Tech Stack:** Python 3.12, FastAPI, Uvicorn, PyInstaller, Tauri 2 / Rust, NSIS, PowerShell 5.1, Vite build output.

**Spec:** User request in this session (packaging requirements, security constraints, git safety).

## Global Constraints

- Never rewrite MalGuard. Integrate the existing backend, analyzers, ML, YARA/capa, APK, workers, auth, CSRF, and SPA.
- Bind the backend to `127.0.0.1` only, on a free dynamic port.
- Use real health checks, bounded readiness timeouts, graceful shutdown, and no orphan Python/Java/worker processes.
- Never weaken authentication, CSRF, session, ownership, or authorization checks.
- Keep install files separate from user data. Preserve `%LOCALAPPDATA%\MalGuard` on upgrade and uninstall.
- Bundle runtime model files and native dependencies. Do not package `.env`, databases, logs, credentials, or development environments.
- If Java/APKTool cannot be bundled, fail visibly and document the optional mechanism; never silently disable APK analysis.
- Build scripts must be reproducible PowerShell, with one command for the full build.
- Output installers to `dist/desktop/`.
- Git: do not reset, clean, restore, checkout, commit, push, or stage unrelated files. No `git add .`/`-A`.
- Distinguish honestly between: build succeeded, installer generated, app launched, smoke tests passed, clean-machine verified.

## Review Focus

- Backend startup with a missing/broken database or model directory: must fail visibly, not hang forever or silently run without ML.
- Backend shutdown while an analysis is running: must drain or time out, then leave no worker process behind.
- Loopback port collision and backend crash: the desktop host must report an actionable error, not sit on a blank window.
- Frozen path resolution: templates, static files, migrations, SPA assets, `src/mobile`, and model files must load from the installed layout.
- Upgrade/uninstall: user database, uploads, reports, and settings must survive a normal reinstall or uninstall.

---

### Task 1: Complete the recovered tree and prove the backend runs from source

**Files:**
- Read: `config/settings.py`, `config/database.py`, `malguard/api/server.py`, `malguard/frontend/spa.py`
- Test: `tests/unit/test_execution_pool_frozen.py` (new focused test)
- Runtime: `frontend/dist/assets`, `models/`, `.env` (never packaged)

**Interfaces:**
- Consumes: recovered working tree at `C:\Users\Ibrahim\MalGuard`
- Produces: a source tree that imports and starts the real app with a disposable data directory

- [ ] **Step 1: Copy the missing SPA assets and verify the build output**

```powershell
robocopy D:\MalGuard\frontend\dist\assets C:\Users\Ibrahim\MalGuard\frontend\dist\assets /E /R:2 /W:1
Get-ChildItem frontend\dist\assets -File | Measure-Object
```

Expected: assets directory contains the JS/CSS/font files referenced by `frontend/dist/index.html`.

- [ ] **Step 2: Run the backend import and disposable-start smoke check**

```powershell
$env:MALGUARD_DATA_DIR = "$env:TEMP\malguard-source-smoke\data"
$env:MALGUARD_UPLOAD_DIR = "$env:TEMP\malguard-source-smoke\uploads"
$env:MALGUARD_DATABASE_URL = ""
.\.venv\Scripts\python.exe packaging\backend_entry.py --check-only
```

Expected: command exits 0 and prints the disposable database, model, and upload paths.

- [ ] **Step 3: Add the frozen worker-command test**

```python
def test_frozen_worker_command_uses_executable_flag(monkeypatch):
    import sys
    from malguard.execution.pool import WorkerPool

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert WorkerPool().worker_command == [sys.executable, "--malguard-worker"]
```

Run: `.\.venv\Scripts\python.exe -m pytest tests/unit/test_execution_pool_frozen.py -q`

Expected: PASS.

- [ ] **Step 4: Run the existing focused backend tests that cover startup and security**

```powershell
.\.venv\Scripts\python.exe -m pytest tests/unit/test_api tests/unit/test_security -q
```

Expected: PASS, or only pre-existing skips. Record any failure before changing code.

---

### Task 2: Freeze the backend with PyInstaller

**Files:**
- Create: `packaging/malguard_backend.spec`
- Create: `packaging/requirements-build.txt`
- Modify: `packaging/backend_entry.py` only if frozen path resolution requires it
- Test: `packaging/smoke_backend.ps1`

**Interfaces:**
- Consumes: `packaging/backend_entry.py` with `--host`, `--port`, `--check-only`, `--malguard-worker`
- Produces: `dist/backend/MalGuardBackend.exe` and its one-folder runtime

- [ ] **Step 1: Pin build-only tools**

`packaging/requirements-build.txt` contains the PyInstaller version used for the build. It is not added to the application runtime lock.

- [ ] **Step 2: Write the spec with explicit runtime data**

Include:

```python
datas = [
    ("alembic.ini", "."),
    ("config", "config"),
    ("malguard/dashboard/templates", "malguard/dashboard/templates"),
    ("malguard/dashboard/static", "malguard/dashboard/static"),
    ("malguard/db/migrations", "malguard/db/migrations"),
    ("malguard/report/fonts", "malguard/report/fonts"),
    ("frontend/dist", "frontend/dist"),
    ("src/mobile", "src/mobile"),
]
hiddenimports = collect_submodules("malguard") + collect_submodules("config") + collect_submodules("mobile")
```

Use `Analysis([...], pathex=[repo_root, repo_root / "src"], datas=datas, hiddenimports=hiddenimports)` and a one-folder `COLLECT`.

- [ ] **Step 3: Build and inspect the bundle**

```powershell
.\.venv\Scripts\python.exe -m PyInstaller --noconfirm packaging\malguard_backend.spec
Test-Path dist\backend\MalGuardBackend.exe
```

Expected: `True`; `dist/backend/_internal` contains templates, migrations, frontend assets, fonts, and `src/mobile`.

- [ ] **Step 4: Run the frozen backend against disposable data**

```powershell
.\packaging\smoke_backend.ps1 -BackendExe .\dist\backend\MalGuardBackend.exe
```

Expected: `/api/v1/health/live` returns 200; process stops cleanly; no child Python processes remain.

---

### Task 3: Finish the desktop host

**Files:**
- Modify: `desktop/src/lib.rs`
- Modify: `desktop/tauri.conf.json`
- Test: `desktop/tests/lifecycle.md` or a PowerShell smoke script

**Interfaces:**
- Consumes: `MalGuardBackend.exe`, `models/`, `alembic.ini`, SPA served by the backend
- Produces: `MalGuard.exe`, which launches the backend, loads the SPA, and tears the tree down

- [ ] **Step 1: Resolve bundled resources through Tauri**

Use `app.path().resource_dir()` (or `BaseDirectory::Resource`) to find `backend/` and `models/`; keep the source-tree fallback for development. Do not assume the resource layout is the install root.

- [ ] **Step 2: Pass every runtime path explicitly**

Set `MALGUARD_DATA_DIR`, `MALGUARD_UPLOAD_DIR`, `MALGUARD_QUARANTINE_DIR`, `MALGUARD_RETENTION_DIR`, `MALGUARD_MODEL_DIR`, `MALGUARD_DATASET_DIR`, `MALGUARD_REPORT_DIR`, `MALGUARD_LOG_FILE`, `MALGUARD_ALEMBIC_CONFIG_PATH`, and `MALGUARD_DESKTOP_TOKEN`.

- [ ] **Step 3: Verify the shutdown route is reachable under the security policy**

Request `POST /__desktop/shutdown` with the token. Expected: 200 when the token matches; 403 when it is wrong; 404 when `MALGUARD_DESKTOP_TOKEN` is unset.

- [ ] **Step 4: Build the shell**

```powershell
cd desktop
npx --yes @tauri-apps/cli@2 build
```

Expected: `desktop/target/release/MalGuard.exe` and an NSIS installer under `desktop/target/release/bundle/nsis/`.

---

### Task 4: Build the installer and one-command pipeline

**Files:**
- Create: `packaging/build_desktop.ps1`
- Create: `packaging/verify_desktop.ps1`
- Create: `packaging/make_icons.py`
- Create: `desktop/icons/*`
- Modify: `desktop/tauri.conf.json` resources and NSIS settings

**Interfaces:**
- Consumes: source tree, `.venv`, Node/npm, Rust
- Produces: `dist/desktop/MalGuard-Setup.exe`

- [ ] **Step 1: Generate icons**

Create a square source image from the project name/mark, then generate `32x32.png`, `128x128.png`, and `icon.ico`. No emoji or external brand assets.

- [ ] **Step 2: Make the one-command build**

`build_desktop.ps1` must:

1. Validate Python, Node, Rust, and the frontend build.
2. Install `packaging/requirements-build.txt` if PyInstaller is absent.
3. Build the frozen backend.
4. Build Tauri/NSIS.
5. Copy the installer to `dist/desktop/MalGuard-Setup.exe`.
6. Write `dist/desktop/build-manifest.json` with versions, sizes, and SHA-256 hashes.

- [ ] **Step 3: Make the verifier**

`verify_desktop.ps1` checks the packaged backend health, SPA index, model directory presence, installer existence, and a silent install/launch/uninstall cycle in a temporary per-user location.

---

### Task 5: Install, launch, and smoke-test the packaged app

**Files:**
- Create: `packaging/smoke_installed.ps1`
- Test output: `dist/desktop/smoke-results.json`

- [ ] **Step 1: Run the installer silently**

```powershell
Start-Process -Wait .\dist\desktop\MalGuard-Setup.exe -ArgumentList '/S'
```

Expected: exit code 0 and `MalGuard.exe` present under the per-user install directory.

- [ ] **Step 2: Launch the app and verify the backend**

Launch `MalGuard.exe`, wait for `%LOCALAPPDATA%\MalGuard\logs\desktop.log` to report `backend ready`, then request the health endpoint from the logged port.

Expected: HTTP 200, SPA index contains the app shell, and the data directory exists under `%LOCALAPPDATA%\MalGuard`.

- [ ] **Step 3: Close the app and verify no orphan processes**

Close the window, wait for exit, then check that `MalGuardBackend.exe` and worker processes are gone.

Expected: no matching processes remain after the shutdown timeout.

- [ ] **Step 4: Verify data preservation**

Create a marker file in `%LOCALAPPDATA%\MalGuard\database`, reinstall over the existing install, and confirm the marker still exists.

Expected: marker survives.

---

### Task 6: Document and report

**Files:**
- Create: `docs/desktop/WINDOWS_DESKTOP_BUILD.md`
- Create: `docs/desktop/WINDOWS_DESKTOP_BUILD_REPORT.md`
- Modify: `.gitignore` for desktop build outputs only

- [ ] **Step 1: Document prerequisites, build, install, data locations, uninstall, APK/Java status, troubleshooting, and security boundaries.**

- [ ] **Step 2: Record the honest verification matrix**

Separate: build succeeded, installer generated, app launched, smoke tests passed, clean-machine verified.

- [ ] **Step 3: List every remaining limitation and every command the user must run.**

- [ ] **Step 4: Final self-review of the diff and test outputs.**
