# Windows Desktop Build

MalGuard ships as a per-user Windows installer:

- `MalGuard-Setup.exe` installs the Tauri host (`MalGuard.exe`) and the frozen
  backend (`backend\MalGuardBackend.exe`).
- The host starts the backend on `127.0.0.1` with a free dynamic port, waits
  for a real `/api/v1/health/live` response, then loads the React console from
  that backend so cookies, CSRF, and relative API paths stay same-origin.
- Mutable data lives under `%LOCALAPPDATA%\MalGuard`, separate from the
  install directory (`%LOCALAPPDATA%\MalGuard Desktop` on a default per-user
  install). Reinstalling or uninstalling the app does not delete that data.

## Prerequisites

| Tool | Version | Notes |
|------|---------|-------|
| Windows | 10/11 x64 | WebView2 runtime; the installer bootstraps it when missing. |
| Python | 3.12 x64 | Builds the venv and the frozen backend. |
| Node.js | >= 22.12 | Builds the React console. |
| Rust | stable (1.77+) | Builds the Tauri host; install from <https://rustup.rs>. |
| Network | at build time | PyPI, npm, crates.io, and Tauri's NSIS download. |

The build machine does **not** need Java to produce the installer. Java is
required only at runtime for APK analysis (see below).

## Reproducible environment

From the repository root:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip

# The lock is a full closure; install it without dependency resolution.
# pymisp 3.0.0 declares python-dateutil>=3.0.0, which does not exist, so a
# resolver-enabled install cannot succeed. The missing real dependencies are
# pinned in packaging\requirements-build.txt.
.\.venv\Scripts\python.exe -m pip install -r requirements.lock.txt --no-deps
.\.venv\Scripts\python.exe -m pip install -r packaging\requirements-build.txt
.\.venv\Scripts\python.exe -m pip install -e . --no-deps
```

`pyproject.toml` also omits `dnfile` and `tldextract`, which shipped modules
import directly; they are pinned in `packaging\requirements-build.txt`.

## One-command build

```powershell
powershell -ExecutionPolicy Bypass -File packaging\build_desktop.ps1
```

The script:

1. checks that the venv, Node, npm, and Rust are present;
2. installs the build-only dependency closure;
3. runs `npm ci` (first time) and `npm run build` in `frontend\`;
4. generates `desktop\icons\32x32.png`, `128x128.png`, and `icon.ico`;
5. freezes the backend with `packaging\malguard_backend.spec`;
6. stages `models\` in `dist\desktop-models\`, gzipping the 1.4 GB forest so
   the installer payload stays under NSIS's ~2 GB datablock limit;
7. builds the Tauri NSIS installer;
8. copies the installer to `dist\desktop\MalGuard-Setup.exe` and writes
   `dist\desktop\build-manifest.json` (sizes and SHA-256 hashes).

Useful switches: `-SkipFrontend`, `-SkipBackend`, `-SkipDesktop`.

## Verify

```powershell
# Bundle contents, hashes, and a disposable frozen-backend smoke test:
powershell -ExecutionPolicy Bypass -File packaging\verify_desktop.ps1

# Silent install, launch, health/SPA check, graceful close, no orphans;
# optionally reinstall and uninstall while preserving data:
powershell -ExecutionPolicy Bypass -File packaging\smoke_installed.ps1
powershell -ExecutionPolicy Bypass -File packaging\smoke_installed.ps1 -Reinstall -Uninstall
```

Results are written next to the artifacts as `verify-result.json`,
`smoke-result.json` (in the temporary data directory), and
`smoke-installed.json`.

## What is bundled

- `backend\MalGuardBackend.exe` and `_internal\` with the Python runtime,
  FastAPI app, Alembic migrations, dashboard templates/static, report fonts,
  and the built React console.
- `models\` (the real ML artifacts and sidecars; ~1.4 GB). NSIS's solid
  datablock addresses the whole payload with signed 31-bit offsets, so the raw
  payload must stay under ~2 GB. The 1.4 GB forest is shipped as
  `random_forest_v1.0.joblib.gz` (~0.4 GB); the host expands it byte-for-byte to
  `models\random_forest_v1.0.joblib` on first launch and deletes the archive.
  The model's sidecar digest still matches, because expansion is lossless.
- APK runtime assets: apktool jar (2.9.3 and 3.0.3), the active
  `apk_candidate_v0.3.0` artifact and sidecar in `models\`, LAMDA
  vocabulary/feature mapping, and the extractor/vectorizer modules.
- The PowerShell script candidate (`models\powershell_candidate_v0.1.0.joblib`
  and its sidecar).
- The ATT&CK STIX dataset (`enterprise-attack.json`, ~52 MB).
- `libmagic` (`libmagic.dll` + `magic.mgc`) and the `signify`/`mscerts`
  Authenticode trust data.
- capa v10.0.0 and its rule tree, when present in the source tree. They are
  placed at `_internal\capa` and `_internal\capa-rules` rather than under the
  original `experiments\...` path, which exceeds the 260-character NSIS
  source-path limit.

Not bundled: `.env`, databases, logs, uploads, `datasets\`, `experiments\`
outside the curated APK assets, `.venv`, and `node_modules`.

## APK analysis and Java

Android APK analysis shells out to `java -jar apktool.jar`. A Java runtime is
**not** bundled: licensing and size make that an explicit operator choice.
Install a JRE (8 or newer) and make sure `java` (or `java.exe`) is on the
`PATH` of the user who launches MalGuard. The extractor invokes `java`
directly; setting only `JAVA_HOME` is not enough. If Java is absent, APK
analysis fails with a visible error from the extractor; it is never silently
disabled and other file types are unaffected.

## Data locations

| Path | Contents |
|------|----------|
| `%LOCALAPPDATA%\MalGuard\database` | SQLite database (`malguard.db`) |
| `%LOCALAPPDATA%\MalGuard\storage\uploads` | Uploaded samples |
| `%LOCALAPPDATA%\MalGuard\storage\quarantine` | Quarantined samples |
| `%LOCALAPPDATA%\MalGuard\storage\retained-samples` | Retention store |
| `%LOCALAPPDATA%\MalGuard\logs` | `desktop.log`, `backend.log`, `backend.err.log` |
| `%LOCALAPPDATA%\MalGuard\reports` | Generated reports |
| `%LOCALAPPDATA%\MalGuard\temp` | Worker working directory |
| `%LOCALAPPDATA%\MalGuard\config` | Locally generated secret key |

All of these survive a normal reinstall and uninstall.

## Security boundaries

- The backend binds only to `127.0.0.1` and trusts no proxy headers.
- The webview loads the app from the backend, so no cross-origin bridge or
  loosened CSP is introduced.
- Authentication, CSRF, session, ownership, and authorization code is
  unchanged. `MALGUARD_COOKIE_SECURE=false` is set only because loopback HTTP
  cannot set Secure cookies.
- `POST /__desktop/shutdown` returns 404 unless `MALGUARD_DESKTOP_TOKEN` is
  set, requires that per-launch token in a header, and compares it in constant
  time. It only asks Uvicorn to drain; it is not an auth bypass.
- The host assigns the backend to a Windows job object with
  `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so worker processes die with the app.
- Closing the window requests a graceful drain, waits up to 45 seconds, then
  terminates the process tree as a fallback.

## Troubleshooting

- **Window shows a backend error.** Read
  `%LOCALAPPDATA%\MalGuard\logs\backend.err.log` and `desktop.log`.
- **Health never becomes ready.** Confirm `models\` exists in the install
  directory and that the database is writable under `%LOCALAPPDATA%`.
- **APK upload fails with a Java error.** Install a JRE and confirm
  `java -version` works in the same user session.
- **Port already in use.** The host asks the OS for a free port; if startup
  still fails, another process may be exhausting ephemeral ports. Restart the
  app and inspect the logs.
- **Uninstall left data behind.** That is deliberate. Delete
  `%LOCALAPPDATA%\MalGuard` manually to remove all user data.
