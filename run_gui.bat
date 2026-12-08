@echo off
REM ============================================================================
REM  MalGuard AI - start the app for GUI testing.
REM
REM  One FastAPI app serves both the JSON API and the compiled React console.
REM  This launcher builds frontend\dist before starting the server; otherwise
REM  the app falls back to the legacy Jinja templates.
REM  Node.js >=22.12.0 and npm are required for the local React build.
REM
REM  This script deliberately does NOT migrate the database. server_entry
REM  force-sets migrate_on_startup=False precisely because a boot-time
REM  "alembic upgrade head" rewrote the production database on 2026-09-29.
REM  Migration stays a separate, explicit, reversible operation - README.md.
REM
REM  One durable data directory: %%LOCALAPPDATA%%\MalGuard\database, the same
REM  location the packaged desktop app uses (desktop/src/lib.rs) and the
REM  platform default in config/database.py. It is set only when the caller has
REM  not configured MALGUARD_DATA_DIR, so an explicit value still wins. A
REM  configured MALGUARD_DATABASE_URL is likewise left alone: the launcher must
REM  not silently override an operator's choice.
REM
REM  Usage:   run_gui.bat          start on 127.0.0.1:8000 and open a browser
REM           run_gui.bat 9000     start on a different port
REM
REM  Opens the sign-up form when no account exists yet, and the sign-in form
REM  once one does. It never creates an account: the first administrator is
REM  made in the browser, from the /signup page.
REM ============================================================================

setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"

REM --- 0. the one durable data directory for every GUI launch ---------------
if not defined LOCALAPPDATA (
    echo  [X] LOCALAPPDATA is not set, so the durable GUI data directory cannot
    echo      be resolved. It is: %%LOCALAPPDATA%%\MalGuard\database
    echo.
    pause
    exit /b 1
)
if not defined MALGUARD_DATA_DIR (
    set "MALGUARD_DATA_DIR=%LOCALAPPDATA%\MalGuard\database"
)
if not exist "%MALGUARD_DATA_DIR%" mkdir "%MALGUARD_DATA_DIR%" >nul 2>&1
if not exist "%MALGUARD_DATA_DIR%" (
    echo  [X] Could not create the data directory:
    echo      %MALGUARD_DATA_DIR%
    echo.
    pause
    exit /b 1
)

set "PORT=%~1"
if "%PORT%"=="" set "PORT=8000"

set "PY=%~dp0.venv\Scripts\python.exe"
set "URL=http://127.0.0.1:%PORT%/"

echo.
echo  MalGuard AI - GUI test run
echo  ==========================================================
echo.

REM --- 1. the virtualenv ---------------------------------------------------
if not exist "%PY%" (
    echo  [X] Virtualenv not found: %PY%
    echo.
    echo      Create it first:
    echo        python -m venv .venv
    echo        .venv\Scripts\pip install -r requirements-toolchain.txt
    echo        .venv\Scripts\pip install -r requirements.lock.txt
    echo        .venv\Scripts\pip install -e .
    echo.
    pause
    exit /b 1
)

REM --- 2. build the React console used by the local FastAPI server -----------
REM  Docker builds this asset in its image. A source-tree launch needs the
REM  equivalent local build; otherwise register_spa() falls back to Jinja.
REM  Clear an inherited rollback switch so this launcher consistently starts
REM  the current React UI. Other deployment entrypoints keep their rollback.
set "MALGUARD_FRONTEND_LEGACY="
echo  Preparing the React console...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\ensure_frontend_build.ps1"
if errorlevel 1 (
    echo.
    echo  [X] The React console could not be built. Fix the error above and retry.
    echo.
    pause
    exit /b 1
)
if not exist "%~dp0frontend\dist\index.html" (
    echo  [X] frontend\dist\index.html is missing after the build.
    echo.
    pause
    exit /b 1
)

REM --- 3. can it start at all? --------------------------------------------
"%PY%" -X utf8 -c "import malguard.api.server" >nul 2>&1
if errorlevel 1 (
    echo  [X] The app cannot be imported. Try:
    echo        .venv\Scripts\pip install -e .
    echo.
    echo      Full error:
    "%PY%" -X utf8 -c "import malguard.api.server"
    echo.
    pause
    exit /b 1
)

REM --- 4. is the port already taken? ---------------------------------------
"%PY%" -X utf8 -c "import socket,sys;s=socket.socket();r=s.connect_ex(('127.0.0.1',%PORT%));s.close();sys.exit(0 if r else 1)"
if errorlevel 1 (
    echo  [!] Something is already listening on port %PORT%.
    echo      Close it, or re-run on a different port:  run_gui.bat 9000
    echo.
    pause
    exit /b 1
)

REM --- 5. show which database this will open -------------------------------
REM  A switch being set is not evidence that it took effect, so the resolved
REM  target is printed rather than assumed. Read the path before trusting it.
echo  [1/3] Resolved database target and schema status:
echo.
"%PY%" -X utf8 -m malguard.api.server_entry --check-only --port %PORT%
echo.

REM --- 6. is there an account to log in with? ------------------------------
REM  data\users.json holds the accounts; an empty list is the literal
REM  '"users": []' with a space after the colon, which is what the search
REM  matches. With no account there is nothing to sign in to, so the browser
REM  opens on the sign-up form instead of the sign-in form.
set "NEEDSUSER="
if not exist "%MALGUARD_DATA_DIR%\users.json" set "NEEDSUSER=1"
if not defined NEEDSUSER findstr /C:"\"users\": []" "%MALGUARD_DATA_DIR%\users.json" >nul 2>&1 && set "NEEDSUSER=1"

set "HOME_URL=%URL%"
if defined NEEDSUSER set "HOME_URL=%URL%signup"

if defined NEEDSUSER (
    echo  [2/3] No account exists yet, so the browser opens on the sign-up form.
    echo        Create the first administrator there. Password rules:
    echo        at least 12 characters, and not only digits.
    echo.
) else (
    echo  [2/3] Existing account found - the browser opens on the sign-in form.
    echo.
)

REM --- 7. a session key, so cookies survive for the life of this window -----
REM  .env ships MALGUARD_SECRET_KEY empty on purpose; in development the app
REM  then invents a random key per process and logs that the trade-off was
REM  taken. Generating one here leaves .env untouched and keeps that quiet, at
REM  the cost of sessions being invalidated next time you run this script --
REM  the same dev trade-off the empty .env already makes.
REM
REM  Deliberately a RELATIVE interpreter path: this script has already cd'd to
REM  the repo, and FOR /F in ('"%PY%" ...') hands cmd /c a string whose first
REM  character is a quote, which triggers cmd's special quote-stripping rule.
REM  It then strips the wrapping pair plus the exe's own quotes, runs a mangled
REM  path, and leaves the key silently unset -- which is what happened.
set "MALGUARD_SECRET_KEY="
for /f "delims=" %%k in ('.venv\Scripts\python.exe -X utf8 -c "import secrets;print(secrets.token_urlsafe(48))"') do set "MALGUARD_SECRET_KEY=%%k"
if not defined MALGUARD_SECRET_KEY (
    echo  [!] Could not set a session key. Sessions will not survive a restart.
    echo.
)

REM --- 8. open the browser once the port answers ----------------------------
start "" /b powershell -NoProfile -WindowStyle Hidden -Command ^
  "for($i=0;$i -lt 120;$i++){try{$c=New-Object Net.Sockets.TcpClient;$c.Connect('127.0.0.1',%PORT%);$c.Close();Start-Process '%HOME_URL%';break}catch{Start-Sleep -Milliseconds 500}}"

REM --- 9. serve -------------------------------------------------------------
echo  [3/3] Starting. Your browser opens at:  %HOME_URL%
echo        Sign in:                          %URL%login
echo        API docs:                         %URL%docs
echo        Health:                           %URL%api/v1/health
echo        Stop with Ctrl+C in this window.
echo  ==========================================================
echo.

"%PY%" -X utf8 -m malguard.api.server_entry --host 127.0.0.1 --port %PORT%

echo.
echo  MalGuard stopped.
endlocal