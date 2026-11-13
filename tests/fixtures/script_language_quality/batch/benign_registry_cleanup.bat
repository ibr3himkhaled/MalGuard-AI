// Benign: Administrative registry maintenance
@echo off
REM Registry cleanup script - removes stale entries

set KEY=HKCU\Software\MyApp\Legacy
set LOG=cleanup.log

echo [%DATE% %TIME%] Checking %KEY%... >> %LOG%

reg query "%KEY%" >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    echo Found legacy key, removing... >> %LOG%
    reg delete "%KEY%" /f >> %LOG% 2>&1
    if %ERRORLEVEL% EQU 0 (
        echo Successfully removed >> %LOG%
    ) else (
        echo Failed to remove >> %LOG%
    )
) else (
    echo Key not found, nothing to do >> %LOG%
)

echo [%DATE% %TIME%] Cleanup complete >> %LOG%