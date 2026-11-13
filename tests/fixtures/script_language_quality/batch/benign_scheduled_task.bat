// Benign: Scheduled task management (legitimate admin)
@echo off
REM Creates a scheduled task for automated maintenance

set TASK_NAME=SystemMaintenance
set SCRIPT_PATH=C:\Scripts\maintenance.ps1

schtasks /query /tn "%TASK_NAME%" >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    echo Task already exists, updating...
    schtasks /change /tn "%TASK_NAME%" /tr "powershell -executionpolicy bypass -file \"%SCRIPT_PATH%\"" /ru SYSTEM
) else (
    echo Creating new maintenance task...
    schtasks /create /tn "%TASK_NAME%" /tr "powershell -executionpolicy bypass -file \"%SCRIPT_PATH%\"" ^
        /sc weekly /d SUN /st 02:00 /ru SYSTEM /rl HIGHEST
)

if %ERRORLEVEL% EQU 0 (
    echo Task configured successfully
) else (
    echo Failed to configure task
    exit /b 1
)