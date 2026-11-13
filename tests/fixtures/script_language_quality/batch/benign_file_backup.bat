// Benign: File management script
@echo off
REM Backup script - copies important files to backup location

set SOURCE_DIR=C:\Data
set BACKUP_DIR=D:\Backups\%DATE:/=-%
set LOG_FILE=%BACKUP_DIR%\backup.log

mkdir "%BACKUP_DIR%" 2>nul

echo [%DATE% %TIME%] Starting backup... >> "%LOG_FILE%"
xcopy "%SOURCE_DIR%" "%BACKUP_DIR%" /E /I /H /Y /D >> "%LOG_FILE%" 2>&1
echo [%DATE% %TIME%] Backup completed with exit code %ERRORLEVEL% >> "%LOG_FILE%"

if %ERRORLEVEL% NEQ 0 (
    echo ERROR: Backup failed!
    exit /b 1
)

echo Backup successful.