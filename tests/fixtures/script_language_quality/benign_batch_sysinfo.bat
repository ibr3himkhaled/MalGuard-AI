@echo off
REM Benign batch - system information gathering
echo System Information Report
echo ========================
systeminfo | findstr /C:"OS Name" /C:"OS Version"
echo.
echo Memory Information:
wmic memorychip get capacity, speed
echo.
echo Backup complete.
