@echo off
setlocal
set "TARGET=%TEMP%\cache"
echo Cleaning %TARGET%
del /f /q "%TARGET%\*" >nul 2>&1
exit /b 0
