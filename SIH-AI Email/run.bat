@echo off
setlocal
title Email Forensics Engine
echo Starting Email Threat Detection System...
echo ------------------------------------------

:: Navigate relative to this script's directory
cd /d "%~dp0"

if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" main.py %*
) else if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" (
    "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" main.py %*
) else (
    python main.py %*
)

echo.
echo ------------------------------------------
echo Execution finished.
pause
