@echo off
title SIH-AI Email Forensics Engine
echo Starting Email Threat Detection System...
echo ------------------------------------------

:: Navigate explicitly to your project folder
cd /d "C:\Users\Spondan\OneDrive\Desktop\SIH-AI Email"

:: Execute using Python 3.12
"%LOCALAPPDATA%\Programs\Python\Python312\python.exe" main.py

echo.
echo ------------------------------------------
echo Execution finished.
pause