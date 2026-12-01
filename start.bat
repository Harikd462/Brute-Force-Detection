@echo off
title AuthSentry - Account Takeover Detection Platform
echo ============================================================
echo  Starting AuthSentry SOC Platform...
echo ============================================================
cd /d "%~dp0"

:: Activate virtual environment
call venv\Scripts\activate.bat

:: Open default browser to the live dashboard
start http://127.0.0.1:5000/

:: Start the Python backend server
python run.py
pause
