@echo off
title CyberSentry AI
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python not found. Install Python and enable Add Python to PATH.
  pause
  exit /b 1
)
if not exist .venv (
  python -m venv .venv
)
call .venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
set ADMIN_EMAIL=admin@cybersentry.local
set ADMIN_PASSWORD=ChangeMe123!
set ADMIN_NAME=Local Administrator
python app.py
pause
