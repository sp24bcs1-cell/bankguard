@echo off
title BankGuard
cd /d "%~dp0"
if not exist venv\Scripts\python.exe (
  echo The folder venv is missing. Open the README and follow "Set up" first.
  pause
  exit /b 1
)
venv\Scripts\python.exe launcher.py
if errorlevel 1 pause
