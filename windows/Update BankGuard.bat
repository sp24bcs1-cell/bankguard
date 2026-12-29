@echo off
title Update BankGuard
cd /d "%~dp0.."
if not exist venv\Scripts\python.exe (
  echo The folder venv is missing. Open the README and follow "Set up" first.
  pause
  exit /b 1
)
rem Everything on one line: Windows reads a batch file while it runs, and the update may replace this file.
venv\Scripts\python.exe launcher.py update & pause & exit /b
