@echo off
if exist "%~dp0.venv\Scripts\python.exe" (
    "%~dp0.venv\Scripts\python.exe" -m cry.cli %*
) else (
    python -m cry.cli %*
)
