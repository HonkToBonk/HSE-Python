@echo off
setlocal

echo ===================================================
echo Removing virtual environment (venv)...
echo ===================================================

if not exist venv (
    echo venv folder not found. Nothing to delete.
    pause
    exit /b 0
)

rmdir /s /q venv

if exist venv (
    echo [ERROR] Failed to delete venv. Close any terminal or editor using it and try again.
) else (
    echo Done. venv folder removed.
)

pause