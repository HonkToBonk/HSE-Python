@echo off
setlocal

echo ===================================================
echo [1/4] Checking Python...
echo ===================================================
where python >nul 2>nul
if %errorlevel% neq 0 (
    echo [ERROR] Python not found in PATH. Install Python and add it to PATH.
    pause
    exit /b 1
)
python --version

echo.
echo ===================================================
echo [2/4] Creating virtual environment (venv)...
echo ===================================================
if exist venv (
    echo venv folder already exists. Skipping creation.
) else (
    python -m venv venv
    if %errorlevel% neq 0 (
        echo [ERROR] Failed to create venv.
        pause
        exit /b 1
    )
    echo Virtual environment created successfully.
)

echo.
echo ===================================================
echo [3/4] Upgrading pip and installing dependencies...
echo ===================================================
if not exist venv\Scripts\activate.bat (
    echo [ERROR] Cannot find venv activation script.
    pause
    exit /b 1
)

call venv\Scripts\activate.bat

echo Python version inside venv:
python --version

python -m pip install --upgrade pip

if exist requirements.txt (
    echo Installing packages from requirements.txt...
    pip install -r requirements.txt
) else (
    echo [WARNING] requirements.txt not found. Dependencies were not installed.
)

echo.
echo ===================================================
echo [4/4] Done!
echo ===================================================
echo To activate the environment run:
echo     venv\Scripts\activate
echo.
pause