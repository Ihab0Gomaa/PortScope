@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo PortScope Python environment was not found.
    echo Open PowerShell in this folder and run:
    echo   python -m venv .venv
    echo   .venv\Scripts\python.exe -m pip install -r requirements.txt
    pause
    exit /b 1
)

".venv\Scripts\python.exe" "run_local.py"
if errorlevel 1 (
    echo.
    echo PortScope could not start. Review the message above.
    pause
)
