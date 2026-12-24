@echo off
rem Create an isolated Python environment, then install the listed libraries.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" python -m venv .venv
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto failed
echo Setup complete. Open start_stage5.bat to run the full scanner.
pause
exit /b 0
:failed
echo Setup failed. Read the error above before starting the app.
pause
exit /b 1
