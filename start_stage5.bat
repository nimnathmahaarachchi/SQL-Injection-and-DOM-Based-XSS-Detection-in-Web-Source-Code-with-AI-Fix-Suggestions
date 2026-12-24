@echo off
rem Double-click to open the scanner with all five stages available.
cd /d "%~dp0"
if errorlevel 1 exit /b 1
if not exist ".venv\Scripts\python.exe" (
    echo Python environment missing. Run setup.bat in this folder.
    pause
    exit /b 1
)
echo Open http://127.0.0.1:5005/stage1 in your browser. Press Ctrl+C here to stop.
".venv\Scripts\python.exe" run_stage5.py %*
set "scanner_exit=%errorlevel%"
if not "%scanner_exit%"=="0" (
    echo Scanner stopped with exit code %scanner_exit%. See the error above.
    pause
)
exit /b %scanner_exit%
