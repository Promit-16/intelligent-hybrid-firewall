@echo off
setlocal EnableExtensions
title Intelligent Firewall Launcher
cd /d "%~dp0" || goto :failed
if not exist ".venv\Scripts\python.exe" (
    echo Missing virtual environment: .venv\Scripts\python.exe
    goto :failed
)
if not exist "scripts\launch_ifw.py" (
    echo Missing scripts\launch_ifw.py
    goto :failed
)
".venv\Scripts\python.exe" "scripts\launch_ifw.py"
set "RC=%ERRORLEVEL%"
echo.
pause
exit /b %RC%

:failed
echo Install the launcher in the existing IFW project root.
pause
exit /b 1
