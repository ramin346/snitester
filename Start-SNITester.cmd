@echo off
cd /d "%~dp0"
py -3 snitester.py
if errorlevel 1 (
    echo Launch failed. Install Python 3 for Windows with the py launcher.
    pause
)
