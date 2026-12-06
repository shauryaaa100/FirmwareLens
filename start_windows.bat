@echo off
cd /d "%~dp0"
py webapp.py
if errorlevel 1 python webapp.py
pause
