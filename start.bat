@echo off
rem TrackEye OSINT - Windows launcher (double-click)
cd /d "%~dp0"
where py >nul 2>nul && (py -3 osint.py %*) || (python osint.py %*)
if errorlevel 1 pause
