@echo off
cd /d "%~dp0"
set "PATH=C:\Tools\Nuclei;%PATH%"
py -3 "%~dp0Security_Agent_v5_1.py"
if errorlevel 1 pause
