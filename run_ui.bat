@echo off
setlocal
cd /d "%~dp0"

set "VIRTUAL_ENV=%CD%\.venv"
set "PATH=%VIRTUAL_ENV%\Scripts;%PATH%"

if exist "C:\Windows\System32\Npcap" set "PATH=C:\Windows\System32\Npcap;%PATH%"
if exist "C:\Windows\SysWOW64\Npcap" set "PATH=C:\Windows\SysWOW64\Npcap;%PATH%"

if not exist "%VIRTUAL_ENV%\Scripts\python.exe" (
    echo Missing project virtual environment: %VIRTUAL_ENV%
    pause
    exit /b 1
)

"%VIRTUAL_ENV%\Scripts\python.exe" "%CD%\UI.py"
if errorlevel 1 pause
