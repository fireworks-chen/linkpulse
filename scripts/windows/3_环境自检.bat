@echo off
chcp 65001 >nul
title 瞬连 LinkPulse — Windows 环境自检
set "EXE=%LOCALAPPDATA%\LinkPulse\bin\linkpulse-host.exe"
if not exist "%EXE%" set "EXE=%~dp0linkpulse-host.exe"
if not exist "%EXE%" (
    echo [ERROR] 未找到 linkpulse-host.exe
    pause
    exit /b 1
)
"%EXE%" --doctor
echo.
pause
