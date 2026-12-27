@echo off
chcp 65001 >nul
title 瞬连 LinkPulse — Windows 被控守护进程
set "EXE=%LOCALAPPDATA%\LinkPulse\bin\linkpulse-host.exe"
if not exist "%EXE%" set "EXE=%~dp0linkpulse-host.exe"
if not exist "%EXE%" (
    echo [ERROR] 未找到 linkpulse-host.exe，请先运行 1_一键安装并启动.bat
    pause
    exit /b 1
)
"%EXE%" --apollo-http-port 48189 --apollo-https-port 48184
pause
