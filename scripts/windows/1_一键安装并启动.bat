@echo off
chcp 65001 >nul
title 瞬连 LinkPulse — Windows 被控端一键安装
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup-windows-host.ps1"
if errorlevel 1 (
    echo.
    echo [ERROR] 运行过程中出现错误，请查看上方日志。
    pause
)
