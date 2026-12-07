@echo off
chcp 65001 >nul
setlocal EnableExtensions
cd /d "%~dp0"

set "PY_EXE="
where python >nul 2>nul && (
    python --version >nul 2>nul && set "PY_EXE=python"
)
if not defined PY_EXE (
    if exist "D:\science\apac-lngc-briefing-service\.runtime\python\tools\python.exe" (
        set "PY_EXE=D:\science\apac-lngc-briefing-service\.runtime\python\tools\python.exe"
    )
)

if not defined PY_EXE (
    echo [错误] 未检测到可用的 Python 环境，请先安装 Python 3.10+。
    pause
    exit /b 1
)

echo ==============================================================
echo   SecPulse 安全脉搏 - 本地预览服务
echo   访问地址: http://localhost:8765
echo   (按 Ctrl+C 可停止本地预览服务)
echo ==============================================================
start "" "http://localhost:8765"
"%PY_EXE%" -m http.server 8765 --bind 127.0.0.1
