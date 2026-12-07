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

echo [SecPulse] 正在并发拉取 16 个国内外漏洞与安全情报源...
"%PY_EXE%" "%~dp0scripts\fetch_feeds.py"
echo.
echo [完成] 数据已更新至 data\feeds.json！刷新浏览器页面即可查看最新内容。
pause
