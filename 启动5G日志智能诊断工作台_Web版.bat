@echo off
setlocal
chcp 65001 >nul
pushd "%~dp0" || goto fail
set "PYTHONDONTWRITEBYTECODE=1"
set "probe=import numpy,matplotlib;from web.server import create_server;from ai.qwen_client import load_config;load_config()"
if "%~1"=="" (
    set "pylist=pythonw.exe python.exe"
) else (
    set "pylist=python.exe pythonw.exe"
)
for %%P in (%pylist%) do (
    for /f "delims=" %%I in ('where %%P 2^>nul') do (
        call :launch "%%I" %*
        if not errorlevel 1 goto done
    )
)
for %%P in (%pylist%) do (
    if exist "%LOCALAPPDATA%\Programs\Python\Python311\%%P" (
        call :launch "%LOCALAPPDATA%\Programs\Python\Python311\%%P" %*
        if not errorlevel 1 goto done
    )
)
:fail
echo 工作台 Web 版启动失败。请检查 Python 3.11 及 requirements.txt 中的依赖。
pause
exit /b 1

:launch
"%~1" -B -c "%probe%" >nul 2>&1
if errorlevel 1 exit /b 1
set "pyexe=%~1"
set "pyname=%~nx1"
set "extra="
:argloop
shift
if "%~1"=="" goto runpy
set "extra=%extra% %1"
goto argloop
:runpy
if /i "%pyname%"=="pythonw.exe" (
    start "" "%pyexe%" -B -m web.launcher%extra%
) else (
    "%pyexe%" -B -m web.launcher%extra%
)
exit /b %errorlevel%

:done
popd
endlocal
