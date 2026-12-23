@echo off
setlocal
chcp 65001 >nul
pushd "%~dp0" || goto fail
set "PYTHONDONTWRITEBYTECODE=1"
set "probe=import tkinter,numpy,matplotlib;from ui.workbench_app import load_config;load_config()"
for %%P in (pythonw.exe python.exe) do (
    for /f "delims=" %%I in ('where %%P 2^>nul') do (
        call :launch "%%I"
        if not errorlevel 1 goto done
    )
)
for %%P in (pythonw.exe python.exe) do (
    if exist "%LOCALAPPDATA%\Programs\Python\Python311\%%P" (
        call :launch "%LOCALAPPDATA%\Programs\Python\Python311\%%P"
        if not errorlevel 1 goto done
    )
)
:fail
echo 工作台启动失败。请检查 Python 3.11、Tk 及 requirements.txt 中的依赖。
pause
exit /b 1

:launch
"%~1" -c "%probe%" >nul 2>&1
if errorlevel 1 exit /b 1
if /i "%~nx1"=="pythonw.exe" (
    start "" "%~1" -m ui.workbench_app
) else (
    "%~1" -m ui.workbench_app
)
exit /b %errorlevel%

:done
popd
endlocal
