@echo off
chcp 65001 >nul <nul
setlocal
cd /d "%~dp0"

set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "RANGE_COLOR=1"

set "PY="
where python >nul 2>nul <nul
if not errorlevel 1 set "PY=python"
if not defined PY (
  where py >nul 2>nul <nul
  if not errorlevel 1 set "PY=py -3"
)
if not defined PY goto :nopython

%PY% range.py menu
goto :finish

:nopython
echo.
echo   [ERROR] Python 3.11+ not found in PATH.
echo.

:finish
echo.
if not "%RANGE_NOPAUSE%"=="1" pause
endlocal
