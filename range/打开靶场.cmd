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

echo.
echo   DSEC Range - starting web console ...
echo   browser will open at 127.0.0.1 automatically
echo   press Ctrl+C in this window to stop the console
echo.
%PY% range.py web
goto :finish

:nopython
echo.
echo   [ERROR] Python 3.11+ not found in PATH.
echo   Install it from https://www.python.org/downloads/ and tick "Add to PATH",
echo   then run this file again.
echo.

:finish
echo.
if not "%RANGE_NOPAUSE%"=="1" pause
endlocal
