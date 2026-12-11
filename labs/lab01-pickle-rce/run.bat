@echo off
rem Lab01 一键实验（Windows PowerShell 请优先使用 run.ps1）
setlocal
set PY=python
if exist "%USERPROFILE%\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe" set PY=%USERPROFILE%\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe
echo === 1. 构造工件 ===
"%PY%" build_artifacts.py
echo.
echo === 2. 静态审计 ===
"%PY%" pickle_scan.py artifacts/evil.pt
"%PY%" pickle_scan.py artifacts/evil_model.bin --torch-bin
"%PY%" pickle_scan.py artifacts/evil_model.safetensors
echo.
echo === 3. 引爆（隔离目录） ===
"%PY%" detonate.py --mode unsafe --file artifacts/evil.pt
"%PY%" detonate.py --mode safe --file artifacts/evil.pt
"%PY%" detonate.py --mode torch --file artifacts/evil_model.bin
endlocal
