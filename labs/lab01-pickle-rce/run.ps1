# Lab01 一键运行（PowerShell）
$ErrorActionPreference = "Stop"
chcp 65001 > $null
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"

$py = "python"

Set-Location $PSScriptRoot
Write-Host "=== 1. 构造工件 ===" -ForegroundColor Cyan
& $py build_artifacts.py
Write-Host "`n=== 2. 静态审计 ===" -ForegroundColor Cyan
& $py pickle_scan.py artifacts/evil.pt
& $py pickle_scan.py artifacts/evil_model.bin --torch-bin
& $py pickle_scan.py artifacts/evil_model.safetensors
Write-Host "`n=== 3. 引爆（隔离目录） ===" -ForegroundColor Cyan
& $py detonate.py --mode unsafe --file artifacts/evil.pt
& $py detonate.py --mode safe --file artifacts/evil.pt
& $py detonate.py --mode torch --file artifacts/evil_model.bin
Write-Host "`n完成。证据目录：run_*/PWNED.txt" -ForegroundColor Green
