# Lab07 一键运行（PowerShell）
# 用法：powershell -ExecutionPolicy Bypass -File .\run.ps1
$ErrorActionPreference = "Stop"
chcp 65001 > $null
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"
$env:PYTHONUTF8 = "1"

$py = "python"

Set-Location $PSScriptRoot

Write-Output "=== 1. 规则库 ==="
& $py audit_api.py --rules
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output ""
Write-Output "=== 2. 审计 3 份配置（insecure / medium / hardened） ==="
& $py audit_api.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output ""
Write-Output "=== 3. Markdown 报告摘要 ==="
Get-Content .\audit-report.md -Encoding utf8 | Select-Object -First 14

Write-Output ""
Write-Output "完成。报告：audit-report.md；机器可读结果：audit-result.json"
