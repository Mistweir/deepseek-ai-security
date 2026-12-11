# Lab08 一键运行（PowerShell）
# 用法：powershell -ExecutionPolicy Bypass -File .\run.ps1
$ErrorActionPreference = "Stop"
chcp 65001 > $null
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"
$env:PYTHONUTF8 = "1"

$py = "python"

Set-Location $PSScriptRoot

Write-Output "=== 1. 检查项清单 ==="
& $py audit_k8s.py --rules
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output ""
Write-Output "=== 2. 审计 insecure / hardened 两套 K8s 清单 ==="
& $py audit_k8s.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output ""
Write-Output "=== 3. Markdown 报告摘要 ==="
Get-Content .\k8s-audit-report.md -Encoding utf8 | Select-Object -First 16

Write-Output ""
Write-Output "完成。报告：k8s-audit-report.md；机器可读结果：k8s-audit-result.json"
