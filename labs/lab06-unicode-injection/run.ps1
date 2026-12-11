# Lab06 一键运行（PowerShell）
# 用法：powershell -ExecutionPolicy Bypass -File .\run.ps1
$ErrorActionPreference = "Stop"
chcp 65001 > $null
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"
$env:PYTHONUTF8 = "1"

$py = "python"

Set-Location $PSScriptRoot

Write-Output "=== 1. 扫描样本（不可见字符 / Unicode Tag / Bidi / 同形字） ==="
& $py scan.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output ""
Write-Output "=== 2. 规范化清洗并验证隐藏注入通道被消除 ==="
& $py normalize.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output ""
Write-Output "=== 3. 自动化测试（检出率 / 误报 / 六类通道覆盖） ==="
& $py test_scanner.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Output ""
Write-Output "完成。结构化输出：scan_result.json、normalized.json"
