# Lab13 一键运行（PowerShell）
$ErrorActionPreference = "Stop"
chcp 65001 > $null
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"

$py = "python"

Set-Location $PSScriptRoot
Write-Host "=== Lab13：green-list 文本水印与去除攻击 ==="
& $py run_experiment.py
if ($LASTEXITCODE -ne 0) { throw "run_experiment.py 退出码 $LASTEXITCODE" }
Write-Host ""
Write-Host "完成：指标表见上方输出；机读指标见 metrics.json" -ForegroundColor Green
