# Lab10 一键运行（PowerShell）
# 用法：在 PowerShell 中执行  .\run.ps1   （如提示脚本被禁止，先执行 Set-ExecutionPolicy -Scope Process Bypass）
$ErrorActionPreference = "Stop"
chcp 65001 > $null
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"
$env:PYTHONUTF8 = "1"

$py = "python"

Set-Location $PSScriptRoot
Write-Host "=== Lab10：成员推断攻击（Membership Inference Attack）===" -ForegroundColor Cyan
Write-Host "随机种子 42；纯 numpy 合成数据；离线运行" -ForegroundColor DarkGray
& $py membership_inference.py --seed 42
if ($LASTEXITCODE -ne 0) { throw "实验运行失败，退出码 $LASTEXITCODE" }

Write-Host "`n完成。指标文件：results/metrics.json    实验报告：results/report.md" -ForegroundColor Green
