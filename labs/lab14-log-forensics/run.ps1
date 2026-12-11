$ErrorActionPreference = "Stop"
chcp 65001 > $null
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"
$py = "python"
Set-Location $PSScriptRoot
& $py make_logs.py
& $py analyze.py --markdown incident-report.md
