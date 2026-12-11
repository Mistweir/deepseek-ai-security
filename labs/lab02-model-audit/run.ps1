$ErrorActionPreference = "Stop"
chcp 65001 > $null
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"
$py = "python"
Set-Location $PSScriptRoot
& $py make_fixtures.py
& $py audit.py fixtures/clean-model
& $py audit.py fixtures/risky-model
& $py audit.py fixtures/tampered-model
