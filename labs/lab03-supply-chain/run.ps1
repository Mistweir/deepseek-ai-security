$ErrorActionPreference = "Stop"
chcp 65001 > $null
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$env:PYTHONIOENCODING = "utf-8"
$py = "python"
Set-Location $PSScriptRoot
& $py make_repo_fixtures.py
& $py audit_supply_chain.py fixtures/risky-model-repo --sbom sbom-risky.json --md report-risky.md
& $py audit_supply_chain.py fixtures/hardened-model-repo --sbom sbom-hardened.json
