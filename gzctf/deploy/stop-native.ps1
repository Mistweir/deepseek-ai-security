# 停止本机 GZCTF + 假 dockerd + PostgreSQL
$ErrorActionPreference = "SilentlyContinue"
$gzRoot = Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) "gzctf"

$pidFile = Join-Path $gzRoot "_deps\gz.pid"
if (Test-Path $pidFile) {
  Stop-Process -Id (Get-Content $pidFile) -Force
  Remove-Item $pidFile -Force
  Write-Host "已停止 GZCTF"
} else {
  Get-Process dotnet | Stop-Process -Force
  Write-Host "已停止 dotnet 进程"
}

$fdPid = Join-Path $gzRoot "_deps\fd.pid"
if (Test-Path $fdPid) {
  Stop-Process -Id (Get-Content $fdPid) -Force
  Remove-Item $fdPid -Force
  Write-Host "已停止 fake dockerd"
}
# 假 dockerd 拉起的靶标进程
Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
  Where-Object { $_.LocalPort -ge 40000 -and $_.LocalPort -le 65535 } |
  ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }

$wsPid = Join-Path $gzRoot "_deps\wsrx.pid"
if (Test-Path $wsPid) {
  Stop-Process -Id (Get-Content $wsPid) -Force
  Remove-Item $wsPid -Force
  Write-Host "已停止 wsrx 桩"
}

$pgBin = Join-Path $gzRoot "_deps\pg\pgsql\bin"
$pgData = Join-Path $gzRoot "_deps\pgdata"
if (Test-Path $pgBin) {
  & "$pgBin\pg_ctl.exe" -D $pgData stop -m fast | Out-Null
  Write-Host "已停止 PostgreSQL"
}
