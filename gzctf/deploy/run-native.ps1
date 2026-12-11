# 本机（无 Docker）一键启动：假 dockerd + PostgreSQL + GZCTF
# 用法：pwsh -File gzctf/deploy/run-native.ps1
param(
  [int]$Port = 8090,
  [int]$DockerPort = 2375,
  [string]$AdminPassword = "Dsec@Range2026",
  [string]$DbPort = "5433",
  [string]$DbName = "gzctf",
  [string]$XorKey = "dsec-range-xorkey-2026"
)
$ErrorActionPreference = "Stop"
$gzRoot = Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) "gzctf"
$pgBin = Join-Path $gzRoot "_deps\pg\pgsql\bin"
$pgData = Join-Path $gzRoot "_deps\pgdata"
$out = Join-Path $gzRoot "_build\out"
$dotnet = Join-Path $gzRoot "_deps\dotnet10\dotnet.exe"

Write-Host "[1/6] PostgreSQL ($DbPort) ..."
if (-not (Test-Path $pgData)) { throw "缺少 $pgData（先 initdb 一次）" }
& "$pgBin\pg_ctl.exe" -D $pgData status *> $null
if ($LASTEXITCODE -ne 0) {
  Start-Process -FilePath "$pgBin\pg_ctl.exe" `
    -ArgumentList "-D", $pgData, "-l", "$gzRoot\_deps\pg.log", "-o", "-p $DbPort -c listen_addresses=127.0.0.1", "start" `
    -WindowStyle Hidden | Out-Null
  Start-Sleep -Seconds 4
}
& "$pgBin\createdb.exe" -h 127.0.0.1 -p $DbPort -U postgres $DbName 2>$null

Write-Host "[2/6] 假 dockerd ($DockerPort) —— 让 GZCTF 能"起容器"（无 Docker 环境的替代调度器）..."
$fdPidFile = Join-Path $gzRoot "_deps\fd.pid"
if (Test-Path $fdPidFile) { Stop-Process -Id (Get-Content $fdPidFile) -Force -ErrorAction SilentlyContinue }
$fd = Start-Process -FilePath "python" -ArgumentList "deploy\fake_docker.py", "--port", "$DockerPort" `
  -WorkingDirectory $gzRoot -PassThru -WindowStyle Hidden `
  -RedirectStandardOutput "$gzRoot\_deps\fd.log" -RedirectStandardError "$gzRoot\_deps\fd.err"
$fd.Id | Set-Content $fdPidFile
Start-Sleep -Seconds 2

Write-Host "[3/6] wsrx 桩（3307）—— 前端会探测它，缺了会报 WsrxError 并卡住题目页..."
$wsPid = Join-Path $gzRoot "_deps\wsrx.pid"
if (Test-Path $wsPid) { Stop-Process -Id (Get-Content $wsPid) -Force -ErrorAction SilentlyContinue }
$ws = Start-Process -FilePath "python" -ArgumentList "deploy\wsrx_stub.py", "--port", "3307" `
  -WorkingDirectory $gzRoot -PassThru -WindowStyle Hidden `
  -RedirectStandardOutput "$gzRoot\_deps\wsrx.log" -RedirectStandardError "$gzRoot\_deps\wsrx.err"
$ws.Id | Set-Content $wsPid
Start-Sleep -Seconds 1

Write-Host "[4/6] 环境变量 ..."
New-Item -ItemType Directory -Path (Join-Path $out "files") -Force | Out-Null
$env:GZCTF_ConnectionStrings__Database = "Host=127.0.0.1;Port=$DbPort;Database=$DbName;Username=postgres;Password=postgres"
$env:GZCTF_ADMIN_PASSWORD = $AdminPassword
$env:GZCTF_XorKey = $XorKey
$env:ASPNETCORE_ENVIRONMENT = "Production"
# 关键：把容器调度指向假 dockerd，并告诉 GZCTF 选手该用哪个地址访问
$env:GZCTF_ContainerProvider__PublicEntry = "127.0.0.1"
$env:GZCTF_ContainerProvider__DockerConfig__Uri = "tcp://127.0.0.1:$DockerPort"

Write-Host "[5/6] 启动 GZCTF（源码写死端口 $Port）..."
Get-Process dotnet -ErrorAction SilentlyContinue | Stop-Process -Force
$p = Start-Process -FilePath $dotnet -ArgumentList "GZCTF.dll" -WorkingDirectory $out -PassThru -WindowStyle Hidden `
  -RedirectStandardOutput (Join-Path $gzRoot "_deps\gz.out.log") -RedirectStandardError (Join-Path $gzRoot "_deps\gz.err.log")
$p.Id | Set-Content (Join-Path $gzRoot "_deps\gz.pid")

Write-Host "[6/6] 等待就绪 ..."
for ($i = 0; $i -lt 40; $i++) {
  Start-Sleep -Seconds 1
  try {
    $r = Invoke-WebRequest "http://127.0.0.1:$Port/api/info" -UseBasicParsing -TimeoutSec 3
    if ($r.StatusCode -eq 200) { break }
  } catch { }
}
Write-Host ""
Write-Host "GZCTF:   http://127.0.0.1:$Port/    （Admin / $AdminPassword）"
Write-Host "导题：   python gzctf/deploy/import_pack.py --base http://127.0.0.1:$Port --password '$AdminPassword' --pack gzctf/pack/DSEC-Range-GZCTF.zip"
Write-Host "验收：   python gzctf/deploy/e2e_test.py --base http://127.0.0.1:$Port --game 2"
Write-Host "停止：   pwsh -File gzctf/deploy/stop-native.ps1"
