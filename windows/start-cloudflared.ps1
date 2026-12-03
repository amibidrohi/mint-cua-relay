Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ((Get-Process -Id $PID).SessionId -eq 0) {
    throw 'Mint CUA Cloudflared refuses to run in Windows Session 0.'
}
$ReleaseRoot = Split-Path -Parent $PSScriptRoot
$Manifest = Get-Content -LiteralPath (Join-Path $ReleaseRoot 'install.json') -Raw | ConvertFrom-Json
$Config = [string]$Manifest.cloudflared_config
if (-not (Test-Path -LiteralPath $Config -PathType Leaf)) {
    throw "Create the Cloudflared configuration first: $Config"
}
$ConfigItem = Get-Item -LiteralPath $Config -Force
if (($ConfigItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'Cloudflared configuration cannot be a reparse point.'
}
[IO.Directory]::CreateDirectory([string]$Manifest.state_root) | Out-Null
$Log = Join-Path ([string]$Manifest.state_root) 'cloudflared.log'
& ([string]$Manifest.cloudflared) --no-autoupdate tunnel --config $Config run *>> $Log
exit $LASTEXITCODE
