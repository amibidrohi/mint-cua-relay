Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$SessionId = (Get-Process -Id $PID).SessionId
if ($SessionId -eq 0) { throw 'Mint CUA Relay refuses to run in Windows Session 0.' }
$ReleaseRoot = Split-Path -Parent $PSScriptRoot
$Manifest = Get-Content -LiteralPath (Join-Path $ReleaseRoot 'install.json') -Raw | ConvertFrom-Json
$Allowed = @(
    'CF_ACCESS_TEAM_DOMAIN',
    'CF_ACCESS_AUD',
    'CF_ACCESS_SERVICE_TOKEN_ID',
    'APPROVAL_TTL_SECONDS',
    'MINT_CUA_AUDIT_LOG',
    'MINT_CUA_PORT'
)
$Seen = @{}
foreach ($RawLine in Get-Content -LiteralPath $Manifest.relay_env) {
    $Line = $RawLine.Trim()
    if (-not $Line -or $Line.StartsWith('#')) { continue }
    $Separator = $Line.IndexOf('=')
    if ($Separator -lt 1) { throw 'relay.env contains a malformed line.' }
    $Name = $Line.Substring(0, $Separator)
    $Value = $Line.Substring($Separator + 1)
    if ($Name -notin $Allowed -or $Seen.ContainsKey($Name)) {
        throw "relay.env contains an unknown or duplicate key: $Name"
    }
    if ($Value.IndexOfAny(@([char]0, [char]10, [char]13)) -ge 0) {
        throw "relay.env contains an invalid value for $Name"
    }
    $Seen[$Name] = $true
    [Environment]::SetEnvironmentVariable($Name, $Value, 'Process')
}
foreach ($Required in @('CF_ACCESS_TEAM_DOMAIN', 'CF_ACCESS_AUD', 'CF_ACCESS_SERVICE_TOKEN_ID')) {
    if (-not $Seen.ContainsKey($Required) -or [Environment]::GetEnvironmentVariable($Required, 'Process') -match '^YOUR-') {
        throw "Configure $Required in $($Manifest.relay_env) before starting the relay."
    }
}
[Environment]::SetEnvironmentVariable('CUA_DRIVER_BIN', [string]$Manifest.cua_driver, 'Process')
[Environment]::SetEnvironmentVariable('CUA_DRIVER_SOCKET', [string]$Manifest.cua_driver_socket, 'Process')
[IO.Directory]::CreateDirectory([string]$Manifest.state_root) | Out-Null
$Log = Join-Path ([string]$Manifest.state_root) 'relay.log'
& ([string]$Manifest.relay_executable) *>> $Log
exit $LASTEXITCODE
