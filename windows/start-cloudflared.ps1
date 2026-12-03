Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ((Get-Process -Id $PID).SessionId -eq 0) {
    throw 'Mint CUA Cloudflared refuses to run in Windows Session 0.'
}
$ReleaseRoot = Split-Path -Parent $PSScriptRoot
$Manifest = Get-Content -LiteralPath (Join-Path $ReleaseRoot 'install.json') -Raw | ConvertFrom-Json
$Config = [string]$Manifest.cloudflared_config

function Assert-PrivateConfigPath([string]$Path) {
    $Current = [IO.Path]::GetFullPath($Path)
    while ($Current) {
        if (Test-Path -LiteralPath $Current) {
            $Item = Get-Item -LiteralPath $Current -Force
            if (($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Cloudflared configuration path cannot contain a reparse point: $Current"
            }
        }
        $Parent = Split-Path -Parent $Current
        if (-not $Parent -or $Parent -eq $Current) { break }
        $Current = $Parent
    }
    $Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $AllowedWriters = @($Identity.User.Value, 'S-1-5-18', 'S-1-5-32-544')
    foreach ($Target in @((Split-Path -Parent $Path), $Path)) {
        $Acl = Get-Acl -LiteralPath $Target
        $WriteMask = [Security.AccessControl.FileSystemRights]::Write -bor
            [Security.AccessControl.FileSystemRights]::Modify -bor
            [Security.AccessControl.FileSystemRights]::FullControl -bor
            [Security.AccessControl.FileSystemRights]::Delete -bor
            [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
            [Security.AccessControl.FileSystemRights]::TakeOwnership
        foreach ($Access in $Acl.Access) {
            if ($Access.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
                ($Access.FileSystemRights -band $WriteMask) -eq 0) { continue }
            $AccessSid = $Access.IdentityReference.Translate(
                [Security.Principal.SecurityIdentifier]
            ).Value
            if ($AccessSid -notin $AllowedWriters) {
                throw "Cloudflared configuration is writable by an unexpected principal: $Target ($AccessSid)"
            }
        }
    }
}

if (-not (Test-Path -LiteralPath $Config -PathType Leaf)) {
    throw "Create the Cloudflared configuration first: $Config"
}
Assert-PrivateConfigPath $Config
[IO.Directory]::CreateDirectory([string]$Manifest.state_root) | Out-Null
$Log = Join-Path ([string]$Manifest.state_root) 'cloudflared.log'
& ([string]$Manifest.cloudflared) --no-autoupdate tunnel --config $Config run *>> $Log
exit $LASTEXITCODE
