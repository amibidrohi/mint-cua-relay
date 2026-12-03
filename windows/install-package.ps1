[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$SourceRoot,
    [Parameter(Mandatory = $true)][string]$ReleaseVersion
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-InstallContext {
    if ($env:OS -ne 'Windows_NT') { throw 'Windows 10/11 is required.' }
    if (-not [Environment]::UserInteractive -or (Get-Process -Id $PID).SessionId -eq 0) {
        throw 'Run this installer in the Windows desktop session, not Session 0 or SSH.'
    }
    $Principal = New-Object Security.Principal.WindowsPrincipal(
        [Security.Principal.WindowsIdentity]::GetCurrent()
    )
    if ($Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this per-user installer without administrator elevation.'
    }
    $OperatingSystem = Get-CimInstance Win32_OperatingSystem
    if ([Environment]::OSVersion.Version.Major -lt 10 -or $OperatingSystem.ProductType -ne 1) {
        throw 'Windows 10 or Windows 11 client is required.'
    }
    if (-not [Environment]::Is64BitOperatingSystem -or -not [Environment]::Is64BitProcess) {
        throw 'A 64-bit Windows 10/11 operating system and 64-bit PowerShell process are required.'
    }
    $NativeArchitecture = if ($env:PROCESSOR_ARCHITEW6432) {
        $env:PROCESSOR_ARCHITEW6432
    } else {
        $env:PROCESSOR_ARCHITECTURE
    }
    if ($NativeArchitecture -notin @('AMD64', 'ARM64')) {
        throw "Unsupported Windows architecture: $NativeArchitecture"
    }
}

function Assert-NoReparsePath([string]$Path) {
    $Current = [IO.Path]::GetFullPath($Path)
    while ($Current) {
        if (Test-Path -LiteralPath $Current) {
            $Item = Get-Item -LiteralPath $Current -Force
            if (($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Security-sensitive path cannot contain a reparse point: $Current"
            }
        }
        $Parent = Split-Path -Parent $Current
        if (-not $Parent -or $Parent -eq $Current) { break }
        $Current = $Parent
    }
}

function Resolve-Executable([string]$Name) {
    $Command = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $Command) { throw "$Name is required and was not found on PATH." }
    $Path = [IO.Path]::GetFullPath($Command.Source)
    Assert-NoReparsePath $Path
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "$Name is not a regular file." }
    $Roots = @($HOME, $env:LOCALAPPDATA, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:SystemRoot) |
        Where-Object { $_ } | ForEach-Object { [IO.Path]::GetFullPath($_).TrimEnd('\') }
    $Allowed = $false
    foreach ($Root in $Roots) {
        if ($Path.Equals($Root, [StringComparison]::OrdinalIgnoreCase) -or
            $Path.StartsWith($Root + '\', [StringComparison]::OrdinalIgnoreCase)) {
            $Allowed = $true
        }
    }
    if (-not $Allowed) { throw "$Name resolved outside an approved per-user or system program tree: $Path" }
    return $Path
}

function Invoke-Python([string[]]$Arguments) {
    $AllArguments = @($script:PythonPrefix) + @($Arguments)
    $Output = & $script:PythonExe $AllArguments
    if ($LASTEXITCODE -ne 0) { throw "Python failed with exit code $LASTEXITCODE" }
    return $Output
}

function Find-Python {
    $Py = Get-Command py.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $Py) {
        $script:PythonExe = Resolve-Executable 'py.exe'
        $script:PythonPrefix = @('-3')
    } else {
        $script:PythonExe = Resolve-Executable 'python.exe'
        $script:PythonPrefix = @()
    }
    $Version = ((Invoke-Python @('-c', 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')) -join '').Trim()
    $Parts = $Version.Split('.')
    if ([int]$Parts[0] -ne 3 -or [int]$Parts[1] -lt 11) {
        throw "Python 3.11 or newer is required; found $Version"
    }
}

function Protect-Tree([string]$Path) {
    Assert-NoReparsePath $Path
    $Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $Sid = $Identity.User
    $Acl = New-Object Security.AccessControl.DirectorySecurity
    $Acl.SetOwner($Sid)
    $Acl.SetAccessRuleProtection($true, $false)
    $Inheritance = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
        [Security.AccessControl.InheritanceFlags]::ObjectInherit
    $Rule = New-Object Security.AccessControl.FileSystemAccessRule(
        $Sid,
        [Security.AccessControl.FileSystemRights]::FullControl,
        $Inheritance,
        [Security.AccessControl.PropagationFlags]::None,
        [Security.AccessControl.AccessControlType]::Allow
    )
    $Acl.AddAccessRule($Rule)
    Set-Acl -LiteralPath $Path -AclObject $Acl
    $Children = @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue)
    if ($Children.Count -gt 0) {
        & icacls.exe (Join-Path $Path '*') '/reset' '/T' '/C' '/Q' | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Failed to reset child ACLs under $Path" }
    }
    foreach ($Item in @((Get-Item -LiteralPath $Path -Force)) + @(
        Get-ChildItem -LiteralPath $Path -Force -Recurse
    )) {
        foreach ($Access in (Get-Acl -LiteralPath $Item.FullName).Access) {
            $AccessSid = $Access.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
            if ($AccessSid -ne $Sid.Value -or $Access.AccessControlType -ne 'Allow') {
                throw "Unexpected ACL entry remains on $($Item.FullName): $AccessSid"
            }
        }
    }
}

function Assert-PrivateExistingPath([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    Assert-NoReparsePath $Path
    $Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $AllowedWriters = @($Identity.User.Value, 'S-1-5-18', 'S-1-5-32-544')
    $Acl = Get-Acl -LiteralPath $Path
    $OwnerSid = $Acl.Owner
    try {
        $OwnerSid = (New-Object Security.Principal.NTAccount($Acl.Owner)).Translate(
            [Security.Principal.SecurityIdentifier]
        ).Value
    } catch [Security.Principal.IdentityNotMappedException] {}
    if ($OwnerSid -notin $AllowedWriters) {
        throw "Security-sensitive path has an unexpected owner: $Path ($OwnerSid)"
    }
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
            throw "Security-sensitive path is writable by an unexpected principal: $Path ($AccessSid)"
        }
    }
}

function Register-InteractiveTask(
    [string]$Name,
    [string]$Execute,
    [string]$Arguments,
    [string]$WorkingDirectory
) {
    $Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $Action = New-ScheduledTaskAction -Execute $Execute -Argument $Arguments -WorkingDirectory $WorkingDirectory
    $Trigger = New-ScheduledTaskTrigger -AtLogOn -User $Identity.Name
    $Principal = New-ScheduledTaskPrincipal -UserId $Identity.Name -LogonType Interactive -RunLevel Limited
    $Settings = New-ScheduledTaskSettingsSet -RestartCount 5 `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -StartWhenAvailable
    Register-ScheduledTask -TaskName $Name -Action $Action -Trigger $Trigger `
        -Principal $Principal -Settings $Settings -Force | Out-Null
    $Xml = Export-ScheduledTask -TaskName $Name
    if ($Xml -notmatch '<LogonType>InteractiveToken</LogonType>' -or
        $Xml -notmatch '<RunLevel>LeastPrivilege</RunLevel>') {
        throw "Task $Name was not registered as an interactive, least-privilege task."
    }
}

function Wait-TaskStopped([string]$Name) {
    for ($Attempt = 0; $Attempt -lt 20; $Attempt++) {
        $Task = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
        if ($null -eq $Task -or $Task.State -ne 'Running') { return }
        Start-Sleep -Milliseconds 500
    }
    throw "Task $Name did not stop within 10 seconds."
}

Assert-InstallContext
if ($ReleaseVersion -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid release version.' }
Assert-NoReparsePath $SourceRoot
$VersionFile = Join-Path $SourceRoot 'VERSION'
if ((Get-Content -LiteralPath $VersionFile -Raw).Trim() -cne $ReleaseVersion) {
    throw 'Payload version does not match the requested release.'
}
Find-Python
$ResolvedCuaDriver = Resolve-Executable 'cua-driver.exe'
$ResolvedCloudflared = Resolve-Executable 'cloudflared.exe'
$PowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
Assert-NoReparsePath $PowerShell

$AppRoot = Join-Path $env:LOCALAPPDATA 'MintCUARelay'
$ReleasesRoot = Join-Path $AppRoot 'releases'
$ReleaseRoot = Join-Path $ReleasesRoot $ReleaseVersion
$ConfigRoot = Join-Path $env:APPDATA 'MintCUARelay'
$StateRoot = Join-Path $env:LOCALAPPDATA 'MintCUARelay\state'
$BinRoot = Join-Path $AppRoot 'bin'
$HermesRoot = if ($env:HERMES_HOME) { $env:HERMES_HOME } else { Join-Path $HOME '.hermes' }
$PluginRoot = Join-Path $HermesRoot 'plugins\mint-cua-remote'
$RelayEnv = Join-Path $ConfigRoot 'relay.env'
$CloudflaredRoot = Join-Path $HOME '.cloudflared'
$CloudflaredConfig = Join-Path $CloudflaredRoot 'config.yml'
$CurrentPath = Join-Path $AppRoot 'current.json'
foreach ($Path in @($AppRoot, $ConfigRoot, $StateRoot, $PluginRoot, $RelayEnv, $CurrentPath, $CloudflaredConfig)) {
    Assert-NoReparsePath $Path
}
Assert-PrivateExistingPath $CloudflaredRoot
Assert-PrivateExistingPath $CloudflaredConfig
foreach ($Directory in @($AppRoot, $ReleasesRoot, $ConfigRoot, $StateRoot, $BinRoot, $PluginRoot)) {
    [IO.Directory]::CreateDirectory($Directory) | Out-Null
}

$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$Sha256 = [Security.Cryptography.SHA256]::Create()
try {
    $SidHash = [BitConverter]::ToString($Sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($Identity.User.Value))).Replace('-', '').ToLowerInvariant().Substring(0, 12)
} finally {
    $Sha256.Dispose()
}
$TaskNames = @("MintCUA-$SidHash-Driver", "MintCUA-$SidHash-Relay", "MintCUA-$SidHash-Cloudflared")
$DriverPipe = $null
if (Test-Path -LiteralPath $CurrentPath -PathType Leaf) {
    $Previous = Get-Content -LiteralPath $CurrentPath -Raw | ConvertFrom-Json
    $PreviousManifestPath = Join-Path ([string]$Previous.release_root) 'install.json'
    Assert-NoReparsePath $PreviousManifestPath
    if (Test-Path -LiteralPath $PreviousManifestPath -PathType Leaf) {
        $PreviousManifest = Get-Content -LiteralPath $PreviousManifestPath -Raw | ConvertFrom-Json
        if ([string]$PreviousManifest.cua_driver_socket -match '^\\\\\.\\pipe\\mint-cua-driver-[0-9a-f]{32}$') {
            $DriverPipe = [string]$PreviousManifest.cua_driver_socket
        }
    }
}
if (-not $DriverPipe) { $DriverPipe = '\\.\pipe\mint-cua-driver-' + [Guid]::NewGuid().ToString('N') }

if (-not (Test-Path -LiteralPath $ReleaseRoot)) {
    $Staging = Join-Path $ReleasesRoot (".install-$ReleaseVersion-" + [Guid]::NewGuid().ToString('N'))
    try {
        Invoke-Python @('-m', 'venv', $Staging) | Out-Null
        $VenvPython = Join-Path $Staging 'Scripts\python.exe'
        & $VenvPython -m pip install --disable-pip-version-check --require-hashes `
            --only-binary=:all: -r (Join-Path $SourceRoot 'requirements.lock')
        if ($LASTEXITCODE -ne 0) { throw 'Installing locked dependencies failed.' }
        & $VenvPython -m pip install --disable-pip-version-check --no-deps `
            --no-build-isolation $SourceRoot
        if ($LASTEXITCODE -ne 0) { throw 'Installing Mint CUA Relay failed.' }
        [IO.Directory]::CreateDirectory((Join-Path $Staging 'windows')) | Out-Null
        Copy-Item -LiteralPath (Join-Path $SourceRoot 'windows\start-relay.ps1') `
            -Destination (Join-Path $Staging 'windows\start-relay.ps1')
        Copy-Item -LiteralPath (Join-Path $SourceRoot 'windows\start-cloudflared.ps1') `
            -Destination (Join-Path $Staging 'windows\start-cloudflared.ps1')
        [IO.File]::WriteAllText((Join-Path $Staging 'VERSION'), "$ReleaseVersion`n", (New-Object Text.UTF8Encoding($false)))
        $Manifest = [ordered]@{
            version = $ReleaseVersion
            release_root = $ReleaseRoot
            relay_executable = (Join-Path $ReleaseRoot 'Scripts\mint-cua-relay.exe')
            relay_env = $RelayEnv
            state_root = $StateRoot
            cua_driver = $ResolvedCuaDriver
            cua_driver_socket = $DriverPipe
            cloudflared = $ResolvedCloudflared
            cloudflared_config = $CloudflaredConfig
        }
        [IO.File]::WriteAllText((Join-Path $Staging 'install.json'), ($Manifest | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
        Move-Item -LiteralPath $Staging -Destination $ReleaseRoot
    } finally {
        if (Test-Path -LiteralPath $Staging) {
            Remove-Item -LiteralPath $Staging -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
} else {
    Assert-NoReparsePath $ReleaseRoot
    if ((Get-Content -LiteralPath (Join-Path $ReleaseRoot 'VERSION') -Raw).Trim() -cne $ReleaseVersion) {
        throw 'Existing release directory has an unexpected version marker.'
    }
}
$InstallManifest = Get-Content -LiteralPath (Join-Path $ReleaseRoot 'install.json') -Raw | ConvertFrom-Json
$CuaDriver = [string]$InstallManifest.cua_driver
$Cloudflared = [string]$InstallManifest.cloudflared
$DriverPipe = [string]$InstallManifest.cua_driver_socket
foreach ($Executable in @($CuaDriver, $Cloudflared, [string]$InstallManifest.relay_executable)) {
    Assert-NoReparsePath $Executable
    if (-not (Test-Path -LiteralPath $Executable -PathType Leaf)) { throw "Required executable is missing: $Executable" }
}

if (-not (Test-Path -LiteralPath $RelayEnv)) {
    $Template = @"
CF_ACCESS_TEAM_DOMAIN=https://YOUR-TEAM.cloudflareaccess.com
CF_ACCESS_AUD=YOUR_APPLICATION_AUD_TAG
CF_ACCESS_SERVICE_TOKEN_ID=YOUR_SERVICE_TOKEN_CLIENT_ID
APPROVAL_TTL_SECONDS=300
MINT_CUA_AUDIT_LOG=$($StateRoot)\audit.jsonl
"@
    [IO.File]::WriteAllText($RelayEnv, $Template, (New-Object Text.UTF8Encoding($false)))
}
Copy-Item -LiteralPath (Join-Path $SourceRoot 'hermes-plugin\plugin.yaml') -Destination $PluginRoot -Force
Copy-Item -LiteralPath (Join-Path $SourceRoot 'hermes-plugin\__init__.py') -Destination $PluginRoot -Force
Copy-Item -LiteralPath (Join-Path $SourceRoot 'windows\mint-cua.ps1') -Destination $BinRoot -Force
$Cmd = '@echo off' + "`r`n" + '"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0mint-cua.ps1" %*' + "`r`n"
[IO.File]::WriteAllText((Join-Path $BinRoot 'mint-cua.cmd'), $Cmd, [Text.Encoding]::ASCII)

Protect-Tree $AppRoot
Protect-Tree $ConfigRoot
Protect-Tree $PluginRoot
$UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$PathParts = @($UserPath -split ';' | Where-Object { $_ })
if ($PathParts -notcontains $BinRoot) {
    [Environment]::SetEnvironmentVariable('Path', (($PathParts + $BinRoot) -join ';'), 'User')
}
$env:Path = "$BinRoot;$env:Path"

foreach ($Name in $TaskNames) {
    if (Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
        Wait-TaskStopped $Name
    }
}
$RelayLauncher = Join-Path $ReleaseRoot 'windows\start-relay.ps1'
$TunnelLauncher = Join-Path $ReleaseRoot 'windows\start-cloudflared.ps1'
$DriverArguments = 'serve --socket "' + $DriverPipe + '" --no-overlay'
$RelayArguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $RelayLauncher + '"'
$TunnelArguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $TunnelLauncher + '"'
Register-InteractiveTask $TaskNames[0] $CuaDriver $DriverArguments $ReleaseRoot
Register-InteractiveTask $TaskNames[1] $PowerShell $RelayArguments $ReleaseRoot
Register-InteractiveTask $TaskNames[2] $PowerShell $TunnelArguments $ReleaseRoot

Start-ScheduledTask -TaskName $TaskNames[0]
$DriverReady = $false
for ($Attempt = 0; $Attempt -lt 20; $Attempt++) {
    Start-Sleep -Milliseconds 500
    $DriverTask = Get-ScheduledTask -TaskName $TaskNames[0]
    if ($DriverTask.State -eq 'Running') {
        & $CuaDriver status --socket $DriverPipe *> $null
        if ($LASTEXITCODE -eq 0) { $DriverReady = $true; break }
    }
}
if (-not $DriverReady) {
    $Info = Get-ScheduledTaskInfo -TaskName $TaskNames[0]
    throw "Driver task failed its health check; last result $($Info.LastTaskResult)."
}

$Current = @{ version = $ReleaseVersion; release_root = $ReleaseRoot; tasks = $TaskNames } | ConvertTo-Json
$CurrentTemp = Join-Path $AppRoot ("current-" + [Guid]::NewGuid().ToString('N') + '.json')
[IO.File]::WriteAllText($CurrentTemp, $Current, (New-Object Text.UTF8Encoding($false)))
Move-Item -LiteralPath $CurrentTemp -Destination $CurrentPath -Force
Protect-Tree $AppRoot

Write-Host "Installed Mint CUA Relay $ReleaseVersion for Windows."
Write-Host "Configuration preserved at: $RelayEnv"
Write-Host "Cloudflared config expected at: $CloudflaredConfig"
Write-Host 'Configure both files, then run: mint-cua start'
Write-Host 'Enable the Hermes plugin with: hermes plugins enable mint-cua-remote'
