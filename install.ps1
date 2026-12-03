# Mint CUA Relay immutable Windows bootstrap.
# Run from an interactive Windows 10/11 PowerShell session:
#   irm https://raw.githubusercontent.com/amibidrohi/mint-cua-relay/v0.4.0/install.ps1 | iex
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Version = '0.4.0'
$ExpectedSha256 = 'd0f3e938ef842849663e5ff3e691bdebb33cee2104de8275df4829eea69940cc'
$Asset = "mint-cua-relay-$Version-windows.zip"
$Uri = "https://github.com/amibidrohi/mint-cua-relay/releases/download/v$Version/$Asset"

if ($PSVersionTable.PSVersion.Major -lt 5 -or
    ($PSVersionTable.PSVersion.Major -eq 5 -and $PSVersionTable.PSVersion.Minor -lt 1)) {
    throw 'Windows PowerShell 5.1 or PowerShell 7+ is required.'
}
if ($env:OS -ne 'Windows_NT') {
    throw 'This installer is only for Windows 10/11.'
}
if (-not [Environment]::UserInteractive -or (Get-Process -Id $PID).SessionId -eq 0) {
    throw 'Run this installer in the Windows desktop session, not Session 0 or SSH.'
}
$InstallerPrincipal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)
if ($InstallerPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this per-user installer without administrator elevation.'
}
$OperatingSystem = Get-CimInstance Win32_OperatingSystem
if ([Environment]::OSVersion.Version.Major -lt 10 -or $OperatingSystem.ProductType -ne 1) {
    throw 'Windows 10 or Windows 11 client is required.'
}
if ($ExpectedSha256 -notmatch '^[0-9a-f]{64}$') {
    throw 'Installer payload digest is not finalized.'
}

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$TempRoot = Join-Path ([IO.Path]::GetTempPath()) ("mint-cua-relay-" + [Guid]::NewGuid().ToString('N'))
$ArchivePath = Join-Path $TempRoot $Asset
try {
    [IO.Directory]::CreateDirectory($TempRoot) | Out-Null
    Invoke-WebRequest -UseBasicParsing -Uri $Uri -OutFile $ArchivePath
    $ActualSha256 = (Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualSha256 -cne $ExpectedSha256) {
        throw "Payload checksum mismatch: expected $ExpectedSha256, got $ActualSha256"
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $ExpectedRoot = "mint-cua-relay-$Version"
    $Zip = [IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        if ($Zip.Entries.Count -eq 0) { throw 'Release archive is empty.' }
        $Names = New-Object 'System.Collections.Generic.HashSet[string]'
        $ExtractRoot = Join-Path $TempRoot 'source'
        $ExpectedPrefix = [IO.Path]::GetFullPath($ExtractRoot) + [IO.Path]::DirectorySeparatorChar
        foreach ($Entry in $Zip.Entries) {
            $Name = $Entry.FullName.Replace('\', '/')
            $Parts = $Name.Split('/')
            if ($Name.StartsWith('/') -or $Name -match '^[A-Za-z]:' -or
                $Parts.Count -eq 0 -or $Parts[0] -cne $ExpectedRoot -or
                $Parts -contains '' -or $Parts -contains '..' -or $Parts -contains '.' -or
                -not $Entry.Name -or -not $Names.Add($Name) -or
                (($Entry.ExternalAttributes -shr 16) -band 0xF000) -eq 0xA000) {
                throw "Unsafe release archive entry: $Name"
            }
            $Destination = [IO.Path]::GetFullPath((Join-Path $ExtractRoot $Name))
            if (-not $Destination.StartsWith($ExpectedPrefix, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Unsafe release archive destination: $Name"
            }
        }
    } finally {
        $Zip.Dispose()
    }

    [IO.Compression.ZipFile]::ExtractToDirectory($ArchivePath, $ExtractRoot)
    $SourceRoot = Join-Path $ExtractRoot $ExpectedRoot
    $Installer = Join-Path $SourceRoot 'windows\install-package.ps1'
    $InstallerItem = Get-Item -LiteralPath $Installer -Force
    if (($InstallerItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'Release installer cannot be a reparse point.'
    }
    $SystemPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    & $SystemPowerShell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass `
        -File $Installer -SourceRoot $SourceRoot -ReleaseVersion $Version
    if ($LASTEXITCODE -ne 0) { throw "Package installer failed with exit code $LASTEXITCODE" }
    $BinRoot = Join-Path $env:LOCALAPPDATA 'MintCUARelay\bin'
    if (($env:Path -split ';') -notcontains $BinRoot) { $env:Path = "$BinRoot;$env:Path" }
} finally {
    if (Test-Path -LiteralPath $TempRoot) {
        Remove-Item -LiteralPath $TempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
