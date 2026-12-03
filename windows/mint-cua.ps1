[CmdletBinding()]
param(
    [Parameter(Position = 0)][ValidateSet('status', 'start', 'stop', 'restart', 'version')]
    [string]$Command = 'status'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$AppRoot = Split-Path -Parent $PSScriptRoot
$CurrentPath = Join-Path $AppRoot 'current.json'
if (-not (Test-Path -LiteralPath $CurrentPath -PathType Leaf)) {
    throw 'Mint CUA Relay is not installed correctly.'
}
$CurrentItem = Get-Item -LiteralPath $CurrentPath -Force
if (($CurrentItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'Mint CUA Relay current manifest cannot be a reparse point.'
}
$Current = Get-Content -LiteralPath $CurrentPath -Raw | ConvertFrom-Json
$Tasks = @($Current.tasks)
$InvalidTasks = @($Tasks | Where-Object { $_ -notmatch '^MintCUA-[0-9a-f]{12}-(Driver|Relay|Cloudflared)$' })
if ($Tasks.Count -ne 3 -or $InvalidTasks.Count -ne 0) {
    throw 'Mint CUA Relay task manifest is invalid.'
}

function Wait-TaskStopped([string]$Name) {
    for ($Attempt = 0; $Attempt -lt 20; $Attempt++) {
        $Task = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
        if ($null -eq $Task -or $Task.State -ne 'Running') { return }
        Start-Sleep -Milliseconds 500
    }
    throw "Task $Name did not stop within 10 seconds."
}

switch ($Command) {
    'version' {
        Write-Output "mint-cua $($Current.version)"
    }
    'status' {
        Write-Output "Installed version: $($Current.version)"
        Write-Output "Current release: $($Current.release_root)"
        foreach ($Name in $Tasks) {
            $Task = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
            if ($null -eq $Task) {
                Write-Output "$Name`: not registered"
            } else {
                $Info = Get-ScheduledTaskInfo -TaskName $Name
                Write-Output "$Name`: $($Task.State); last result $($Info.LastTaskResult)"
            }
        }
    }
    'start' {
        foreach ($Name in $Tasks) { Start-ScheduledTask -TaskName $Name }
        Write-Output 'Mint CUA tasks started.'
    }
    'stop' {
        foreach ($Name in @($Tasks[2], $Tasks[1], $Tasks[0])) {
            Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
            Wait-TaskStopped $Name
        }
        Write-Output 'Mint CUA tasks stopped.'
    }
    'restart' {
        foreach ($Name in @($Tasks[2], $Tasks[1], $Tasks[0])) {
            Stop-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
            Wait-TaskStopped $Name
        }
        foreach ($Name in $Tasks) { Start-ScheduledTask -TaskName $Name }
        Write-Output 'Mint CUA tasks restarted.'
    }
}
