#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
    Uninstall-Hush.ps1 — removes the scheduled tasks, Event Log source, Start-Menu
    shortcut, and (optionally) the install directory.

    By default the install directory C:\ProgramData\Hush is left in place so logs and
    autostart backups survive. Pass -RemoveData to delete everything.
#>

[CmdletBinding()]
param([switch]$RemoveData)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Write-Host 'Removing Hush ...' -ForegroundColor Cyan
$root = Join-Path $env:ProgramData 'Hush'

# Prevent a new run between rollback and removal. Drain running instances rather
# than interrupting them mid-change. Restore the original schedule on failure.
if ($env:HUSH_ROOT -and $env:HUSH_ROOT -ne $root) { throw 'Clear HUSH_ROOT before uninstalling the machine installation.' }
$scheduler = New-Object -ComObject Schedule.Service
$scheduler.Connect()
$folder = $scheduler.GetFolder('\')
$tasks = @($folder.GetTasks(1) | Where-Object { $_.Name -in @('Hush-Fetch', 'Hush-Enforce') })
$paused = @()
try {
    foreach ($task in $tasks) {
        if ($task.Enabled) {
            $task.Enabled = $false
            $paused += $task
        }
    }
    $deadline = [datetime]::UtcNow.AddMinutes(5)
    foreach ($task in $tasks) {
        while ($task.GetInstances(0).Count -gt 0) {
            if ([datetime]::UtcNow -ge $deadline) { throw "Timed out waiting for $($task.Name). Uninstall aborted." }
            Start-Sleep -Milliseconds 500
        }
    }

    $rollbackScript = Join-Path $root 'bin\Invoke-Hush.ps1'
    $changesPath = Join-Path $root 'changes.json'
    if (Test-Path -LiteralPath $changesPath) {
        if (-not (Test-Path -LiteralPath $rollbackScript -PathType Leaf)) { throw 'Missing rollback script. Reinstall before removing Hush.' }
        & $rollbackScript -RollbackAll | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Hush rollback failed; uninstall aborted and data was preserved.' }
        Write-Host '  restored Hush-managed reversible changes'
    }
} catch {
    foreach ($task in $paused) {
        try { $task.Enabled = $true } catch { Write-Warning "Could not re-enable $($task.Name): $_" }
    }
    throw
}

foreach ($task in $tasks) {
    Unregister-ScheduledTask -TaskPath '\' -TaskName $task.Name -Confirm:$false -ErrorAction Stop
    Write-Host "  removed scheduled task $($task.Name)"
}

$shortcut = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Hush Settings.lnk'
if (Test-Path $shortcut) { Remove-Item $shortcut -Force; Write-Host '  removed Start-Menu shortcut' }

try {
    if ([System.Diagnostics.EventLog]::SourceExists('Hush')) {
        Remove-EventLog -Source 'Hush'
        Write-Host '  removed Event Log source'
    }
} catch { }

if ($RemoveData) {
    if (Test-Path $root) {
        # Restore inheritance so removal isn't blocked by the hardened ACL.
        & icacls $root /reset /T /C | Out-Null
        Remove-Item -Path $root -Recurse -Force
        Write-Host "  deleted $root"
    }
} else {
    Write-Host "  kept data at $root (use -RemoveData to delete logs, backups, config)"
}

Write-Host 'Hush uninstalled.' -ForegroundColor Green
