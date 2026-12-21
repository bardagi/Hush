#Requires -Version 5.1
<#
    Hush.Actions.ps1
    Privileged action implementations and dispatch.

    This file is dot-sourced by the Hush compatibility loaders.
#>

function Invoke-HushKillProcess {
    param([Parameter(Mandatory)]$Action, [Parameter(Mandatory)]$Context)
    $name = [string]$Action.match.name
    $results = @()

    if (Test-HushProtectedProcess -Name $name) {
        Write-HushLog -Level Warning -Component 'kill' -Message "BLOCKED protected process '$name' (guardrail)"
        return , (New-HushResult 'killProcess' $name 'Blocked' 'protected by guardrail')
    }
    if (Test-HushExcluded -Type process -Name $name -Exclusions $Context.Exclusions) {
        Write-HushLog -Level Info -Component 'kill' -Message "Excluded '$name' by local policy"
        return , (New-HushResult 'killProcess' $name 'Excluded' 'local exclusion')
    }

    $killTree = ((Test-HushProp $Action 'killTree') -and $Action.killTree)
    if ($killTree) {
        # Use one consistent snapshot for root matching, names and ancestry.
        $allProcs = @(Get-CimInstance Win32_Process -ErrorAction Stop)
        $procs = @($allProcs | Where-Object { $_.Name -eq $name })
    } else {
        $safeName = $name.Replace("'", "''")
        $procs = @(Get-CimInstance Win32_Process -Filter "Name = '$safeName'" -ErrorAction Stop)
        $allProcs = $procs
    }

    # Optional narrowing by publisher company or executable path (@() keeps it an array).
    if ((Test-HushProp $Action.match 'company') -and $Action.match.company) {
        $procs = @($procs | Where-Object {
                $p = $_.ExecutablePath
                $p -and (Test-Path $p) -and ((Get-Item $p).VersionInfo.CompanyName -like $Action.match.company)
            })
    }
    if ((Test-HushProp $Action.match 'path') -and $Action.match.path) {
        $procs = @($procs | Where-Object { $_.ExecutablePath -and ($_.ExecutablePath -like $Action.match.path) })
    }

    if ($procs.Count -eq 0) {
        return , (New-HushResult 'killProcess' $name 'Skipped' 'no matching process running')
    }

    $byId = @{}
    foreach ($p in $allProcs) { $byId[[int]$p.ProcessId] = $p }
    if ($killTree) { $children = Get-HushChildIndex -AllProcs $allProcs }
    $trees = @{}
    foreach ($proc in $procs) {
        $rootId = [int]$proc.ProcessId
        $trees[$rootId] = @($rootId)
        if ($killTree) {
            $trees[$rootId] += @(Get-HushDescendantPids -ParentId $rootId -ChildrenByParent $children)
        }
    }

    $visibleTreePids = New-Object 'System.Collections.Generic.HashSet[int]'
    if ((Test-HushProp $Action 'backgroundOnly') -and $Action.backgroundOnly) {
        $sessionIds = @($trees.Values | ForEach-Object {
                foreach ($id in $_) { $byId[$id].SessionId }
            } | Select-Object -Unique)
        if (!$sessionIds -or @($sessionIds | Where-Object { $null -eq $_ -or $_ -lt 0 }).Count) {
            return , (New-HushResult 'killProcess' $name 'Skipped' 'background-only check unavailable; fail-closed')
        }
        $windowProbe = Get-HushVisibleWindowPids -SessionIds $sessionIds
        if (-not $windowProbe.Available) {
            return , (New-HushResult 'killProcess' $name 'Skipped' 'background-only check unavailable; fail-closed')
        }
        # Mark complete visible trees before processing any nested matches.
        $visible = New-Object 'System.Collections.Generic.HashSet[int]'
        foreach ($id in $windowProbe.VisiblePids) { [void]$visible.Add([int]$id) }
        foreach ($tree in $trees.Values) {
            if ($visible.Overlaps([int[]]$tree)) { $visibleTreePids.UnionWith([int[]]$tree) }
        }
    }

    $handled = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($proc in $procs) {
        foreach ($procId in $trees[[int]$proc.ProcessId]) {
            if (-not $handled.Add($procId)) { continue }
            $procName = [string]$byId[$procId].Name
            $target = "$procName (pid $procId)"
            if (!$procName -or (Test-HushProtectedProcess -Name $procName)) {
                $results += New-HushResult 'killProcess' $target 'Blocked' 'protected or unknown process'
            } elseif (Test-HushExcluded -Type process -Name $procName -Exclusions $Context.Exclusions) {
                $results += New-HushResult 'killProcess' $target 'Excluded' 'local exclusion'
            } elseif ($visibleTreePids.Contains($procId)) {
                $results += New-HushResult 'killProcess' $target 'Skipped' 'visible window in process tree'
            } elseif ($Context.Preview) {
                $results += New-HushResult 'killProcess' $target 'Preview' 'would stop (non-reversible)'
            } else {
                try {
                    Stop-Process -Id $procId -Force -ErrorAction Stop
                    $results += New-HushResult 'killProcess' $target 'Applied' 'stopped'
                } catch {
                    $results += New-HushResult 'killProcess' $target 'Error' $_.Exception.Message
                }
            }
        }
    }
    return $results
}

function Invoke-HushStopService {
    param([Parameter(Mandatory)]$Action, [Parameter(Mandatory)]$Context)
    $name = [string]$Action.name
    $disable = ((Test-HushProp $Action 'disable') -and $Action.disable)

    # Resolve to concrete services and act on each by OBJECT — never re-pass a string that a
    # cmdlet could glob (Get/Stop/Set-Service all accept wildcards). The validator already
    # forbids wildcards in the name; re-checking each resolved service is defence in depth so
    # a pattern can never reach WinDefend et al.
    $svcs = @(Get-Service -Name $name -ErrorAction SilentlyContinue)
    if ($svcs.Count -eq 0) { return , (New-HushResult 'stopService' $name 'Skipped' 'service not present') }

    $results = @()
    foreach ($svc in $svcs) {
        $svcName = $svc.Name
        if (Test-HushProtectedService -Name $svcName -Config $Context.Config) {
            Write-HushLog -Level Warning -Component 'service' -Message "BLOCKED protected service '$svcName' (guardrail)"
            $results += New-HushResult 'stopService' $svcName 'Blocked' 'protected by guardrail'
            continue
        }
        if (Test-HushExcluded -Type service -Name $svcName -Exclusions $Context.Exclusions) {
            $results += New-HushResult 'stopService' $svcName 'Excluded' 'local exclusion'
            continue
        }
        if ($Context.Preview) {
            $what = if ($disable) { 'would stop and disable' } else { 'would stop' }
            $results += New-HushResult 'stopService' $svcName 'Preview' $what
            continue
        }
        try {
            if (Test-HushProp $Context 'DefinitionName') {
                Initialize-HushChange -DefinitionName $Context.DefinitionName -ActionId $Action.id -Type service -Action $Action | Out-Null
            }
            if ($svc.Status -ne 'Stopped') { Stop-Service -InputObject $svc -Force -ErrorAction Stop }
            if ($disable) { Set-Service -InputObject $svc -StartupType Disabled -ErrorAction Stop }
            if (Test-HushProp $Context 'DefinitionName') {
                Complete-HushChange -DefinitionName $Context.DefinitionName -ActionId $Action.id
            }
            $detail = if ($disable) { 'stopped and disabled' } else { 'stopped' }
            $results += New-HushResult 'stopService' $svcName 'Applied' $detail
        } catch {
            $results += New-HushResult 'stopService' $svcName 'Error' $_.Exception.Message
        }
    }
    return $results
}

function Get-HushRunKeyPaths {
    param([string]$Scope = 'allUsers')
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    if ($Scope -ne 'machine') {
        try {
            foreach ($sid in (Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue).PSChildName) {
                if ($sid -match '^S-1-5-21' -and $sid -notlike '*_Classes') {
                    $paths += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Run"
                    $paths += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\RunOnce"
                }
            }
        } catch { }
    }
    return $paths
}

function Get-HushStartupFolders {
    param([string]$Scope = 'allUsers')
    $folders = @((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup'))
    if ($Scope -ne 'machine') {
        try {
            Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $p = Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
                if (Test-Path $p) { $folders += $p }
            }
        } catch { }
    }
    return $folders
}

function Invoke-HushRemoveAutostart {
    param([Parameter(Mandatory)]$Action, [Parameter(Mandatory)]$Context)
    $pattern = [string]$Action.name
    $scope = if (Test-HushProp $Action 'scope') { [string]$Action.scope } else { 'allUsers' }
    $results = @()

    # Exclusions are tested against each RESOLVED entry name below (not the definition's
    # pattern), so a local "never touch" list can spare an individual Run value / Startup
    # file / scheduled task that the pattern would otherwise sweep.

    switch ($Action.kind) {
        'registryRun' {
            foreach ($keyPath in (Get-HushRunKeyPaths -Scope $scope)) {
                $key = Get-Item -LiteralPath $keyPath -ErrorAction SilentlyContinue
                if (-not $key) { continue }
                foreach ($valName in @($key.GetValueNames() | Where-Object { $_ -like $pattern })) {
                    if (Test-HushExcluded -Type autostart -Name $valName -Exclusions $Context.Exclusions) {
                        $results += New-HushResult 'removeAutostart' "$keyPath\$valName" 'Excluded' 'local exclusion'
                        continue
                    }
                    if ($Context.Preview) {
                        $results += New-HushResult 'removeAutostart' "$keyPath\$valName" 'Preview' 'would remove Run value'
                        continue
                    }
                    try {
                        $backupFile = Backup-HushAutostart @{ kind='registryRun'; keyPath=$keyPath; valueName=$valName;
                            valueKind =$key.GetValueKind($valName).ToString();
                            valueData =$key.GetValue($valName, $null, 'DoNotExpandEnvironmentNames')
                        }
                        $change = Initialize-HushAutostartChange -DefinitionName $Context.DefinitionName -ActionId $Action.id -Target "$keyPath\$valName" -BackupFile $backupFile
                        Remove-ItemProperty -LiteralPath $keyPath -Name $valName -Force -ErrorAction Stop
                        Complete-HushChangeEntry -Entry $change
                        $results += New-HushResult 'removeAutostart' "$keyPath\$valName" 'Applied' 'Run value removed (backed up)'
                    } catch {
                        $results += New-HushResult 'removeAutostart' "$keyPath\$valName" 'Error' $_.Exception.Message
                    }
                }
            }
        }
        'startupFolder' {
            foreach ($folder in (Get-HushStartupFolders -Scope $scope)) {
                foreach ($item in @(Get-ChildItem -LiteralPath $folder -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like $pattern })) {
                    if (Test-HushExcluded -Type autostart -Name $item.Name -Exclusions $Context.Exclusions) {
                        $results += New-HushResult 'removeAutostart' $item.FullName 'Excluded' 'local exclusion'
                        continue
                    }
                    if ($Context.Preview) {
                        $results += New-HushResult 'removeAutostart' $item.FullName 'Preview' 'would remove Startup item'
                        continue
                    }
                    $backupFile = $null
                    try {
                        $backupFile = Backup-HushAutostart @{ kind = 'startupFolder'; originalPath = $item.FullName; fileName = $item.Name }
                        $backupDir = Split-Path -Parent $backupFile
                        Copy-Item -LiteralPath $item.FullName -Destination (Join-Path $backupDir $item.Name) -Force -ErrorAction Stop
                        $change = Initialize-HushAutostartChange -DefinitionName $Context.DefinitionName -ActionId $Action.id -Target $item.FullName -BackupFile $backupFile
                        Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop
                        Complete-HushChangeEntry -Entry $change
                        $results += New-HushResult 'removeAutostart' $item.FullName 'Applied' 'Startup item removed (backed up)'
                    } catch {
                        if ($backupFile -and (Test-Path -LiteralPath $backupFile)) {
                            $backupPayload = Join-Path (Split-Path -Parent $backupFile) $item.Name
                            if (-not (Test-Path -LiteralPath $backupPayload)) {
                                Remove-Item -LiteralPath $backupFile -Force -ErrorAction SilentlyContinue
                            }
                        }
                        $results += New-HushResult 'removeAutostart' $item.FullName 'Error' $_.Exception.Message
                    }
                }
            }
        }
        'scheduledTask' {
            $disableOnly = ((Test-HushProp $Action 'disableOnly') -and $Action.disableOnly)
            $taskPath = [string]$Action.taskPath
            foreach ($task in @(Get-ScheduledTask -TaskPath $taskPath -ErrorAction SilentlyContinue | Where-Object {
                        $_.TaskName -like $pattern
                    })) {
                $full = "$($task.TaskPath)$($task.TaskName)"
                if (Test-HushProtectedScheduledTask -Name $task.TaskName) {
                    $results += New-HushResult 'removeAutostart' $full 'Blocked' 'protected Hush task'
                    continue
                }
                if (Test-HushExcluded -Type autostart -Name $task.TaskName -Exclusions $Context.Exclusions) {
                    $results += New-HushResult 'removeAutostart' $full 'Excluded' 'local exclusion'
                    continue
                }
                if ($disableOnly -and ($task.State -eq 'Disabled' -or
                        ((Test-HushProp $task 'Settings') -and $task.Settings -and $task.Settings.Enabled -eq $false))) {
                    $results += New-HushResult 'removeAutostart' $full 'Skipped' 'scheduled task already disabled'
                    continue
                }
                if ($Context.Preview) {
                    $verb = if ($disableOnly) { 'would disable' } else { 'would unregister' }
                    $results += New-HushResult 'removeAutostart' $full 'Preview' "$verb scheduled task"
                    continue
                }
                try {
                    $xml = Export-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop
                    if ([string]::IsNullOrWhiteSpace([string]$xml)) {
                        throw 'Export-ScheduledTask returned empty XML; refusing to modify task without a valid backup.'
                    }
                    $backupFile = Backup-HushAutostart @{ kind='scheduledTask'; taskName=$task.TaskName; taskPath=$task.TaskPath;
                        disableOnly=$disableOnly; xml="$xml"
                    }
                    $change = Initialize-HushAutostartChange -DefinitionName $Context.DefinitionName -ActionId $Action.id -Target $full -BackupFile $backupFile
                    if ($disableOnly) {
                        Disable-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction Stop | Out-Null
                        $detail = 'scheduled task disabled (backed up)'
                    } else {
                        Unregister-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -Confirm:$false -ErrorAction Stop
                        $detail = 'scheduled task removed (backed up)'
                    }
                    Complete-HushChangeEntry -Entry $change
                    $results += New-HushResult 'removeAutostart' $full 'Applied' $detail
                } catch {
                    $results += New-HushResult 'removeAutostart' $full 'Error' $_.Exception.Message
                }
            }
        }
    }
    if ($results.Count -eq 0) { $results += New-HushResult 'removeAutostart' $pattern 'Skipped' 'no matching autostart entry' }
    return $results
}

function Invoke-HushSetRegistryValue {
    param([Parameter(Mandatory)]$Action, [Parameter(Mandatory)]$Context)
    $root = if ($Action.hive -eq 'HKLM') { 'HKLM:' } else { 'HKCU:' }
    $full = Join-Path $root $Action.path
    $target = "$full\$($Action.name)"

    # Re-check the registry write guardrail at action time (defence in depth vs validation):
    # deny dangerous keys, permit only the Policies allowlist — even for a signed definition.
    if (($script:HushRegHives -notcontains $Action.hive) -or
        -not (Test-HushSafeRegistryPath $Action.path) -or
        -not (Test-HushAllowedRegistryValue -Hive $Action.hive -Path $Action.path -Name $Action.name)) {
        Write-HushLog -Level Warning -Component 'registry' -Message "BLOCKED registry write '$target' (guardrail)"
        return , (New-HushResult 'setRegistryValue' $target 'Blocked' 'protected by guardrail')
    }

    if ($Context.Preview) {
        return , (New-HushResult 'setRegistryValue' $target 'Preview' "would set = $($Action.data)")
    }
    try {
        if (Test-HushProp $Context 'DefinitionName') {
            Initialize-HushChange -DefinitionName $Context.DefinitionName -ActionId $Action.id -Type registry -Action $Action | Out-Null
        }
        $data = ConvertTo-HushRegistryData -ValueType $Action.valueType -Data $Action.data
        if (-not (Test-Path -LiteralPath $full)) { New-Item -Path $full -Force | Out-Null }
        New-ItemProperty -LiteralPath $full -Name $Action.name -PropertyType $Action.valueType -Value $data -Force | Out-Null
        if (Test-HushProp $Context 'DefinitionName') {
            Complete-HushChange -DefinitionName $Context.DefinitionName -ActionId $Action.id
        }
        return , (New-HushResult 'setRegistryValue' $target 'Applied' "set = $($Action.data)")
    } catch {
        return , (New-HushResult 'setRegistryValue' $target 'Error' $_.Exception.Message)
    }
}

function Invoke-HushAction {
    param([Parameter(Mandatory)]$Action, [Parameter(Mandatory)]$Context)
    if ((Test-HushProp $Action 'optional') -and $Action.optional) {
        $selected = @()
        if (Test-HushProp $Context 'OptionalActionIds') { $selected = @($Context.OptionalActionIds) }
        if ($selected -notcontains [string]$Action.id) {
            return , (New-HushResult $Action.type ([string]$Action.id) 'NotSelected' 'optional action is not enabled locally')
        }
    }
    switch ($Action.type) {
        'killProcess' { Invoke-HushKillProcess     -Action $Action -Context $Context }
        'stopService' { Invoke-HushStopService     -Action $Action -Context $Context }
        'removeAutostart' { Invoke-HushRemoveAutostart -Action $Action -Context $Context }
        'setRegistryValue' { Invoke-HushSetRegistryValue -Action $Action -Context $Context }
        default { New-HushResult $Action.type '' 'Error' 'unknown action type' }
    }
}

