#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

BeforeAll {
    . (Join-Path $PSScriptRoot '..\src\Hush.Common.ps1')
    . (Join-Path $PSScriptRoot '..\gui\Hush.Operations.ps1')
    $script:originalRoot = $env:HUSH_ROOT
}

AfterAll {
    $env:HUSH_ROOT = $script:originalRoot
}

Describe 'Process selection' {
    BeforeEach {
        $script:action = [pscustomobject]@{ type = 'killProcess'; match = [pscustomobject]@{ name = 'Example.exe' } }
        $script:ctx = [pscustomobject]@{ Preview = $true; Exclusions = [pscustomobject]@{ processes = @('keep*') } }
        Mock Get-CimInstance {
            [pscustomobject]@{ Name = 'Example.exe'; ProcessId = 100; ParentProcessId = 1; SessionId = 1 }
            if (-not $Filter) {
                [pscustomobject]@{ Name = 'keep.exe'; ProcessId = 111; ParentProcessId = 100; SessionId = 1 }
                [pscustomobject]@{ Name = 'Example.exe'; ProcessId = 120; ParentProcessId = 100; SessionId = 1 }
                [pscustomobject]@{ Name = 'other.exe'; ProcessId = 125; ParentProcessId = 120; SessionId = 2 }
            }
        }
    }
    It 'handles one non-tree process under StrictMode' {
        (Invoke-HushAction $script:action $script:ctx).Status | Should -Be Preview
    }
    It 'uses one snapshot, skips excluded children and handles overlapping trees once' {
        $script:action | Add-Member killTree $true
        $rows = @(Invoke-HushAction $script:action $script:ctx)
        $rows.Count | Should -Be 4
        ($rows | Where-Object Status -EQ Excluded).Target | Should -Be 'keep.exe (pid 111)'
        @($rows | Where-Object Target -EQ 'Example.exe (pid 120)').Count | Should -Be 1
        Should -Invoke Get-CimInstance -Exactly -Times 1
    }
    It 'protects every matching branch when a descendant has a visible window' {
        $script:action | Add-Member killTree $true
        $script:action | Add-Member backgroundOnly $true
        Mock Get-HushVisibleWindowPids { [pscustomobject]@{ Available = $true; VisiblePids = @(125) } }
        $rows = @(Invoke-HushAction $script:action $script:ctx)
        @($rows | Where-Object Status -EQ Preview).Count | Should -Be 0
        Should -Invoke Get-HushVisibleWindowPids -ParameterFilter { $SessionIds -contains 2 }
    }
}

Describe 'Autostart recovery' {
    BeforeEach {
        $env:HUSH_ROOT = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:ctx = [pscustomobject]@{ Preview = $false; Exclusions = $null; DefinitionName = 'example' }
        $script:action = [pscustomobject]@{ type = 'removeAutostart'; kind = 'scheduledTask'; taskPath = '\'; name = 'Example*'; id = 'example-task'; disableOnly = $true }
        $script:taskState = 'Ready'
        Mock Get-ScheduledTask { [pscustomobject]@{ TaskPath = '\'; TaskName = 'ExampleTask'; State = $script:taskState } }
        Mock Export-ScheduledTask { "<Task><State>$script:taskState</State></Task>" }
        Mock Disable-ScheduledTask {
            $journal = Read-HushJson -Path (Get-HushPaths).Changes
            if ($journal.changes[0].applied -or $journal.changes[0].restored) { throw 'Missing pending change' }
            $script:taskState = 'Disabled'
        }
        Mock Register-ScheduledTask { $script:taskState = ([xml]$Xml).Task.State }
        Mock Write-HushLog { }
    }
    It 'journals before disabling and restores the first state after repeated runs' {
        (Invoke-HushAction $script:action $script:ctx).Status | Should -Be Applied
        (Invoke-HushAction $script:action $script:ctx).Status | Should -Be Skipped
        Should -Invoke Export-ScheduledTask -Exactly -Times 1
        Should -Invoke Disable-ScheduledTask -Exactly -Times 1
        (Restore-HushChanges -All).Status | Should -Be Applied
        $script:taskState | Should -Be Ready
    }
    It 'retires the journal entry after restoring the matching backup in Settings' {
        (Invoke-HushAction $script:action $script:ctx).Status | Should -Be Applied
        $path = (Get-HushChangeJournal).changes[0].backupFile
        Invoke-HushSettingsOperation -Operation Restore -Request $path
        (Read-HushJson -Path (Get-HushPaths).Changes).changes[0].restored | Should -BeTrue
        @(Restore-HushChanges -All).Count | Should -Be 0
        Should -Invoke Register-ScheduledTask -Exactly -Times 1
    }
    It 'refuses to silently replace an unreadable journal structure' {
        Write-HushJsonAtomic -Path (Get-HushPaths).Changes -Object ([pscustomobject]@{ changes = $null })
        { Restore-HushChanges -All } | Should -Throw '*Invalid change journal*'
    }
    It 'retains the first backup when an updater re-enables the task' {
        Mock Disable-ScheduledTask { $script:taskState = 'Disabled' }
        (Invoke-HushAction $script:action $script:ctx).Status | Should -Be Applied
        $script:taskState = 'Running'
        (Invoke-HushAction $script:action $script:ctx).Status | Should -Be Applied
        (Restore-HushChanges -All).Status | Should -Be Applied
        $script:taskState | Should -Be Ready
    }
    It 'does not mutate the task when the journal cannot be written' {
        Mock Set-HushChangeEntry { throw 'write failed' }
        (Invoke-HushAction $script:action $script:ctx).Status | Should -Be Error
        Should -Invoke Disable-ScheduledTask -Exactly -Times 0
    }
    It 'retains pending changes through interruption and failed restore' {
        Mock Disable-ScheduledTask { throw 'interrupted' }
        Mock Register-ScheduledTask { throw 'restore failed' }
        (Invoke-HushAction $script:action $script:ctx).Status | Should -Be Error
        (Restore-HushChanges -All).Status | Should -Be Error
        (Read-HushJson -Path (Get-HushPaths).Changes).changes[0].restored | Should -BeFalse
    }
    It 'restores distinct same-name shortcuts captured in the same second' {
        $script:folders = @()
        foreach ($user in 'Alice', 'Bob') {
            $folder = Join-Path $env:HUSH_ROOT $user
            New-Item -Path $folder -ItemType Directory -Force | Out-Null
            $script:folders += $folder
            Set-Content -LiteralPath (Join-Path $folder 'Example.lnk') -Value $user
        }
        Mock Get-HushStartupFolders { $script:folders }
        Mock Get-Date { '20261221-120000' } -ParameterFilter { $Format -eq 'yyyyMMdd-HHmmss' }
        $script:action.kind = 'startupFolder'
        $rows = @(Invoke-HushAction $script:action $script:ctx)
        @($rows | Where-Object Status -EQ Applied).Count | Should -Be 2
        @(Restore-HushChanges -All | Where-Object Status -EQ Applied).Count | Should -Be 2
        foreach ($folder in $script:folders) {
            Get-Content -LiteralPath (Join-Path $folder 'Example.lnk') | Should -Be (Split-Path -Leaf $folder)
        }
    }
}

Describe 'Settings, scheduling and catalog state' {
    BeforeEach {
        $env:HUSH_ROOT = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:paths = Get-HushPaths
    }
    It 'saves the initial selection with empty optional actions and rejects stale edits' {
        $previous = '{"enabled":[],"optionalActions":{}}' | ConvertFrom-Json
        Write-HushJsonAtomic $script:paths.Enabled $previous
        $selection = '{"enabled":["example"],"optionalActions":{}}' | ConvertFrom-Json
        $request = [pscustomobject]@{ Previous = $previous; Selection = $selection }
        Invoke-HushSettingsOperation -Operation Save -Request $request
        (Read-HushJson -Path $script:paths.Enabled).enabled[0] | Should -Be example
        { Invoke-HushSettingsOperation -Operation Save -Request $request } | Should -Throw '*Another window*'
    }
    It 'only restores disabled definitions and removed optional IDs' {
        $previous = '{"enabled":["a","b"],"optionalActions":{"a":["x"],"b":["y","z"]}}' | ConvertFrom-Json
        $selection = '{"enabled":["b"],"optionalActions":{"b":["z"]}}' | ConvertFrom-Json
        $changes = @(Get-HushRemovedSelection $previous $selection)
        $changes.Count | Should -Be 2
        $changes[0].Name | Should -Be a
        $changes[0].ActionIds.Count | Should -Be 0
        $changes[1].ActionIds | Should -Be y
    }
    It 'starts a task once and waits for a new completed operation' {
        Mock Get-ScheduledTask { [pscustomobject]@{ State = 'Ready' } }
        Mock Start-ScheduledTask { }
        Mock Start-Sleep { }
        $script:poll = 0
        Mock Get-HushOperationStatus {
            $script:poll++
            if ($script:poll -le 2) { return [pscustomobject]@{ operationId = 'old'; status = 'succeeded' } }
            if ($script:poll -eq 3) { return [pscustomobject]@{ operationId = 'new'; status = 'running' } }
            [pscustomobject]@{ operationId = 'new'; status = 'succeeded' }
        }
        Start-HushTask -Name Hush-Fetch
        Should -Invoke Start-ScheduledTask -Times 1 -Exactly
        Should -Invoke Get-HushOperationStatus -Times 4 -Exactly
    }
    It 'propagates monitoring errors without a second execution' {
        Mock Get-ScheduledTask { [pscustomobject]@{ State = 'Ready' } }
        Mock Start-ScheduledTask { }
        Mock Start-Sleep { throw 'monitor unavailable' }
        { Start-HushTask -Name Hush-Enforce } | Should -Throw '*monitor unavailable*'
        Should -Invoke Start-ScheduledTask -Times 1 -Exactly
    }
    It 'migrates quiet hours as an array when installing to an explicit root' {
        Write-HushJsonAtomic $script:paths.State ([pscustomobject]@{ quietHours = @([pscustomobject]@{ start = '22:30'; end = '06:00' }); snoozeUntil = '2999-01-01T00:00:00Z' })
        $env:HUSH_ROOT = Join-Path $TestDrive 'other'
        Get-HushPreferences -Paths $script:paths | Out-Null
        $prefs = Read-HushJson $script:paths.Preferences
        $prefs.quietHours.GetType().IsArray | Should -BeTrue
        $prefs.quietHours[0].start | Should -Be '22:30'
        (Test-HushSnoozed $prefs).Snoozed | Should -BeTrue
    }
    It 'requires non-null manifest timestamps even when expiry is advisory' {
        foreach ($field in 'publishedAt', 'expiresAt') {
            $manifest = Read-HushJson (Join-Path $PSScriptRoot 'fixtures\definitions\manifest.json')
            $manifest.$field = $null
            (Test-HushManifest $manifest -AllowExpired).Ok | Should -BeFalse
        }
    }
    It 'parses only the previously verified buffer and rejects changed cache bytes' {
        $path = Join-Path $TestDrive 'definition.json'
        Set-Content -LiteralPath $path -Value '{"name":"original"}' -Encoding UTF8
        $hash = Get-HushFileSha256Hex $path
        $verified = Get-HushVerifiedBytes $path $hash
        Set-Content -LiteralPath $path -Value '{"name":"replacement"}' -Encoding UTF8
        (ConvertFrom-HushDefinitionBytes $verified).name | Should -Be original
        Get-HushVerifiedBytes $path $hash | Should -BeNullOrEmpty
    }
}
