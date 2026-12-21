#Requires -Version 5.1
# UI-independent operations. The caller loads Hush.Common.ps1 in the same runspace.

function Get-HushCatalog {
    $config = Get-HushConfig
    $catalog = Get-HushCatalogFiles
    if (-not $catalog) { return }
    $mb = [IO.File]::ReadAllBytes($catalog.Manifest)
    $sb = [IO.File]::ReadAllBytes($catalog.ManifestSig)
    if (-not (Test-HushSignature -Data $mb -Signature $sb -PublicKeyXml $config.publicKeyXml)) {
        throw 'Invalid cached catalog signature.'
    }
    $manifest = [Text.Encoding]::UTF8.GetString($mb) | ConvertFrom-Json
    $valid = Test-HushManifest -Manifest $manifest -AllowExpired
    if (-not $valid.Ok) { throw ($valid.Errors -join ', ') }
    $definitions = @()
    foreach ($entry in $manifest.definitions) {
        $bytes = Get-HushVerifiedBytes -Path (Join-Path $catalog.Root $entry.file) -Sha256 $entry.sha256
        if ($null -eq $bytes) { throw "Missing or invalid definition: $($entry.name)" }
        $definition = ConvertFrom-HushDefinitionBytes -Bytes $bytes
        $definitionValid = Test-HushDefinition -Def $definition
        if (-not $definitionValid.Ok -or -not (Test-HushManifestDefinitionMatch -Entry $entry -Definition $definition)) {
            throw "Invalid definition: $($entry.name)"
        }
        $entry | Add-Member definition $definition -Force
        $definitions += $entry
    }
    return $definitions
}

function Get-HushOperationStatus {
    param([string]$Name)
    $paths = Get-HushPaths
    if ($Name -eq 'Hush-Fetch') {
        $doc = Read-HushJson -Path $paths.FetchStatus
        if (Test-HushProp $doc 'operationId') { return $doc }
    } else {
        $doc = Read-HushJson -Path $paths.State
        if (Test-HushProp $doc 'lastEnforceOperationId') {
            $result = [pscustomobject]@{ operationId = $doc.lastEnforceOperationId; status = $doc.lastEnforceStatus }
            if ($result.status -eq 'failed') { $result | Add-Member error $doc.lastEnforceError }
            return $result
        }
    }
    return [pscustomobject]@{ operationId = $null; status = 'unknown' }
}

function Start-HushTask {
    param([ValidateSet('Hush-Fetch', 'Hush-Enforce')][string]$Name)
    # Never substitute the elevated GUI identity for either scheduled principal.
    $task = Get-ScheduledTask -TaskPath '\' -TaskName $Name -ErrorAction Stop
    if (-not $task -or $task.State -eq 'Disabled') { throw "$Name is unavailable. Check the Hush installation." }
    if ($task.State -in @('Running', 'Queued')) { throw "$Name is already running." }
    $before = Get-HushOperationStatus -Name $Name
    Start-ScheduledTask -TaskPath '\' -TaskName $Name -ErrorAction Stop
    $deadline = [datetime]::UtcNow.AddMinutes(5)
    do {
        Start-Sleep -Milliseconds 500
        $result = Get-HushOperationStatus -Name $Name
        if ($result.operationId -and $result.operationId -ne $before.operationId) {
            if ($result.status -eq 'succeeded') { return }
            if ($result.status -eq 'failed') { throw "$Name failed. $($result.error)" }
        }
    } while ([datetime]::UtcNow -lt $deadline)
    throw "Could not confirm completion of $Name. Check Status and Task Scheduler."
}

function Get-HushRemovedSelection {
    param($Previous, $Selection)
    if (-not $Previous) { return }
    foreach ($name in $Previous.enabled) {
        if ($Selection.enabled -notcontains $name) {
            [pscustomobject]@{ Name = $name; ActionIds = @() }
        }
    }
    if (-not (Test-HushProp $Previous 'optionalActions') -or -not $Previous.optionalActions) { return }
    foreach ($property in $Previous.optionalActions.PSObject.Properties) {
        $name = $property.Name
        if ($Previous.enabled -contains $name -and $Selection.enabled -notcontains $name) { continue }
        $selected = @()
        if (Test-HushProp $Selection.optionalActions $name) { $selected = @($Selection.optionalActions.$name) }
        $removed = @($property.Value | Where-Object { $selected -notcontains $_ })
        if ($removed.Count) { [pscustomobject]@{ Name = $name; ActionIds = $removed } }
    }
}

function Invoke-HushSettingsOperation {
    param([string]$Operation, $Request, [string]$Enforcer)
    switch ($Operation) {
        'Preview' {
            $items = @(& $Enforcer -Preview -PreviewDefinition $Request.Name -PreviewOptionalActions $Request.Ids)
            $failed = @($items | Where-Object { $_.Status -eq 'Error' })
            if ($failed.Count) { throw ($failed.Detail -join [Environment]::NewLine) }
            if ($LASTEXITCODE -ne 0) { throw 'Preview failed. See the Hush log for details.' }
            return $items
        }
        'Fetch' {
            Start-HushTask -Name 'Hush-Fetch'
            return Get-HushCatalog
        }
        'Enforce' { Start-HushTask -Name 'Hush-Enforce' }
        'Restore' {
            $lock = Enter-HushCatalogLock
            try {
                $entry = (Get-HushChangeJournal).changes | Where-Object {
                    $_.type -eq 'autostart' -and -not $_.restored -and $_.backupFile -eq $Request
                } | Select-Object -First 1
                if ($entry) { Restore-HushChangeEntry -Entry $entry | Out-Null }
                else { Restore-HushBackup -BackupFile $Request }
            } finally { Exit-HushCatalogLock -Lock $lock }
        }
        'Save' {
            # Rollback and publication must share the lock with enforcement.
            $lock = Enter-HushCatalogLock
            try {
                $path = (Get-HushPaths).Enabled
                $current = Read-HushJson -Path $path
                if (($current | ConvertTo-Json -Depth 8) -cne ($Request.Previous | ConvertTo-Json -Depth 8)) {
                    throw 'Another window changed the selections. Reopen Settings before saving.'
                }
                foreach ($change in @(Get-HushRemovedSelection -Previous $current -Selection $Request.Selection)) {
                    $results = @(Restore-HushChanges -DefinitionName $change.Name -ActionIds $change.ActionIds)
                    foreach ($result in $results) {
                        if ($result.Status -eq 'Error') { throw "Selections unchanged. Restore failed for $($change.Name). $($result.Detail)" }
                    }
                }
                Write-HushJsonAtomic -Path $path -Object $Request.Selection
            } finally { Exit-HushCatalogLock -Lock $lock }
        }
        default { throw "Unknown operation '$Operation'." }
    }
}
