#Requires -Version 5.1
<#
    Invoke-Hush.ps1   (ENFORCER)

    Runs as NT AUTHORITY\SYSTEM on a schedule. NEVER touches the network. Reads the
    locally cached, signed catalog, RE-VERIFIES it against the pinned public key (the
    trust boundary versus the lower-privileged fetcher), then applies the actions for
    each admin-enabled definition — honouring hard guardrails, local exclusions, the
    snooze / quiet-hours gate, and -Preview (dry-run).

    -Preview : compute and emit what WOULD happen without changing anything (used by GUI).
#>

[CmdletBinding()]
param(
    [switch]$Preview,
    [string]$PreviewDefinition,
    [string[]]$PreviewOptionalActions = @(),
    [string]$RollbackDefinition,
    [string[]]$RollbackActionIds = @(),
    [switch]$RollbackAll
)

# A definition-targeted request is always a dry run. This prevents a caller from
# accidentally applying a disabled definition merely by supplying its preview target.
if ($PreviewDefinition) { $Preview = $true }
if ($Preview -and ($RollbackAll -or $RollbackDefinition)) { throw 'Preview cannot restore changes.' }

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'Hush.Common.ps1')

$allResults = New-Object System.Collections.Generic.List[object]
$errs = 0
$catalogLock = $null
$enforceOperationId = [guid]::NewGuid().ToString('N')
$paths = $null

try {
    $paths = Get-HushPaths
    $config = Get-HushConfig
    if (-not $config) { throw "Config not found at $($paths.Config)" }
    $catalogLock = Enter-HushCatalogLock
    if ($RollbackAll -or $RollbackDefinition) {
        $rollbackResults = @(Restore-HushChanges -DefinitionName $RollbackDefinition -ActionIds $RollbackActionIds -All:$RollbackAll)
        $rollbackResults
        $rollbackErrors = @($rollbackResults | Where-Object { $_.Status -eq 'Error' }).Count
        Exit-HushCatalogLock -Lock $catalogLock
        $catalogLock = $null
        if ($rollbackErrors -gt 0) { exit 1 }
        exit 0
    }
    $enabledDoc = Read-HushJson -Path $paths.Enabled
    $enabled = @(); if ($enabledDoc -and $enabledDoc.enabled) { $enabled = @($enabledDoc.enabled) }
    $optionalActionsByDefinition = @{}
    if ($enabledDoc -and (Test-HushProp $enabledDoc 'optionalActions') -and $enabledDoc.optionalActions) {
        foreach ($p in $enabledDoc.optionalActions.PSObject.Properties) { $optionalActionsByDefinition[$p.Name] = @($p.Value) }
    }
    if ($PreviewDefinition) {
        $enabled = @($PreviewDefinition)
        $optionalActionsByDefinition[$PreviewDefinition] = @($PreviewOptionalActions)
    }
    $exclusions = Read-HushJson -Path $paths.Exclusions
    $state = Read-HushJson -Path $paths.State
    if (-not $state) { $state = [pscustomobject]@{} }
    $preferences = Get-HushPreferences
    if (-not $Preview) {
        $state | Add-Member lastEnforceOperationId $enforceOperationId -Force
        $state | Add-Member lastEnforceStatus 'running' -Force
        $state | Add-Member lastEnforceRequestedUtc ([datetime]::UtcNow.ToString('o')) -Force
        Write-HushJsonAtomic -Path $paths.State -Object $state
    }

    # --- Snooze / quiet-hours gate (preview bypasses so you can always see the plan) ---
    if (-not $Preview) {
        $snooze = Test-HushSnoozed -State $preferences
        if ($snooze.Snoozed) {
            Write-HushLog -Component 'enforce' -Message "Enforcement skipped ($($snooze.Reason))."
            $state | Add-Member lastEnforceUtc ([datetime]::UtcNow.ToString('o')) -Force
            $state | Add-Member lastEnforceResult "skipped: $($snooze.Reason)" -Force
            $state | Add-Member lastEnforceExitCode 0 -Force
            $state | Add-Member lastEnforceStatus 'succeeded' -Force
            $state | Add-Member lastEnforceError $null -Force
            $state | Add-Member lastEnforceCompletedUtc ([datetime]::UtcNow.ToString('o')) -Force
            Write-HushJsonAtomic -Path $paths.State -Object $state
            Exit-HushCatalogLock -Lock $catalogLock
            $catalogLock = $null
            exit 0
        }
    }

    if ($enabled.Count -eq 0) {
        Write-HushLog -Component 'enforce' -Message 'No definitions enabled — nothing to do.'
    }

    # --- Re-verify the cached catalog against the pinned public key ---
    $catalog = Get-HushCatalogFiles
    if (-not $catalog) {
        throw 'No cached catalog yet (fetcher has not produced a verified manifest). Skipping.'
    }
    $manifestBytes = [System.IO.File]::ReadAllBytes($catalog.Manifest)
    $sigBytes = [System.IO.File]::ReadAllBytes($catalog.ManifestSig)
    if (-not (Test-HushSignature -Data $manifestBytes -Signature $sigBytes -PublicKeyXml $config.publicKeyXml)) {
        throw 'Cached manifest signature INVALID — refusing to apply anything.'
    }
    $manifest = [System.Text.Encoding]::UTF8.GetString($manifestBytes) | ConvertFrom-Json
    $manifestValid = Test-HushManifest -Manifest $manifest -AllowExpired
    if (-not $manifestValid.Ok) {
        throw "Cached manifest validation failed — $($manifestValid.Errors -join '; ') — refusing to apply anything."
    }

    # --- Manifest-level anti-rollback ---
    # Per-definition versions block a single-definition rollback; catalogVersion blocks a
    # replayed catalog that drops or withholds definitions.
    $priorCatalogVersion = 0
    if ((Test-HushProp $state 'catalogVersion') -and $state.catalogVersion) {
        try { $priorCatalogVersion = [int64]$state.catalogVersion } catch { }
    }
    if ($manifestValid.CatalogVersion -lt $priorCatalogVersion) {
        throw "Cached catalog rollback blocked (v$($manifestValid.CatalogVersion) < last-applied v$priorCatalogVersion) — refusing to apply anything."
    }

    $byName = @{}
    foreach ($e in @($manifest.definitions)) {
        # Re-validate each entry's own fields (name/file/sha256) before they index the cache
        # or feed Join-Path — the trust boundary versus the lower-privileged fetcher.
        $entryValid = Test-HushManifestEntry -Entry $e
        if (-not $entryValid.Ok) {
            Write-HushLog -Level Warning -Component 'enforce' -Message "Manifest entry rejected — $($entryValid.Errors -join '; ') — ignored."
            continue
        }
        $byName[$e.name] = $e
    }

    # --- Stale-definition alert ---
    # The fetcher records its last success in fetch-status.json (the cache dir it owns);
    # fall back to the manifest cache mtime if that file is missing.
    $lastFetch = $null
    $fetchStatus = Read-HushJson -Path $paths.FetchStatus
    if ((Test-HushProp $fetchStatus 'lastFetchUtc') -and $fetchStatus.lastFetchUtc) {
        try { $lastFetch = ConvertTo-HushUtc $fetchStatus.lastFetchUtc } catch { }
    }
    if (-not $lastFetch) { $lastFetch = (Get-Item $catalog.Manifest).LastWriteTimeUtc }
    $ageHours = ([datetime]::UtcNow - $lastFetch).TotalHours
    $maxAge = if (Test-HushProp $config 'maxDefinitionAgeHours') { [double]$config.maxDefinitionAgeHours } else { 72 }
    $stale = $ageHours -gt $maxAge
    $expired = $manifestValid.ExpiresAt -and ([datetime]::UtcNow -gt $manifestValid.ExpiresAt)
    if ($stale) {
        Write-HushLog -Level Warning -Component 'enforce' -Message ("Definitions are STALE: last verified fetch {0:N1}h ago (> {1}h)." -f $ageHours, $maxAge)
    }
    if ($expired) {
        Write-HushLog -Level Warning -Component 'enforce' -Message ("Catalog v{0} is expired (expires {1:o}); continuing with last-known-good policy." -f $manifestValid.CatalogVersion, $manifestValid.ExpiresAt)
    }

    # --- Applied-version tracking for anti-rollback ---
    $applied = @{}
    if ((Test-HushProp $state 'appliedVersions') -and $state.appliedVersions) {
        foreach ($p in $state.appliedVersions.PSObject.Properties) { $applied[$p.Name] = $p.Value }
    }

    $context = [pscustomobject]@{ Preview = [bool]$Preview; Exclusions = $exclusions; Config = $config; OptionalActionIds = @(); DefinitionName = $null }

    foreach ($name in $enabled) {
        if (-not $byName.ContainsKey($name)) {
            if ($Preview) { throw "Enabled '$name' is not in the signed catalog — ignored." }
            Write-HushLog -Level Warning -Component 'enforce' -Message "Enabled '$name' is not in the signed catalog — ignored."
            continue
        }
        $entry = $byName[$name]
        $defPath = Join-Path $catalog.Root $entry.file
        # Parse only the buffer checked against the signed manifest.
        $defBytes = Get-HushVerifiedBytes -Path $defPath -Sha256 $entry.sha256
        if ($null -eq $defBytes) {
            $message = "'$name' cache file missing or hash mismatch."
            if ($Preview) { throw $message }
            Write-HushLog -Level Warning -Component 'enforce' -Message $message
            continue
        }
        $def = ConvertFrom-HushDefinitionBytes -Bytes $defBytes
        $valid = Test-HushDefinition -Def $def
        if (-not $valid.Ok) {
            if ($Preview) { throw "'$name' failed schema re-check — $($valid.Errors -join '; ') — skipped." }
            Write-HushLog -Level Warning -Component 'enforce' -Message "'$name' failed schema re-check — $($valid.Errors -join '; ') — skipped."
            continue
        }
        if (-not (Test-HushManifestDefinitionMatch -Entry $entry -Definition $def)) {
            if ($Preview) { throw "'$name' manifest metadata mismatch — skipped." }
            Write-HushLog -Level Warning -Component 'enforce' -Message "'$name' manifest metadata mismatch — skipped."
            continue
        }
        if ($applied.ContainsKey($name) -and ($def.definitionVersion -lt $applied[$name])) {
            if ($Preview) { throw "'$name' rollback blocked (v$($def.definitionVersion) < applied v$($applied[$name])) — skipped." }
            Write-HushLog -Level Warning -Component 'enforce' -Message "'$name' rollback blocked (v$($def.definitionVersion) < applied v$($applied[$name])) — skipped."
            continue
        }

        $verb = if ($Preview) { 'Preview' } else { 'Applying' }
        Write-HushLog -Component 'enforce' -Message "$verb '$name' (v$($def.definitionVersion))."
        $context.OptionalActionIds = if ($optionalActionsByDefinition.ContainsKey($name)) {
            @($optionalActionsByDefinition[$name])
        } else { @() }
        $context.DefinitionName = $name
        $defErrors = 0
        foreach ($action in @($def.actions)) {
            foreach ($r in @(Invoke-HushAction -Action $action -Context $context)) {
                $allResults.Add($r)
                $msg = "[$name] $($r.Type) $($r.Target): $($r.Status) — $($r.Detail)"
                if ($r.Status -eq 'Error') {
                    $defErrors++
                    Write-HushLog -Level Error -Component 'enforce' -Message $msg
                } elseif ($r.Status -in @('Blocked', 'Excluded')) { Write-HushLog -Level Warning -Component 'enforce' -Message $msg }
                else { Write-HushLog -Component 'enforce' -Message $msg }
            }
        }
        if (-not $Preview -and $defErrors -eq 0) { $applied[$name] = $def.definitionVersion }
    }

    # --- Persist state (skip in preview so dry-runs are side-effect free) ---
    if (-not $Preview) {
        $appl = @($allResults | Where-Object { $_.Status -eq 'Applied' }).Count
        $errs = @($allResults | Where-Object { $_.Status -eq 'Error' }).Count
        $blocked = @($allResults | Where-Object { $_.Status -in @('Blocked', 'Excluded') }).Count
        $errorDetails = @($allResults | Where-Object { $_.Status -eq 'Error' } |
                ForEach-Object { "$($_.Type) $($_.Target): $($_.Detail)" })
        $state | Add-Member appliedVersions ([pscustomobject]$applied) -Force
        $state | Add-Member catalogVersion $manifestValid.CatalogVersion -Force
        $state | Add-Member catalogExpired ([bool]$expired) -Force
        $state | Add-Member staleDefinitions ([bool]$stale) -Force
        $state | Add-Member lastEnforceUtc ([datetime]::UtcNow.ToString('o')) -Force
        $state | Add-Member lastEnforceResult "applied=$appl errors=$errs blocked/excluded=$blocked" -Force
        $state | Add-Member lastEnforceExitCode $(if ($errs -gt 0) { 1 } else { 0 }) -Force
        $state | Add-Member lastEnforceStatus $(if ($errs -gt 0) { 'failed' } else { 'succeeded' }) -Force
        $state | Add-Member lastEnforceError $(if ($errs -gt 0) { [string]::Join('; ', $errorDetails) } else { $null }) -Force
        $state | Add-Member lastEnforceCompletedUtc ([datetime]::UtcNow.ToString('o')) -Force
        Write-HushJsonAtomic -Path $paths.State -Object $state
        Write-HushLog -Component 'enforce' -Message "Done. applied=$appl errors=$errs blocked/excluded=$blocked"
    }

    # Emit results so callers (the GUI Preview button) can display them.
    $allResults
    Exit-HushCatalogLock -Lock $catalogLock
    $catalogLock = $null
    if (-not $Preview -and $errs -gt 0) { exit 1 }
    exit 0
} catch {
    if ($paths -and -not $Preview) {
        try {
            $failedState = Read-HushJson -Path $paths.State
            if (-not $failedState) { $failedState = [pscustomobject]@{} }
            $failedState | Add-Member lastEnforceOperationId $enforceOperationId -Force
            $failedState | Add-Member lastEnforceStatus 'failed' -Force
            $failedState | Add-Member lastEnforceExitCode 1 -Force
            $failedState | Add-Member lastEnforceError $_.Exception.Message -Force
            $failedState | Add-Member lastEnforceCompletedUtc ([datetime]::UtcNow.ToString('o')) -Force
            Write-HushJsonAtomic -Path $paths.State -Object $failedState
        } catch { }
    }
    Exit-HushCatalogLock -Lock $catalogLock
    Write-HushLog -Level Error -Component 'enforce' -Message "Enforce aborted: $($_.Exception.Message)"
    if ($Preview) { New-HushResult 'preview' $PreviewDefinition 'Error' $_.Exception.Message }
    else { $allResults }
    exit 1
}
