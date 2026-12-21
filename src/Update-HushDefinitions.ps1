#Requires -Version 5.1
<#
    Update-HushDefinitions.ps1   (FETCHER)

    Runs as NT AUTHORITY\LOCAL SERVICE on a schedule. The ONLY component with network
    access. Downloads the signed catalog + definitions from the public GitHub repo,
    verifies the manifest signature against the pinned public key, hash-checks every
    definition, enforces anti-rollback, schema-validates, and writes verified files
    ATOMICALLY into the cache. It has no rights to stop processes/services — minimal
    blast radius. The SYSTEM enforcer re-verifies the cache before trusting it.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

. (Join-Path $PSScriptRoot 'Hush.Common.ps1')

$catalogLock = $null
$paths = $null
$fetchOperationId = [guid]::NewGuid().ToString('N')
$fetchRequestedAtUtc = $null
$previousFetchStatus = $null

$httpHandler = $null
$httpClient = $null

function Get-HushHttpClient {
    if ($null -eq $script:httpClient) {
        Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
        $script:httpHandler = New-Object System.Net.Http.HttpClientHandler
        $script:httpClient = New-Object System.Net.Http.HttpClient($script:httpHandler)
        $script:httpClient.Timeout = [timespan]::FromSeconds(30)
        # Cap the in-memory response so a hostile/MITM endpoint can't exhaust memory before
        # the signature is even checked. Catalogs and definitions are tiny (a few KB).
        $script:httpClient.MaxResponseContentBufferSize = 5MB
        $script:httpClient.DefaultRequestHeaders.UserAgent.ParseAdd('Hush/1.0')
    }
    return $script:httpClient
}

function Get-HushUrlBytes {
    param([Parameter(Mandatory)][string]$Url)
    $client = Get-HushHttpClient
    $resp = $client.GetAsync($Url).GetAwaiter().GetResult()
    if (-not $resp.IsSuccessStatusCode) { throw "HTTP $([int]$resp.StatusCode) fetching $Url" }
    return , $resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
}

try {
    # Enforce modern TLS.
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls13 } catch { }

    $paths = Get-HushPaths
    $config = Get-HushConfig
    if (-not $config) { throw "Config not found at $($paths.Config)" }
    if (-not (Test-Path $paths.Cache)) { New-Item -ItemType Directory -Path $paths.Cache -Force | Out-Null }
    if (-not (Test-Path $paths.Catalogs)) { New-Item -ItemType Directory -Path $paths.Catalogs -Force | Out-Null }
    $catalogLock = Enter-HushCatalogLock
    $previousFetchStatus = Read-HushJson -Path $paths.FetchStatus
    $fetchRequestedAtUtc = [datetime]::UtcNow.ToString('o')
    Write-HushJsonAtomic -Path $paths.FetchStatus -Object ([pscustomobject]@{
            operationId    = $fetchOperationId
            status         = 'running'
            requestedAtUtc = $fetchRequestedAtUtc
            exitCode       = $null
        })

    $base = $config.repoRawBaseUrl.TrimEnd('/')
    $baseUri = [uri]$base
    if ($baseUri.Scheme -ne 'https' -or [string]::IsNullOrWhiteSpace($baseUri.Host)) {
        throw "Catalog URL must use HTTPS (got '$base')."
    }
    $manifestUrl = "$base/$($config.manifestFile)"
    $sigUrl = "$manifestUrl.sig"

    Write-HushLog -Component 'fetch' -Message "Fetching catalog from $manifestUrl"

    $manifestBytes = Get-HushUrlBytes -Url $manifestUrl
    $sigBytes = Get-HushUrlBytes -Url $sigUrl

    # 1) Verify the catalog signature against the pinned public key. Hard stop on failure.
    if (-not (Test-HushSignature -Data $manifestBytes -Signature $sigBytes -PublicKeyXml $config.publicKeyXml)) {
        throw 'Manifest signature verification FAILED — refusing to update cache (keeping last-known-good).'
    }

    $manifest = [System.Text.Encoding]::UTF8.GetString($manifestBytes) | ConvertFrom-Json
    $manifestValid = Test-HushManifest -Manifest $manifest
    if (-not $manifestValid.Ok) {
        throw "Manifest validation failed — $($manifestValid.Errors -join '; ') — refusing to update cache."
    }

    # Reject replayed catalog metadata before downloading any definitions. A same-version
    # catalog is accepted only when its exact signed bytes are unchanged.
    $active = Get-HushCatalogFiles
    if ($active) {
        try {
            $cachedManifest = Read-HushJson -Path $active.Manifest
            $cachedVersion = if ((Test-HushProp $cachedManifest 'catalogVersion') -and
                ($cachedManifest.catalogVersion -is [int] -or $cachedManifest.catalogVersion -is [long])) {
                [int64]$cachedManifest.catalogVersion
            } else { 0 }
            if ($manifestValid.CatalogVersion -lt $cachedVersion) {
                throw "Catalog rollback blocked (incoming v$($manifestValid.CatalogVersion) < cached v$cachedVersion)."
            }
            if ($manifestValid.CatalogVersion -eq $cachedVersion -and $cachedVersion -gt 0) {
                $cachedBytes = [System.IO.File]::ReadAllBytes($active.Manifest)
                if ((Get-HushSha256Hex -Bytes $cachedBytes) -ne (Get-HushSha256Hex -Bytes $manifestBytes)) {
                    throw "Catalog version $cachedVersion was republished with different bytes."
                }
            }
        } catch {
            if ($_.Exception.Message -like 'Catalog *') { throw }
        }
    }
    Write-HushLog -Component 'fetch' -Message "Catalog signature and metadata OK (v$($manifestValid.CatalogVersion)); $(@($manifest.definitions).Count) definition(s) listed."

    # 2) Stage each definition: download, hash-check, anti-rollback, schema-validate.
    # Any failure aborts the whole fetch so the signed manifest cache never points at
    # missing, stale, or hash-mismatched definition files.
    $staged = @{}   # cacheFileName -> bytes
    $stagedHashes = @{}   # cacheFileName -> lowercase sha256 hex
    $stageFailures = New-Object System.Collections.Generic.List[string]
    $activeRoot = if ($active) { $active.Root } else { $paths.Cache }
    foreach ($entry in @($manifest.definitions)) {
        # Validate the (signed) entry's own fields before they touch URLs, hashing or the
        # filesystem — a bad 'file' must never reach Join-Path (path traversal).
        $entryValid = Test-HushManifestEntry -Entry $entry
        if (-not $entryValid.Ok) {
            Write-HushLog -Level Warning -Component 'fetch' -Message "Manifest entry rejected — $($entryValid.Errors -join '; ') — skipped."
            $stageFailures.Add("manifest entry rejected: $($entryValid.Errors -join '; ')")
            continue
        }
        $defUrl = "$base/$($entry.file)"
        try {
            $cachedPath = Join-Path $activeRoot $entry.file
            $defBytes = Get-HushVerifiedBytes -Path $cachedPath -Sha256 $entry.sha256
            $reused = $null -ne $defBytes
            if (-not $reused) { $defBytes = Get-HushUrlBytes -Url $defUrl }
            $hash = if ($reused) { $entry.sha256.ToLowerInvariant() } else { Get-HushSha256Hex -Bytes $defBytes }
            if ($hash -ne $entry.sha256.ToLowerInvariant()) {
                Write-HushLog -Level Warning -Component 'fetch' -Message "$($entry.name): SHA-256 mismatch (manifest=$($entry.sha256), got=$hash) — skipped."
                $stageFailures.Add("$($entry.name): SHA-256 mismatch")
                continue
            }
            $def = ConvertFrom-HushDefinitionBytes -Bytes $defBytes

            $valid = Test-HushDefinition -Def $def
            if (-not $valid.Ok) {
                Write-HushLog -Level Warning -Component 'fetch' -Message "$($entry.name): schema invalid — $($valid.Errors -join '; ') — skipped."
                $stageFailures.Add("$($entry.name): schema invalid")
                continue
            }

            if (-not (Test-HushManifestDefinitionMatch -Entry $entry -Definition $def)) {
                Write-HushLog -Level Warning -Component 'fetch' -Message "$($entry.name): manifest metadata does not match definition — skipped."
                $stageFailures.Add("$($entry.name): manifest metadata mismatch")
                continue
            }

            # Anti-rollback vs cached copy.
            if (-not $reused -and (Test-Path -LiteralPath $cachedPath)) {
                try {
                    $cached = ConvertFrom-HushDefinitionBytes -Bytes ([IO.File]::ReadAllBytes($cachedPath))
                    if ($cached -and ($def.definitionVersion -lt $cached.definitionVersion)) {
                        Write-HushLog -Level Warning -Component 'fetch' -Message "$($entry.name): rollback blocked (incoming v$($def.definitionVersion) < cached v$($cached.definitionVersion)) — skipped."
                        $stageFailures.Add("$($entry.name): rollback blocked")
                        continue
                    }
                    if ($cached -and ($def.definitionVersion -eq $cached.definitionVersion)) {
                        Write-HushLog -Level Warning -Component 'fetch' -Message "$($entry.name): same definitionVersion with different bytes — skipped. Bump definitionVersion for content changes."
                        $stageFailures.Add("$($entry.name): same-version content change")
                        continue
                    }
                } catch { }
            }
            $staged[$entry.file] = $defBytes
            $stagedHashes[$entry.file] = $hash
        } catch {
            Write-HushLog -Level Warning -Component 'fetch' -Message "$($entry.name): fetch error — $($_.Exception.Message) — skipped."
            $stageFailures.Add("$($entry.name): fetch error")
        }
    }

    if ($stageFailures.Count -gt 0) {
        throw "Fetch incomplete; keeping last-known-good cache. $($stageFailures.Count) definition(s) failed staging."
    }

    # 3) Commit a complete immutable snapshot, then atomically switch the active pointer.
    # SYSTEM can never observe a manifest whose definition files are only partly written.
    $manifestHash = Get-HushSha256Hex -Bytes $manifestBytes
    $sigHash = Get-HushSha256Hex -Bytes $sigBytes
    $snapshotName = '{0}-{1}' -f $manifestValid.CatalogVersion, $manifestHash.Substring(0, 16)
    $snapshot = Join-Path $paths.Catalogs $snapshotName
    $snapshotReady = $false
    if (Test-Path -LiteralPath $snapshot) {
        try {
            $snapshotReady = ((Get-HushFileSha256Hex -Path (Join-Path $snapshot 'manifest.json')) -eq $manifestHash)
            if ($snapshotReady) {
                $snapshotReady = ((Get-HushFileSha256Hex -Path (Join-Path $snapshot 'manifest.json.sig')) -eq $sigHash)
            }
            if ($snapshotReady) {
                foreach ($file in $staged.Keys) {
                    if (-not (Test-Path -LiteralPath (Join-Path $snapshot $file)) -or
                        (Get-HushFileSha256Hex -Path (Join-Path $snapshot $file)) -ne $stagedHashes[$file]) {
                        $snapshotReady = $false
                        break
                    }
                }
            }
        } catch { $snapshotReady = $false }
    }
    if (-not $snapshotReady) {
        # Never rewrite the active directory. A unique final name also allows a corrupt
        # snapshot with the expected content hash to remain available for later cleanup.
        if (Test-Path -LiteralPath $snapshot) {
            do {
                $snapshotName = '{0}-{1}-{2}' -f $manifestValid.CatalogVersion, $manifestHash.Substring(0, 16),
                ([guid]::NewGuid().ToString('N').Substring(0, 8))
                $snapshot = Join-Path $paths.Catalogs $snapshotName
            } while (Test-Path -LiteralPath $snapshot)
        }
        $staging = Join-Path $paths.Catalogs ('.staging-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $staging -Force | Out-Null
        try {
            [System.IO.File]::WriteAllBytes((Join-Path $staging 'manifest.json'), $manifestBytes)
            [System.IO.File]::WriteAllBytes((Join-Path $staging 'manifest.json.sig'), $sigBytes)
            foreach ($file in $staged.Keys) {
                [System.IO.File]::WriteAllBytes((Join-Path $staging $file), $staged[$file])
            }
            Move-Item -LiteralPath $staging -Destination $snapshot -Force
        } catch {
            if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue }
            throw
        }
    }
    Write-HushJsonAtomic -Path $paths.ActiveCatalog -Object ([pscustomobject]@{
            catalogVersion = $manifestValid.CatalogVersion
            directory      = $snapshotName
            manifestSha256 = $manifestHash
        })
    # Keep a small rollback window without allowing unbounded catalog growth. Filter to real
    # snapshot directories first so orphaned .staging-* dirs cannot evict valid snapshots.
    $catalogDirs = @(Get-ChildItem -LiteralPath $paths.Catalogs -Directory -ErrorAction SilentlyContinue)
    $oldSnapshots = @($catalogDirs |
            Where-Object { $_.Name -match '^[0-9]+-[0-9a-f]{16}(?:-[0-9a-f]{8})?$' } |
            Sort-Object LastWriteTimeUtc -Descending | Select-Object -Skip 3)
    $activeName = if ($active) { Split-Path -Leaf $active.Root } else { '' }
    foreach ($old in $oldSnapshots) {
        if ($old.Name -ne $snapshotName -and $old.Name -ne $activeName) {
            Remove-Item -LiteralPath $old.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    $stagingCutoff = [datetime]::UtcNow.AddHours(-1)
    foreach ($staleStaging in @($catalogDirs | Where-Object { $_.Name -like '.staging-*' -and $_.LastWriteTimeUtc -lt $stagingCutoff })) {
        Remove-Item -LiteralPath $staleStaging.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }

    # 4) Record the successful fetch time. The fetcher (LOCAL SERVICE) writes ONLY into the
    #    cache directory it owns — it has no rights to create files in the install root, and
    #    sharing state.json with the SYSTEM enforcer would race (lost updates). The enforcer
    #    reads this for its staleness check and remains the sole writer of state.json.
    Write-HushJsonAtomic -Path $paths.FetchStatus -Object ([pscustomobject]@{
            operationId    = $fetchOperationId
            status         = 'succeeded'
            requestedAtUtc = $fetchRequestedAtUtc
            completedAtUtc = [datetime]::UtcNow.ToString('o')
            lastFetchUtc   = [datetime]::UtcNow.ToString('o')
            exitCode       = 0
        })

    Write-HushLog -Component 'fetch' -Message "Fetch complete. Catalog v$($manifestValid.CatalogVersion) with $($staged.Count) definition(s) verified and activated."
    Exit-HushCatalogLock -Lock $catalogLock
    $catalogLock = $null
    exit 0
} catch {
    if ($paths -and (Test-Path -LiteralPath $paths.Cache)) {
        try {
            Write-HushJsonAtomic -Path $paths.FetchStatus -Object ([pscustomobject]@{
                    operationId    = $fetchOperationId
                    status         = 'failed'
                    requestedAtUtc = $fetchRequestedAtUtc
                    completedAtUtc = [datetime]::UtcNow.ToString('o')
                    exitCode       = 1
                    lastFetchUtc   = if ($previousFetchStatus -and (Test-HushProp $previousFetchStatus 'lastFetchUtc')) { $previousFetchStatus.lastFetchUtc } else { $null }
                    error          = $_.Exception.Message
                })
        } catch { }
    }
    Exit-HushCatalogLock -Lock $catalogLock
    Write-HushLog -Level Error -Component 'fetch' -Message "Fetch aborted: $($_.Exception.Message)"
    exit 1
} finally {
    if ($null -ne $httpClient) { try { $httpClient.Dispose() } catch { } }
    if ($null -ne $httpHandler) { try { $httpHandler.Dispose() } catch { } }
}
