#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
<#
    Hush.Integration.Tests.ps1

    Exercises the verify -> apply path end-to-end without installing or changing the system:
    a temporary HUSH_ROOT holds a real signed catalog, and the enforcer is run with -Preview
    (dry-run, side-effect free). Asserts the SYSTEM-side trust boundary holds — bad signature,
    wrong schemaVersion, cache/hash mismatch and whole-catalog rollback are all refused — and
    that action-time guardrails / per-entry exclusions behave. No admin rights required.

    Run:  Invoke-Pester -Path .\tests\Hush.Integration.Tests.ps1
#>

BeforeAll {
    . (Join-Path $PSScriptRoot '..\src\Hush.Common.ps1')
    . (Join-Path $PSScriptRoot '..\gui\Hush.Operations.ps1')
    # Hush.Common turns StrictMode on; relax it for the TEST HARNESS only so capturing the
    # output of the enforcer (which ends with `exit`) is robust. The enforcer still runs under
    # its own StrictMode when invoked below, so product behaviour is unchanged.
    Set-StrictMode -Off
    $script:Enforcer = (Resolve-Path (Join-Path $PSScriptRoot '..\src\Invoke-Hush.ps1')).Path
    $script:Fetcher = (Resolve-Path (Join-Path $PSScriptRoot '..\src\Update-HushDefinitions.ps1')).Path

    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) ('hush-it-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path (Join-Path $Root 'cache') -Force | Out-Null
    $env:HUSH_ROOT = $script:Root

    $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider 2048
    try {
        $script:PrivXml = $rsa.ToXmlString($true)
        $script:PubXml = $rsa.ToXmlString($false)
    } finally { $rsa.Dispose() }

    $script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

    function Write-TestBytes([string]$Path, [string]$Text) {
        [System.IO.File]::WriteAllBytes($Path, $script:Utf8NoBom.GetBytes($Text))
    }

    function Protect-TestManifest([string]$ManifestPath) {
        $bytes = [System.IO.File]::ReadAllBytes($ManifestPath)
        $r = New-Object System.Security.Cryptography.RSACryptoServiceProvider
        try { $r.FromXmlString($script:PrivXml); $sig = $r.SignData($bytes, 'SHA256') } finally { $r.Dispose() }
        [System.IO.File]::WriteAllBytes("$ManifestPath.sig", $sig)
    }

    function New-TestCache {
        # Builds cache\test-reg.json + a signed cache\manifest.json(.sig). A single
        # the explicitly allowlisted Chrome policy action is used because Preview reports it
        # ('would set') without ever touching the registry.
        param([int]$SchemaVersion = 2, [int]$CatalogVersion = 1, [string]$ManifestExpiresAt = '2999-01-01T00:00:00Z')
        $cache = Join-Path $script:Root 'cache'
        $def = [pscustomobject]@{
            schemaVersion     = 1
            name              = 'test-reg'
            displayName       = 'Test'
            definitionVersion = 1
            updateDate        = '2026-01-01T00:00:00Z'
            description       = 'integration test def'
            actions           = @(
                [pscustomobject]@{ id = 'set-test-flag'; type = 'setRegistryValue'; hive = 'HKLM'; path = 'SOFTWARE\Policies\Google\Chrome'; name = 'BackgroundModeEnabled'; valueType = 'DWord'; data = 0 }
            )
        }
        $defFile = Join-Path $cache 'test-reg.json'
        Write-TestBytes $defFile ($def | ConvertTo-Json -Depth 16)
        $manifest = [pscustomobject]@{
            schemaVersion  = $SchemaVersion
            catalogVersion = $CatalogVersion
            publishedAt    = '2026-01-01T00:00:00Z'
            expiresAt      = $ManifestExpiresAt
            definitions    = @(
                [pscustomobject]@{ name = 'test-reg'; displayName = 'Test'; definitionVersion = 1; updateDate = '2026-01-01T00:00:00Z'; description = 'integration test def'; file = 'test-reg.json'; sha256 = (Get-HushFileSha256Hex -Path $defFile) }
            )
        }
        $mPath = Join-Path $cache 'manifest.json'
        Write-TestBytes $mPath ($manifest | ConvertTo-Json -Depth 16)
        Protect-TestManifest $mPath
    }

    function Set-TestState([hashtable]$Props = @{}) {
        ([pscustomobject]$Props | ConvertTo-Json -Depth 8) | Set-Content -Path (Join-Path $script:Root 'state.json') -Encoding UTF8
    }

    function Invoke-TestEnforcer {
        # The enforcer ends with `exit`; under the call operator that returns control here and
        # the Preview results already written to the pipeline are captured. Filter to a clean
        # array of result objects so callers can pipe/count safely on the refusal path (empty).
        param([string]$DefinitionName)
        if ($DefinitionName) { $out = & $script:Enforcer -Preview -PreviewDefinition $DefinitionName 2>$null }
        else { $out = & $script:Enforcer -Preview 2>$null }
        @($out | Where-Object { $null -ne $_ })
    }
}

AfterAll {
    if ($env:HUSH_ROOT -and (Test-Path $env:HUSH_ROOT)) {
        Remove-Item -Recurse -Force $env:HUSH_ROOT -ErrorAction SilentlyContinue
    }
    Remove-Item Env:\HUSH_ROOT -ErrorAction SilentlyContinue
}

Describe 'Enforcer (Preview) over a signed cache' {
    BeforeEach {
        New-TestCache
        [pscustomobject]@{ publicKeyXml = $script:PubXml; maxDefinitionAgeHours = 72; protectedServices = @() } |
            ConvertTo-Json | Set-Content (Join-Path $script:Root 'config.json') -Encoding UTF8
        [pscustomobject]@{ enabled = @('test-reg') } | ConvertTo-Json | Set-Content (Join-Path $script:Root 'enabled.json') -Encoding UTF8
        [pscustomobject]@{ processes = @(); services = @(); autostarts = @() } | ConvertTo-Json | Set-Content (Join-Path $script:Root 'exclusions.json') -Encoding UTF8
        Set-TestState @{}
    }

    It 'previews the actions of a valid signed catalog' {
        $res = Invoke-TestEnforcer
        ($res | Where-Object { $_.Type -eq 'setRegistryValue' }).Status | Should -Be 'Preview'
    }
    It 'loads the verified definitions for Settings and returns a successful preview' {
        @(Get-HushCatalog)[0].definition.name | Should -Be 'test-reg'
        $request = [pscustomobject]@{ Name = 'test-reg'; Ids = @() }
        $result = Invoke-HushSettingsOperation -Operation Preview -Enforcer $script:Enforcer -Request $request
        $result.Status | Should -Be 'Preview'
    }
    It 'reports a refused preview instead of an empty plan' {
        Set-TestState @{ catalogVersion = 99 }
        $request = [pscustomobject]@{ Name = ''; Ids = @() }
        { Invoke-HushSettingsOperation -Operation Preview -Enforcer $script:Enforcer -Request $request } | Should -Throw '*rollback blocked*'
    }
    It 'refuses a tampered manifest signature' {
        $sig = Join-Path $script:Root 'cache\manifest.json.sig'
        $b = [System.IO.File]::ReadAllBytes($sig); $b[0] = $b[0] -bxor 0xFF
        [System.IO.File]::WriteAllBytes($sig, $b)
        ($res = Invoke-TestEnforcer) | Out-Null
        ($res | Where-Object { $_.Status -eq 'Preview' }) | Should -BeNullOrEmpty
    }
    It 'rejects an unsupported manifest schemaVersion' {
        New-TestCache -SchemaVersion 3     # re-signed, so the signature is valid but the schema is not
        ($res = Invoke-TestEnforcer) | Out-Null
        ($res | Where-Object { $_.Status -eq 'Preview' }) | Should -BeNullOrEmpty
    }
    It 'skips a definition whose cached bytes no longer match the signed hash' {
        Add-Content -Path (Join-Path $script:Root 'cache\test-reg.json') -Value ' ' -Encoding UTF8
        ($res = Invoke-TestEnforcer) | Out-Null
        ($res | Where-Object { $_.Status -eq 'Preview' }) | Should -BeNullOrEmpty
    }
    It 'blocks a whole-catalog rollback by catalogVersion' {
        Set-TestState @{ catalogVersion = 99 }
        ($res = Invoke-TestEnforcer) | Out-Null
        ($res | Where-Object { $_.Status -eq 'Preview' }) | Should -BeNullOrEmpty
    }
    It 'rejects a manifest whose metadata does not match its definition' {
        $mPath = Join-Path $script:Root 'cache\manifest.json'
        $manifest = Get-Content -LiteralPath $mPath -Raw | ConvertFrom-Json
        $manifest.definitions[0].description = 'forged metadata'
        Write-TestBytes $mPath ($manifest | ConvertTo-Json -Depth 16)
        Protect-TestManifest $mPath
        ($res = Invoke-TestEnforcer) | Out-Null
        ($res | Where-Object { $_.Status -eq 'Preview' }) | Should -BeNullOrEmpty
    }
    It 'continues using an expired but structurally valid cached catalog with a warning' {
        New-TestCache -ManifestExpiresAt '2026-02-01T00:00:00Z'
        $res = Invoke-TestEnforcer
        ($res | Where-Object { $_.Type -eq 'setRegistryValue' }).Status | Should -Be 'Preview'
    }
    It 'reads a complete catalog through the atomic active snapshot pointer' {
        $cache = Join-Path $script:Root 'cache'
        $snapshot = Join-Path $cache 'catalogs\1-0123456789abcdef'
        New-Item -ItemType Directory -Path $snapshot -Force | Out-Null
        Copy-Item (Join-Path $cache 'manifest.json') (Join-Path $snapshot 'manifest.json')
        Copy-Item (Join-Path $cache 'manifest.json.sig') (Join-Path $snapshot 'manifest.json.sig')
        Copy-Item (Join-Path $cache 'test-reg.json') (Join-Path $snapshot 'test-reg.json')
        [pscustomobject]@{ catalogVersion = 1; directory = '1-0123456789abcdef' } |
            ConvertTo-Json | Set-Content (Join-Path $cache 'active-catalog.json') -Encoding UTF8
        $res = Invoke-TestEnforcer
        ($res | Where-Object { $_.Type -eq 'setRegistryValue' }).Status | Should -Be 'Preview'
    }
    It 'previews a disabled definition without changing enabled.json' {
        [pscustomobject]@{ enabled = @() } | ConvertTo-Json | Set-Content (Join-Path $script:Root 'enabled.json') -Encoding UTF8
        $res = Invoke-TestEnforcer -DefinitionName 'test-reg'
        ($res | Where-Object { $_.Type -eq 'setRegistryValue' }).Status | Should -Be 'Preview'
        (Read-HushJson -Path (Join-Path $script:Root 'enabled.json')).enabled | Should -BeNullOrEmpty
    }
    It 'falls back to the newest complete snapshot when the active pointer is interrupted' {
        $cache = Join-Path $script:Root 'cache'
        $catalogs = Join-Path $cache 'catalogs'
        $complete = Join-Path $catalogs '1-0123456789abcdef'
        $incomplete = Join-Path $catalogs '2-fedcba9876543210'
        New-Item -ItemType Directory -Path $complete, $incomplete -Force | Out-Null
        foreach ($file in @('manifest.json', 'manifest.json.sig', 'test-reg.json')) {
            Copy-Item (Join-Path $cache $file) (Join-Path $complete $file)
        }
        Copy-Item (Join-Path $cache 'manifest.json') (Join-Path $incomplete 'manifest.json')
        Copy-Item (Join-Path $cache 'manifest.json.sig') (Join-Path $incomplete 'manifest.json.sig')
        [System.IO.File]::WriteAllText((Join-Path $cache 'active-catalog.json'), '{"catalogVersion":2,"directory":"2-fedcba9876543210"}')
        $catalog = Get-HushCatalogFiles
        (Split-Path -Leaf $catalog.Root) | Should -Be '1-0123456789abcdef'
    }
    It 'records a failed enforcement operation and returns non-zero' {
        # Earlier tests may leave a valid catalog snapshot behind. Remove only
        # this test root's catalog state so the tampered legacy signature is
        # guaranteed to be the source the enforcer reads.
        $catalogs = Join-Path $script:Root 'cache\catalogs'
        if (Test-Path -LiteralPath $catalogs) {
            Remove-Item -LiteralPath $catalogs -Recurse -Force
        }
        Remove-Item -LiteralPath (Join-Path $script:Root 'cache\active-catalog.json') -Force -ErrorAction SilentlyContinue
        $sig = Join-Path $script:Root 'cache\manifest.json.sig'
        $bytes = [System.IO.File]::ReadAllBytes($sig); $bytes[0] = $bytes[0] -bxor 0xFF
        [System.IO.File]::WriteAllBytes($sig, $bytes)
        & $script:Enforcer 2>$null | Out-Null
        $LASTEXITCODE | Should -Be 1
        $state = Read-HushJson -Path (Join-Path $script:Root 'state.json')
        $state.lastEnforceStatus | Should -Be 'failed'
        $state.lastEnforceExitCode | Should -Be 1
        (Test-HushProp $state 'lastEnforceOperationId') | Should -BeTrue
        (Test-HushProp $state 'lastEnforceRequestedUtc') | Should -BeTrue
        (Test-HushProp $state 'lastEnforceCompletedUtc') | Should -BeTrue
        (Test-HushProp $state 'lastEnforceError') | Should -BeTrue
    }
}

Describe 'Fetcher operation status' {
    It 'records a failed fetch with timestamps, operation ID, and exit status' {
        [pscustomobject]@{
            repoRawBaseUrl = 'http://not-allowed.example'
            manifestFile   = 'manifest.json'
            publicKeyXml   = $script:PubXml
        } | ConvertTo-Json | Set-Content (Join-Path $script:Root 'config.json') -Encoding UTF8
        & $script:Fetcher 2>$null | Out-Null
        $LASTEXITCODE | Should -Be 1
        $status = Read-HushJson -Path (Join-Path $script:Root 'cache\fetch-status.json')
        $status.status | Should -Be 'failed'
        $status.exitCode | Should -Be 1
        (Test-HushProp $status 'operationId') | Should -BeTrue
        (Test-HushProp $status 'requestedAtUtc') | Should -BeTrue
        (Test-HushProp $status 'completedAtUtc') | Should -BeTrue
        (Test-HushProp $status 'error') | Should -BeTrue
    }
}

Describe 'Action guardrails and per-entry exclusions (Preview)' {
    It 'keeps optional actions disabled unless their stable ID is selected' {
        $a = [pscustomobject]@{ id = 'optional-test'; type = 'setRegistryValue'; optional = $true; hive = 'HKLM'; path = 'SOFTWARE\Policies\Google\Chrome'; name = 'BackgroundModeEnabled'; valueType = 'DWord'; data = 0 }
        $ctx = [pscustomobject]@{ Preview = $true; Exclusions = $null; Config = $null; OptionalActionIds = @() }
        (Invoke-HushAction -Action $a -Context $ctx).Status | Should -Be 'NotSelected'
        $ctx.OptionalActionIds = @('optional-test')
        (Invoke-HushAction -Action $a -Context $ctx).Status | Should -Be 'Preview'
    }
    It 'blocks a protected process before any lookup' {
        $a = [pscustomobject]@{ type = 'killProcess'; match = [pscustomobject]@{ name = 'lsass.exe' } }
        $ctx = [pscustomobject]@{ Preview = $true; Exclusions = $null; Config = $null }
        (Invoke-HushAction -Action $a -Context $ctx).Status | Should -Be 'Blocked'
    }
    It 'skips a foreground process for a background-only action' {
        Mock Get-CimInstance {
            @([pscustomobject]@{ Name = 'chrome.exe'; ProcessId = 1234; ParentProcessId = 1; SessionId = 1 })
        }
        Mock Get-HushVisibleWindowPids {
            [pscustomobject]@{ Available = $true; VisiblePids = @(1234) }
        }
        $a = [pscustomobject]@{ type = 'killProcess'; match = [pscustomobject]@{ name = 'chrome.exe' }; killTree = $true; backgroundOnly = $true }
        $ctx = [pscustomobject]@{ Preview = $true; Exclusions = $null; Config = $null }
        $result = Invoke-HushAction -Action $a -Context $ctx
        $result.Status | Should -Be 'Skipped'
        $result.Detail | Should -Be 'visible window in process tree'
    }
    It 'fails closed when a background-only window check is unavailable' {
        Mock Get-CimInstance {
            @([pscustomobject]@{ Name = 'chrome.exe'; ProcessId = 1234; ParentProcessId = 1; SessionId = 1 })
        }
        Mock Get-HushVisibleWindowPids {
            [pscustomobject]@{ Available = $false; VisiblePids = @() }
        }
        $a = [pscustomobject]@{ type = 'killProcess'; match = [pscustomobject]@{ name = 'chrome.exe' }; backgroundOnly = $true }
        $ctx = [pscustomobject]@{ Preview = $true; Exclusions = $null; Config = $null }
        $result = Invoke-HushAction -Action $a -Context $ctx
        $result.Status | Should -Be 'Skipped'
        $result.Detail | Should -Be 'background-only check unavailable; fail-closed'
    }
    It 'blocks a registry write outside the Policies allowlist at action time' {
        $a = [pscustomobject]@{ type = 'setRegistryValue'; hive = 'HKLM'; path = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; name = 'x'; valueType = 'String'; data = 'cmd' }
        $ctx = [pscustomobject]@{ Preview = $true; Exclusions = $null; Config = $null }
        (Invoke-HushAction -Action $a -Context $ctx).Status | Should -Be 'Blocked'
    }
    It 'excludes an individual resolved autostart entry, not the whole pattern' {
        Mock Get-HushRunKeyPaths { @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run') }
        $fakeKey = [pscustomobject]@{}
        $fakeKey | Add-Member ScriptMethod GetValueNames { @('AKeep', 'ADrop') } -Force
        Mock Get-Item { $fakeKey }
        $a = [pscustomobject]@{ type = 'removeAutostart'; kind = 'registryRun'; name = 'A*'; scope = 'machine' }
        $ctx = [pscustomobject]@{ Preview = $true; Exclusions = [pscustomobject]@{ autostarts = @('AKeep') }; Config = $null }
        $res = Invoke-HushAction -Action $a -Context $ctx
        ($res | Where-Object { $_.Target -like '*AKeep' }).Status | Should -Be 'Excluded'
        ($res | Where-Object { $_.Target -like '*ADrop' }).Status | Should -Be 'Preview'
    }
}

Describe 'Compiled Hush.WindowProbe helper' {
    BeforeAll {
        $script:cscPath = foreach ($frameworkDir in @('Microsoft.NET\Framework64', 'Microsoft.NET\Framework')) {
            $found = Get-Item -Path (Join-Path $env:windir "$frameworkDir\v4.*\csc.exe") -ErrorAction SilentlyContinue |
                Sort-Object -Property { $_.Directory.Name } -Descending |
                Select-Object -First 1
            if ($found) { $found.FullName; break }
        }
        $script:probeBin = Join-Path $TestDrive 'probe-bin'
        New-Item -ItemType Directory -Path $script:probeBin -Force | Out-Null
        $script:probeExe = Join-Path $script:probeBin 'Hush.WindowProbe.exe'
        $script:probeSrc = Join-Path (Split-Path -Parent $PSScriptRoot) 'src\Hush.WindowProbe.cs'
        $script:compilerOutput = @(& $script:cscPath '/nologo' '/optimize+' '/target:exe' '/platform:anycpu' '/warnaserror+' "/out:$script:probeExe" $script:probeSrc 2>&1)
        $script:compileExit = $LASTEXITCODE
    }

    It 'compiles cleanly with /warnaserror+ using built-in csc.exe' {
        $script:cscPath | Should -Not -BeNullOrEmpty
        $script:compileExit | Should -Be 0 -Because ($script:compilerOutput -join [Environment]::NewLine)
        Test-Path -LiteralPath $script:probeExe | Should -BeTrue
    }

    It 'lists visible window PIDs via stdout and --output' {
        $stdoutLines = @(& $script:probeExe '--list-windows' 2>$null)
        $LASTEXITCODE | Should -Be 0
        foreach ($line in $stdoutLines) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            $parsedPid = 0
            [int]::TryParse($line.Trim(), [ref]$parsedPid) | Should -BeTrue
            $parsedPid | Should -BeGreaterThan 0
        }

        $outFile = Join-Path $TestDrive 'windows.txt'
        & $script:probeExe '--list-windows' '--output' $outFile | Out-Null
        $LASTEXITCODE | Should -Be 0
        Test-Path -LiteralPath $outFile | Should -BeTrue
        foreach ($line in @(Get-Content -LiteralPath $outFile -Encoding ASCII)) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            $parsedPid = 0
            [int]::TryParse($line.Trim(), [ref]$parsedPid) | Should -BeTrue
            $parsedPid | Should -BeGreaterThan 0
        }
    }

    It 'fails closed on invalid arguments' {
        & $script:probeExe '--bogus' | Out-Null
        $LASTEXITCODE | Should -Not -Be 0

        & $script:probeExe '--probe-session' '-1' | Out-Null
        $LASTEXITCODE | Should -Not -Be 0
    }

    It 'integrates with Get-HushVisibleWindowPids in the current session' {
        $currentIsSystem = ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18')
        if ($currentIsSystem) { return }
        $binDir = $script:probeBin
        Mock Get-HushPaths { [pscustomobject]@{ Bin = $binDir } }
        $sessionId = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
        $result = Get-HushVisibleWindowPids -SessionIds @($sessionId)
        $result.Available | Should -BeTrue
        foreach ($visiblePid in @($result.VisiblePids)) {
            $visiblePid | Should -BeGreaterThan 0
        }
    }

    It 'fails closed when Hush.WindowProbe.exe is missing' {
        $missingBin = Join-Path $TestDrive 'empty-bin'
        New-Item -ItemType Directory -Path $missingBin -Force | Out-Null
        Mock Get-HushPaths { [pscustomobject]@{ Bin = $missingBin } }
        $result = Get-HushVisibleWindowPids -SessionIds @(1)
        $result.Available | Should -BeFalse
    }
}
