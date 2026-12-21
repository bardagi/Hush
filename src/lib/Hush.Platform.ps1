#Requires -Version 5.1
<#
    Hush.Platform.ps1
    Windows process, session, and target discovery helpers.

    This file is dot-sourced by the Hush compatibility loaders.
#>

#  ACTION HELPERS  — each returns one or more New-HushResult objects.
#  $Context = @{ Preview = [bool]; Exclusions = <obj>; Config = <obj> }
# =============================================================================

function Get-HushChildIndex {
    param([Parameter(Mandatory)]$AllProcs)
    $childrenByParent = @{}
    foreach ($proc in $AllProcs) {
        $ppid = [int]$proc.ParentProcessId
        if (-not $childrenByParent.ContainsKey($ppid)) {
            $childrenByParent[$ppid] = New-Object 'System.Collections.Generic.List[int]'
        }
        $childrenByParent[$ppid].Add([int]$proc.ProcessId)
    }
    return $childrenByParent
}

function Get-HushDescendantPids {
    param([Parameter(Mandatory)][int]$ParentId, [Parameter(Mandatory)][hashtable]$ChildrenByParent)
    $visited = New-Object 'System.Collections.Generic.HashSet[int]'
    $stack = New-Object 'System.Collections.Generic.Stack[int]'
    [void]$visited.Add($ParentId)
    $stack.Push($ParentId)
    while ($stack.Count -gt 0) {
        $current = $stack.Pop()
        if (-not $childrenByParent.ContainsKey($current)) { continue }
        foreach ($childId in $childrenByParent[$current]) {
            if ($visited.Add($childId)) {
                $childId
                $stack.Push($childId)
            }
        }
    }
}

function Get-HushVisibleWindowPids {
    param([Parameter(Mandatory)][int[]]$SessionIds)
    $empty = [pscustomobject]@{ Available = $false; VisiblePids = @() }
    $paths = Get-HushPaths
    $probePath = Join-Path $paths.Bin 'Hush.WindowProbe.exe'
    if (-not (Test-Path -LiteralPath $probePath)) { return $empty }

    $currentSessionId = -1
    $currentIsSystem = $false
    try {
        $currentSessionId = [System.Diagnostics.Process]::GetCurrentProcess().SessionId
        $currentIsSystem = ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq 'S-1-5-18')
    } catch { }

    $visible = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($sessionId in @($SessionIds | Where-Object { $_ -ge 0 } | Select-Object -Unique)) {
        $sameInteractiveSession = ([int]$sessionId -eq $currentSessionId) -and -not $currentIsSystem
        try {
            $lines = if ($sameInteractiveSession) {
                @(& $probePath '--list-windows' 2>$null)
            } else {
                @(& $probePath '--probe-session' ([string][int]$sessionId) '--timeout' '15000' 2>$null)
            }
            if ($LASTEXITCODE -ne 0) { return $empty }
            foreach ($line in $lines) {
                if ([string]::IsNullOrWhiteSpace([string]$line)) { continue }
                $visibleProcessId = 0
                if (-not [int]::TryParse(([string]$line).Trim(), [ref]$visibleProcessId) -or $visibleProcessId -le 0) { return $empty }
                [void]$visible.Add($visibleProcessId)
            }
        } catch {
            return $empty
        }
    }
    return [pscustomobject]@{ Available = $true; VisiblePids = @($visible) }
}

