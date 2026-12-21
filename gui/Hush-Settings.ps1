#Requires -Version 5.1
<#
    Hush-Settings.ps1   (GUI)

    A small WPF settings app. Self-elevates (UAC), then lets an administrator:
      * toggle which signed catalog definitions are enforced on this machine,
      * manage a local "never touch" exclusions list,
      * snooze enforcement / set quiet hours,
      * restore previously removed autostarts,
      * preview / run enforcement and see status.

    It only ever reads the locally cached, signature-verified catalog — it cannot
    introduce arbitrary kill targets, so the data-only security model is preserved.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ----------------------------------------------------------------- self-elevation
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process -FilePath 'powershell.exe' -Verb RunAs `
        -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    return
}

# ----------------------------------------------------------------- locate siblings
function Resolve-HushScript([string]$Name) {
    $c = Join-Path $PSScriptRoot $Name
    if (Test-Path $c) { return $c }
    $c = Join-Path (Split-Path $PSScriptRoot -Parent) "src\$Name"
    if (Test-Path $c) { return $c }
    return $null
}
. (Resolve-HushScript 'Hush.Common.ps1')

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

$paths = Get-HushPaths

. (Join-Path $PSScriptRoot 'Hush.Operations.ps1')

# ----------------------------------------------------------------- XAML
[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Hush Settings" Height="600" Width="720"
        WindowStartupLocation="CenterScreen" FontFamily="Segoe UI" FontSize="13" Background="#F7F7F8">
  <DockPanel>
    <Border DockPanel.Dock="Top" Background="#1F2937" Padding="16,12">
      <StackPanel>
        <TextBlock Text="Hush" Foreground="White" FontSize="20" FontWeight="SemiBold"/>
        <TextBlock Text="Quiet the background — choose what gets closed." Foreground="#9CA3AF"/>
      </StackPanel>
    </Border>
    <Border x:Name="StaleBanner" DockPanel.Dock="Top" Background="#FEF3C7" Padding="12,8" Visibility="Collapsed">
      <TextBlock x:Name="StaleText" Foreground="#92400E" TextWrapping="Wrap"/>
    </Border>
    <TextBlock x:Name="OperationStatus" DockPanel.Dock="Bottom" Margin="14,0,14,8" TextWrapping="Wrap" Visibility="Collapsed"/>
    <TabControl Margin="8" Background="White">
      <TabItem Header="Definitions">
        <DockPanel>
          <TextBlock DockPanel.Dock="Top" Margin="10" TextWrapping="Wrap"
                     Text="Turn a definition on to enforce it on this machine. Selection is limited to the signed catalog."/>
          <Border DockPanel.Dock="Bottom" Padding="10">
            <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
              <TextBlock x:Name="DefStatus" VerticalAlignment="Center" Margin="0,0,12,0" Foreground="#6B7280"/>
              <Button x:Name="BtnDefSave" Content="Save selections" Padding="16,6"/>
            </StackPanel>
          </Border>
          <ScrollViewer VerticalScrollBarVisibility="Auto"><StackPanel x:Name="DefList" Margin="10"/></ScrollViewer>
        </DockPanel>
      </TabItem>
      <TabItem Header="Exclusions">
        <DockPanel Margin="10">
          <TextBlock DockPanel.Dock="Top" TextWrapping="Wrap" Margin="0,0,0,8"
                     Text="Never touch these on this machine (one wildcard pattern per line). Layered on top of the built-in safety guardrails."/>
          <Border DockPanel.Dock="Bottom" Padding="0,8,0,0">
            <Button x:Name="BtnExclSave" Content="Save exclusions" Padding="16,6" HorizontalAlignment="Right"/>
          </Border>
          <Grid>
            <Grid.ColumnDefinitions><ColumnDefinition/><ColumnDefinition/><ColumnDefinition/></Grid.ColumnDefinitions>
            <StackPanel Grid.Column="0" Margin="0,0,6,0">
              <TextBlock Text="Processes" FontWeight="SemiBold"/>
              <TextBox x:Name="ExclProc" AcceptsReturn="True" TextWrapping="Wrap" Height="280" VerticalScrollBarVisibility="Auto"/>
            </StackPanel>
            <StackPanel Grid.Column="1" Margin="6,0">
              <TextBlock Text="Services" FontWeight="SemiBold"/>
              <TextBox x:Name="ExclSvc" AcceptsReturn="True" TextWrapping="Wrap" Height="280" VerticalScrollBarVisibility="Auto"/>
            </StackPanel>
            <StackPanel Grid.Column="2" Margin="6,0,0,0">
              <TextBlock Text="Autostarts" FontWeight="SemiBold"/>
              <TextBox x:Name="ExclAuto" AcceptsReturn="True" TextWrapping="Wrap" Height="280" VerticalScrollBarVisibility="Auto"/>
            </StackPanel>
          </Grid>
        </DockPanel>
      </TabItem>
      <TabItem Header="Snooze">
        <StackPanel Margin="14">
          <TextBlock Text="Temporarily pause enforcement" FontWeight="SemiBold" Margin="0,0,0,8"/>
          <StackPanel Orientation="Horizontal">
            <Button x:Name="BtnSnooze1"  Content="Snooze 1 hour"      Padding="12,6" Margin="0,0,8,0"/>
            <Button x:Name="BtnSnooze4"  Content="Snooze 4 hours"     Padding="12,6" Margin="0,0,8,0"/>
            <Button x:Name="BtnSnoozeT"  Content="Snooze until 7am"   Padding="12,6" Margin="0,0,8,0"/>
            <Button x:Name="BtnSnoozeClr" Content="Clear snooze"       Padding="12,6"/>
          </StackPanel>
          <TextBlock x:Name="SnoozeStatus" Margin="0,8,0,16" Foreground="#6B7280"/>
          <TextBlock Text="Quiet hours (no enforcement during this window)" FontWeight="SemiBold" Margin="0,0,0,8"/>
          <StackPanel Orientation="Horizontal">
            <TextBlock Text="From" VerticalAlignment="Center" Margin="0,0,6,0"/>
            <TextBox x:Name="QhStart" Width="70" Text=""/>
            <TextBlock Text="to" VerticalAlignment="Center" Margin="8,0,6,0"/>
            <TextBox x:Name="QhEnd" Width="70" Text=""/>
            <Button x:Name="BtnQhSave" Content="Save quiet hours" Padding="12,6" Margin="12,0,0,0"/>
            <Button x:Name="BtnQhClear" Content="Clear" Padding="12,6" Margin="8,0,0,0"/>
          </StackPanel>
          <TextBlock Text="Use 24h HH:mm, e.g. 22:00 to 07:00. The fetcher keeps definitions fresh while snoozed." Foreground="#9CA3AF" Margin="0,8,0,0"/>
        </StackPanel>
      </TabItem>
      <TabItem Header="Backups">
        <DockPanel Margin="10">
          <TextBlock DockPanel.Dock="Top" TextWrapping="Wrap" Margin="0,0,0,8"
                     Text="Autostart entries Hush removed are backed up here and can be restored."/>
          <Border DockPanel.Dock="Bottom" Padding="0,8,0,0">
            <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
              <Button x:Name="BtnBackupRefresh" Content="Refresh" Padding="12,6" Margin="0,0,8,0"/>
              <Button x:Name="BtnBackupRestore" Content="Restore selected" Padding="12,6"/>
            </StackPanel>
          </Border>
          <ListBox x:Name="BackupList" Height="320"/>
        </DockPanel>
      </TabItem>
      <TabItem Header="Status">
        <StackPanel Margin="14">
          <TextBlock x:Name="StLastFetch"   Margin="0,0,0,4"/>
          <TextBlock x:Name="StLastEnforce" Margin="0,0,0,4"/>
          <TextBlock x:Name="StResult" TextWrapping="Wrap"      Margin="0,0,0,12" Foreground="#6B7280"/>
          <StackPanel Orientation="Horizontal">
            <Button x:Name="BtnFetchNow"   Content="Refresh definitions" Padding="12,6" Margin="0,0,8,0"/>
            <Button x:Name="BtnPreview"    Content="Preview now"          Padding="12,6" Margin="0,0,8,0"/>
            <Button x:Name="BtnRunNow"     Content="Run now"              Padding="12,6"/>
          </StackPanel>
          <TextBlock Text="Preview shows what would be closed without changing anything." Foreground="#9CA3AF" Margin="0,8,0,0"/>
        </StackPanel>
      </TabItem>
    </TabControl>
  </DockPanel>
</Window>
'@

$reader = New-Object System.Xml.XmlNodeReader $xaml
$window = [Windows.Markup.XamlReader]::Load($reader)
function C([string]$n) { $window.FindName($n) }

# PowerShell workers never access WPF objects. Only the dispatcher timer applies results.
$script:pending = $null
$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [timespan]::FromMilliseconds(150)
function Set-HushBusy([string]$Message) {
    foreach ($control in 'BtnFetchNow', 'BtnRunNow', 'BtnPreview', 'BtnDefSave', 'DefList', 'BtnBackupRestore') {
        (C $control).IsEnabled = -not $Message
    }
    if (-not $Message -and -not $defCheckboxes.Count) { (C 'BtnDefSave').IsEnabled = $false }
    (C 'OperationStatus').Text = $Message
    (C 'OperationStatus').Visibility = if ($Message) { 'Visible' } else { 'Collapsed' }
}

function Start-HushOperation([string]$Operation, [string]$Message, $Request) {
    if ($script:pending) { return }
    $worker = [powershell]::Create()
    try {
        $code = {
            param($Common, $Helpers, $Operation, $Request, $Enforcer)
            . $Common
            . $Helpers
            Invoke-HushSettingsOperation -Operation $Operation -Request $Request -Enforcer $Enforcer
        }
        [void]$worker.AddScript($code.ToString()).AddArgument((Resolve-HushScript 'Hush.Common.ps1')).AddArgument(
            (Join-Path $PSScriptRoot 'Hush.Operations.ps1')).AddArgument($Operation).AddArgument($Request).AddArgument(
            (Resolve-HushScript 'Invoke-Hush.ps1'))
        Set-HushBusy $Message
        $handle = $worker.BeginInvoke()
        $script:pending = [pscustomobject]@{ Worker = $worker; Handle = $handle; Operation = $Operation; Request = $Request }
        $timer.Start()
    } catch {
        $worker.Dispose()
        Set-HushBusy ''
        [System.Windows.MessageBox]::Show($_.Exception.Message, 'Hush') | Out-Null
    }
}

$timer.Add_Tick({
        $job = $script:pending
        if (-not $job -or -not $job.Handle.IsCompleted) { return }
        $timer.Stop()
        try {
            $output = @($job.Worker.EndInvoke($job.Handle))
            $title = 'Hush'
            $message = switch ($job.Operation) {
                'Preview' {
                    $title = 'Hush — preview'
                    if ($output.Count) {
                        ($output | ForEach-Object { "$($_.Type)  $($_.Target)  [$($_.Status)] $($_.Detail)" }) -join [Environment]::NewLine
                    } else { 'Nothing would be changed.' }
                }
                'Fetch' {
                    Update-HushDefinitions -Catalog $output
                    'Definitions refreshed. Review your selections on the Definitions tab.'
                }
                'Enforce' { Update-BackupList; 'Enforcement completed. See Status for the result.' }
                'Save' { $script:enabledDoc = $job.Request.Selection; 'Selections saved.' }
                'Restore' { 'Restored. An enabled definition may remove this entry again.' }
            }
            [System.Windows.MessageBox]::Show($message, $title) | Out-Null
        } catch {
            [System.Windows.MessageBox]::Show($_.Exception.GetBaseException().Message, "Hush — $($job.Operation) failed") | Out-Null
        } finally {
            $job.Worker.Dispose()
            $script:pending = $null
            Set-HushBusy ''
            Update-StatusTab
        }
    })
$window.Add_Closing({
        if ($script:pending) {
            $_.Cancel = $true
            (C 'OperationStatus').Text = 'Please wait for the current operation to finish before closing Settings.'
        }
    })

function Start-HushPreview([string]$Name) {
    $ids = @($optionalCheckboxes.Keys | Where-Object {
            $_ -like "$Name|*" -and $optionalCheckboxes[$_].IsChecked
        } | ForEach-Object { ($_ -split '\|', 2)[1] })
    Start-HushOperation 'Preview' 'Checking what would change…' ([pscustomobject]@{ Name = $Name; Ids = $ids })
}

# ----------------------------------------------------------------- populate Definitions
$enabledDoc = Read-HushJson -Path $paths.Enabled
$defCheckboxes = @{}
$optionalCheckboxes = @{}
function Update-HushDefinitions {
    param([object[]]$Catalog)
    # Preserve unsaved choices for matching IDs when a new catalog arrives.
    $oldDefs = $defCheckboxes
    $oldOptional = $optionalCheckboxes
    $script:defCheckboxes = @{}
    $script:optionalCheckboxes = @{}
    (C 'DefList').Children.Clear()
    (C 'BtnDefSave').IsEnabled = [bool]$Catalog
    (C 'DefStatus').Text = ''
    if (-not $Catalog) {
        (C 'DefStatus').Text = 'No verified catalog yet. Use Status > Refresh definitions.'
        return
    }
    $enabledSet = @()
    if ($enabledDoc -and $enabledDoc.enabled) { $enabledSet = @($enabledDoc.enabled) }
    foreach ($d in $catalog) {
        $cb = New-Object System.Windows.Controls.CheckBox
        $cb.Margin = '0,6,0,6'
        $cb.IsChecked = if ($oldDefs.ContainsKey($d.name)) { $oldDefs[$d.name].IsChecked } else { $enabledSet -contains $d.name }
        $sp = New-Object System.Windows.Controls.StackPanel
        $t1 = New-Object System.Windows.Controls.TextBlock
        $t1.Text = "$($d.displayName) — $($d.description)"; $t1.FontWeight = 'SemiBold'
        $t2 = New-Object System.Windows.Controls.TextBlock
        $t2.Text = "updated $($d.updateDate) · v$($d.definitionVersion) · $($d.name)"
        $t2.Foreground = '#9CA3AF'; $t2.FontSize = 11
        [void]$sp.Children.Add($t1); [void]$sp.Children.Add($t2)
        foreach ($action in @($d.definition.actions | Where-Object { (Test-HushProp $_ 'optional') -and $_.optional })) {
            $optionalId = [string]$action.id
            $optionalBox = New-Object System.Windows.Controls.CheckBox
            $optionalBox.Margin = '18,3,0,0'
            $label = if (Test-HushProp $action 'comment') { $action.comment } else { $action.type }
            $optionalBox.Content = "Optional: $label [$optionalId]"
            $selectedOptional = if ($enabledDoc -and (Test-HushProp $enabledDoc 'optionalActions') -and
                (Test-HushProp $enabledDoc.optionalActions $d.name)) {
                @($enabledDoc.optionalActions.$($d.name)) -contains $optionalId
            } else { $false }
            $optionalBox.IsChecked = if ($oldOptional.ContainsKey("$($d.name)|$optionalId")) {
                $oldOptional["$($d.name)|$optionalId"].IsChecked
            } else { $selectedOptional }
            $optionalCheckboxes["$($d.name)|$optionalId"] = $optionalBox
            [void]$sp.Children.Add($optionalBox)
        }
        $previewButton = New-Object System.Windows.Controls.Button
        $previewButton.Content = 'Preview this definition'
        $previewButton.Padding = '8,3'
        $previewButton.Margin = '18,6,0,0'
        $previewButton.Tag = [string]$d.name
        $previewButton.Add_Click({ Start-HushPreview -Name $this.Tag })
        [void]$sp.Children.Add($previewButton)
        $cb.Content = $sp
        [void](C 'DefList').Children.Add($cb)
        $defCheckboxes[$d.name] = $cb
    }
}

try { Update-HushDefinitions -Catalog @(Get-HushCatalog) } catch {
    (C 'BtnDefSave').IsEnabled = $false
    (C 'DefStatus').Text = 'Catalog unavailable. Use Status > Refresh definitions.'
}

(C 'BtnDefSave').Add_Click({
        $sel = @($defCheckboxes.Keys | Where-Object { $defCheckboxes[$_].IsChecked })
        $optional = [ordered]@{}
        foreach ($key in @($optionalCheckboxes.Keys)) {
            if (-not $optionalCheckboxes[$key].IsChecked) { continue }
            $parts = $key -split '\|', 2
            if (-not $optional.Contains($parts[0])) { $optional[$parts[0]] = @() }
            $optional[$parts[0]] += $parts[1]
        }
        $selection = [pscustomobject]@{ enabled = $sel; optionalActions = [pscustomobject]$optional }
        if (@(Get-HushRemovedSelection -Previous $enabledDoc -Selection $selection).Count) {
            $confirm = [System.Windows.MessageBox]::Show(
                'Disabling selections will restore Hush-managed reversible changes. Continue?',
                'Hush — restore changes', 'YesNo', 'Warning')
            if ($confirm -ne 'Yes') { return }
        }
        Start-HushOperation 'Save' 'Saving selections…' ([pscustomobject]@{ Previous = $enabledDoc; Selection = $selection })
    })

# ----------------------------------------------------------------- Exclusions
$excl = Read-HushJson -Path $paths.Exclusions
function Join-Lines($a) { if ($a) { [string]::Join("`r`n", @($a)) } else { '' } }
if ($excl) {
    (C 'ExclProc').Text = Join-Lines $excl.processes
    (C 'ExclSvc').Text = Join-Lines $excl.services
    (C 'ExclAuto').Text = Join-Lines $excl.autostarts
}
(C 'BtnExclSave').Add_Click({
        function Split-Lines($t) { @($t -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
        Write-HushJsonAtomic -Path $paths.Exclusions -Object ([pscustomobject]@{
                processes  = Split-Lines (C 'ExclProc').Text
                services   = Split-Lines (C 'ExclSvc').Text
                autostarts = Split-Lines (C 'ExclAuto').Text
            })
        [System.Windows.MessageBox]::Show('Exclusions saved.', 'Hush') | Out-Null
    })

# ----------------------------------------------------------------- Snooze / quiet hours
function Get-State { $s = Read-HushJson -Path $paths.State; if (-not $s) { [pscustomobject]@{} } else { $s } }
function Get-Preferences { Get-HushPreferences }
function Set-Snooze([datetime]$UntilUtc) {
    $s = Get-Preferences
    $s | Add-Member snoozeUntil $UntilUtc.ToString('o') -Force
    Write-HushJsonAtomic -Path $paths.Preferences -Object $s
    Update-SnoozeStatus
}
function Update-SnoozeStatus {
    $s = Get-Preferences
    if ((Test-HushProp $s 'snoozeUntil') -and $s.snoozeUntil) {
        try {
            $u = ConvertTo-HushUtc $s.snoozeUntil
            if ($u -gt [datetime]::UtcNow) { (C 'SnoozeStatus').Text = "Snoozed until $($u.ToLocalTime())"; return }
        } catch { }
    }
    (C 'SnoozeStatus').Text = 'Not snoozed.'
}
(C 'BtnSnooze1').Add_Click({ Set-Snooze ([datetime]::UtcNow.AddHours(1)) })
(C 'BtnSnooze4').Add_Click({ Set-Snooze ([datetime]::UtcNow.AddHours(4)) })
(C 'BtnSnoozeT').Add_Click({
        $next7 = (Get-Date).Date.AddDays(1).AddHours(7)
        if ((Get-Date).Hour -lt 7) { $next7 = (Get-Date).Date.AddHours(7) }
        Set-Snooze ($next7.ToUniversalTime())
    })
(C 'BtnSnoozeClr').Add_Click({
        $s = Get-Preferences; $s | Add-Member snoozeUntil $null -Force
        Write-HushJsonAtomic -Path $paths.Preferences -Object $s; Update-SnoozeStatus
    })
# Quiet-hours initial values (first window if any).
$st0 = Get-Preferences
if ((Test-HushProp $st0 'quietHours') -and @($st0.quietHours).Count -gt 0) {
    (C 'QhStart').Text = $st0.quietHours[0].start; (C 'QhEnd').Text = $st0.quietHours[0].end
}
(C 'BtnQhSave').Add_Click({
        $start = (C 'QhStart').Text.Trim()
        $end = (C 'QhEnd').Text.Trim()
        if (-not (Test-HushQuietHourValue $start) -or -not (Test-HushQuietHourValue $end)) {
            [System.Windows.MessageBox]::Show('Use 24h HH:mm for quiet hours, for example 22:00 to 07:00.', 'Hush') | Out-Null
            return
        }
        $s = Get-Preferences
        $s | Add-Member quietHours @([pscustomobject]@{ start = $start; end = $end }) -Force
        Write-HushJsonAtomic -Path $paths.Preferences -Object $s
        [System.Windows.MessageBox]::Show('Quiet hours saved.', 'Hush') | Out-Null
    })
(C 'BtnQhClear').Add_Click({
        $s = Get-Preferences; $s | Add-Member quietHours @() -Force
        Write-HushJsonAtomic -Path $paths.Preferences -Object $s
        (C 'QhStart').Text = ''; (C 'QhEnd').Text = ''
    })
Update-SnoozeStatus

# ----------------------------------------------------------------- Backups
function Update-BackupList {
    (C 'BackupList').Items.Clear()
    if (-not (Test-Path $paths.Backups)) { return }
    $startupFolders = @(Get-HushStartupFolders -Scope 'allUsers')
    foreach ($f in (Get-ChildItem -Path $paths.Backups -Filter *.json -Recurse -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)) {
        try {
            $b = Read-HushJson -Path $f.FullName
            $valid = Test-HushBackup -Backup $b -BackupFile $f.FullName -StartupFolders $startupFolders
            if (-not $valid.Ok) { continue }
            $target = switch ($b.kind) {
                'registryRun' { "$($b.keyPath)\$($b.valueName)" }
                'startupFolder' { $b.originalPath }
                'scheduledTask' { "$($b.taskPath)$($b.taskName)" }
                default { $f.Name }
            }
            $item = New-Object System.Windows.Controls.ListBoxItem
            $item.Content = "[$($b.kind)] $target"
            $item.Tag = $f.FullName
            [void](C 'BackupList').Items.Add($item)
        } catch { }
    }
}
(C 'BtnBackupRefresh').Add_Click({ Update-BackupList })
(C 'BtnBackupRestore').Add_Click({
        $sel = (C 'BackupList').SelectedItem
        if (-not $sel) { return }
        Start-HushOperation 'Restore' 'Restoring backup…' $sel.Tag
    })
Update-BackupList

# ----------------------------------------------------------------- Status
function Update-StatusTab {
    $s = Get-State
    # Fetch operation status lives in the cache's fetch-status.json (written by LOCAL SERVICE);
    # runtime enforcement status lives in state.json (written by SYSTEM).
    $fs = Read-HushJson -Path $paths.FetchStatus
    $lf = if ((Test-HushProp $fs 'lastFetchUtc') -and $fs.lastFetchUtc) { (ConvertTo-HushUtc $fs.lastFetchUtc).ToLocalTime() } else { 'never' }
    $le = if ((Test-HushProp $s 'lastEnforceUtc') -and $s.lastEnforceUtc) { (ConvertTo-HushUtc $s.lastEnforceUtc).ToLocalTime() } else { 'never' }
    (C 'StLastFetch').Text = "Last definitions refresh: $lf"
    (C 'StLastEnforce').Text = "Last enforcement run: $le"
    $resultText = if ((Test-HushProp $s 'lastEnforceResult') -and $s.lastEnforceResult) { "Result: $($s.lastEnforceResult)" } else { '' }
    if ((Test-HushProp $fs 'status') -and $fs.status -eq 'failed') { $resultText = "Fetch failed: $($fs.error)" }
    if ((Test-HushProp $s 'lastEnforceStatus') -and $s.lastEnforceStatus -eq 'failed') { $resultText = "Enforcement failed: $($s.lastEnforceError)" }
    (C 'StResult').Text = $resultText
    $stale = (Test-HushProp $s 'staleDefinitions') -and $s.staleDefinitions
    $expired = (Test-HushProp $s 'catalogExpired') -and $s.catalogExpired
    if ($stale -or $expired) {
        $warnings = @()
        if ($stale) { $warnings += 'Definitions are stale — check connectivity or the repo.' }
        if ($expired) { $warnings += 'The cached catalog is expired — enforcement is using the last-known-good policy.' }
        (C 'StaleText').Text = [string]::Join(' ', $warnings)
        (C 'StaleBanner').Visibility = 'Visible'
    } else { (C 'StaleBanner').Visibility = 'Collapsed' }
}
(C 'BtnFetchNow').Add_Click({ Start-HushOperation 'Fetch' 'Refreshing definitions…' })
(C 'BtnPreview').Add_Click({ Start-HushPreview })
(C 'BtnRunNow').Add_Click({ Start-HushOperation 'Enforce' 'Running enforcement…' })
Update-StatusTab

[void]$window.ShowDialog()
