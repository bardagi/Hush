# Contributing

Open a pull request against `main` and wait for both Quality checks.
Request independent review when available, especially for changes to
privileged operations, catalog validation and CI permissions. For suspected
vulnerabilities, follow [the private reporting process](SECURITY.md).

## Quality checks

Development requires the exact tool versions CI pins:
[PSScriptAnalyzer 1.25.0](https://www.powershellgallery.com/packages/PSScriptAnalyzer/1.25.0)
and [Pester 5.8.0](https://www.powershellgallery.com/packages/Pester/5.8.0). Install both with
the same script CI uses, then run the same checks CI runs:

```powershell
.\tools\ci\Install-CIModules.ps1 -Module @(
    @{ Name = 'PSScriptAnalyzer'; RequiredVersion = '1.25.0' }
    @{ Name = 'Pester'; RequiredVersion = '5.8.0' }
)
.\tools\Invoke-Quality.ps1
```

The command checks PowerShell formatting, lint and static-analysis rules, Windows PowerShell
5.1 syntax compatibility, and every JSON file. Apply safe formatting changes with:

```powershell
.\tools\Invoke-Quality.ps1 -Fix
```

The PowerShell 7 job also runs the window probe property tests. With the
.NET 10 SDK, run these from the repository root. FsCheck generates random
PID lists and malformed records and prints a counterexample on failure.
The test project compiles the same C# file used by the installer and
does not launch the probe or access other sessions.

```powershell
dotnet restore tests/WindowProbe.Fuzz --locked-mode
dotnet run --project tests/WindowProbe.Fuzz --no-restore
```

CodeQL scans the C# code and GitHub Actions workflows. PSScriptAnalyzer
checks the PowerShell scripts in the Quality job.

## Code and catalog boundaries

Runtime entrypoints dot-source `src\Hush.Common.ps1`, which is a compatibility loader for the
split libraries under `src\lib`. Catalog authoring and verification use the smaller
`src\Hush.Catalog.ps1` loader so policy tooling does not load privileged action code.

The JSON files under `tests\fixtures\definitions` are test fixtures only. Use
`tools\New-HushDefinitionsRepository.ps1` to bootstrap the independently released,
signed catalog repository; do not add production policy changes to this application repo.
