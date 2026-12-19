# Run only on a clean Windows x64 host with a trusted Rust toolchain.
[CmdletBinding()]
param([switch]$Offline)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or ![Environment]::Is64BitProcess) {
    throw 'A 64-bit Windows PowerShell session is required.'
}
$root = Split-Path -Parent $PSScriptRoot
$cargo = (Get-Command cargo.exe -CommandType Application -ErrorAction Stop).Source
$common = @('--workspace', '--locked')
if ($Offline) { $common += '--offline' }

function Invoke-WorkspaceCargo([string]$Subcommand, [string[]]$Options = @()) {
    & $cargo $Subcommand @common @Options
    if ($LASTEXITCODE -ne 0) { throw "cargo $Subcommand failed ($LASTEXITCODE)" }
}

Push-Location -LiteralPath $root
try {
    Invoke-WorkspaceCargo 'check'
    Invoke-WorkspaceCargo 'clippy' @('--all-targets', '--', '-D', 'warnings')
    Invoke-WorkspaceCargo 'test'
    Invoke-WorkspaceCargo 'build'
    $metadata = & $cargo metadata --format-version 1 --no-deps --locked --offline
    if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
    $target = ($metadata | ConvertFrom-Json).target_directory
    $guard = Join-Path $target 'debug\core-guard.exe'
    $subject = Join-Path ([Environment]::SystemDirectory) 'find.exe'
    $output = & $guard --inspect $subject
    if ($LASTEXITCODE -ne 0 -or !$output) { throw 'Offline inspection failed' }
    $events = @($output | ForEach-Object { ConvertFrom-Json -InputObject $_ })
    foreach ($event in $events) {
        if ($event.dry_run -isnot [bool] -or !$event.dry_run) { throw 'Dry run flag missing' }
    }
    $results = @($events | Where-Object event -eq 'inspect')
    $checks = @($events | Where-Object event -eq 'binary_check')
    if ($checks.Count -ne 2 -or $results.Count -ne 1) { throw 'Unexpected event count' }
    $expected = (Get-FileHash -LiteralPath $subject -Algorithm SHA256).Hash
    if ($results[0].data.sha256 -ne $expected) { throw 'Streaming digest mismatch' }
    if ($results[0].data.signature -notmatch '^valid:[a-fA-F0-9]{64}$') {
        throw 'System image signature could not be verified offline'
    }
    Write-Output 'Phase 1 checks passed.'
} finally {
    Pop-Location
}
