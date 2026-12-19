# CI-only isolated smoke test for Windows x64 ephemeral runners.
# Compatible with Windows PowerShell 5.1 and PowerShell 7+.
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or ![Environment]::Is64BitProcess) {
    throw 'A 64-bit Windows PowerShell session is required.'
}

if ($env:GITHUB_ACTIONS -ne 'true' -and $env:CI -ne 'true') {
    throw 'Isolated smoke test is restricted to disposable CI Windows runners.'
}

function Get-Prop($Obj, [string]$Name) {
    if ($null -eq $Obj) { return $null }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function Normalize-Dir([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return '' }
    return $Path.TrimEnd('\', '/').ToLowerInvariant()
}

function Parse-JsonLines([object[]]$Lines) {
    if ($null -eq $Lines -or $Lines.Count -eq 0) {
        throw 'Empty JSON output received.'
    }
    $parsed = New-Object System.Collections.Generic.List[object]
    foreach ($line in $Lines) {
        $text = [string]$line
        if ([string]::IsNullOrWhiteSpace($text)) { continue }
        $parsed.Add((ConvertFrom-Json -InputObject $text))
    }
    if ($parsed.Count -eq 0) {
        throw 'No JSON events parsed.'
    }
    return $parsed.ToArray()
}

function Assert-DryRunNoLiveActions([object[]]$Events, [string]$NormalizedTempDir) {
    $liveStatuses = @('contained', 'lan_only_applied', 'quarantined', 'quarantined_copy_verified', 'restored', 'restored_verified')
    foreach ($ev in $Events) {
        $dryRun = Get-Prop $ev 'dry_run'
        if ($dryRun -isnot [bool] -or !$dryRun) {
            throw 'dry_run must be boolean true on every event.'
        }
        $data = Get-Prop $ev 'data'
        $status = Get-Prop $data 'status'
        if ($null -ne $status -and $liveStatuses -contains ([string]$status)) {
            throw 'Unexpected live action status emitted during smoke test.'
        }
        $evName = [string](Get-Prop $ev 'event')
        if ($evName -eq 'grenam_code_match' -and ![string]::IsNullOrEmpty($NormalizedTempDir)) {
            $matchPath = ([string](Get-Prop $data 'path')).ToLowerInvariant()
            if ($matchPath.StartsWith($NormalizedTempDir + '\')) {
                throw 'Benign fixture unexpectedly matched known malicious indicator.'
            }
        }
    }
}

function Get-FixtureSnapshot([string]$Dir) {
    $snap = @{}
    $items = @(Get-ChildItem -LiteralPath $Dir -Force -File)
    foreach ($item in $items) {
        $hash = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $attrs = [System.IO.File]::GetAttributes($item.FullName)
        $isHidden = (($attrs -band [System.IO.FileAttributes]::Hidden) -ne 0)
        $snap[$item.Name.ToLowerInvariant()] = [pscustomobject]@{
            Hash     = $hash
            Length   = [int64]$item.Length
            IsHidden = $isHidden
        }
    }
    return $snap
}

function Assert-FixturesUnchanged($Before, $After, [int]$ExpectedCount) {
    if ($Before.Count -ne $ExpectedCount -or $After.Count -ne $ExpectedCount) {
        throw 'Fixture file count changed.'
    }
    foreach ($key in $Before.Keys) {
        if (!$After.ContainsKey($key)) {
            throw 'Fixture file disappeared.'
        }
        $b = $Before[$key]
        $a = $After[$key]
        if ($b.Hash -ne $a.Hash -or $b.Length -ne $a.Length -or $b.IsHidden -ne $a.IsHidden) {
            throw 'Fixture file content, size, or hidden attribute changed.'
        }
    }
}

$root = Split-Path -Parent $PSScriptRoot
$cargo = (Get-Command cargo.exe -CommandType Application -ErrorAction Stop).Source
$tempDir = $null

Push-Location -LiteralPath $root
try {
    $metadata = & $cargo metadata --format-version 1 --no-deps --locked --offline
    if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed.' }
    $targetDir = (ConvertFrom-Json -InputObject ($metadata -join "`n")).target_directory
    $guard = Join-Path $targetDir 'release\core-guard.exe'
    if (!(Test-Path -LiteralPath $guard -PathType Leaf)) {
        throw 'Release core-guard binary not found.'
    }

    # 1. Inspect signed System32\find.exe and compare against Get-FileHash.
    $subject = Join-Path ([Environment]::SystemDirectory) 'find.exe'
    $inspectRaw = @(& $guard --inspect $subject)
    if ($LASTEXITCODE -ne 0) { throw 'Offline inspect exited non-zero.' }
    $inspectEvents = Parse-JsonLines $inspectRaw
    Assert-DryRunNoLiveActions $inspectEvents ''

    $checks = @($inspectEvents | Where-Object { (Get-Prop $_ 'event') -eq 'binary_check' })
    $inspects = @($inspectEvents | Where-Object { (Get-Prop $_ 'event') -eq 'inspect' })
    if ($checks.Count -ne 2 -or $inspects.Count -ne 1) {
        throw 'Unexpected event count from inspect.'
    }
    $expectedHash = (Get-FileHash -LiteralPath $subject -Algorithm SHA256).Hash.ToLowerInvariant()
    $inspectData = Get-Prop $inspects[0] 'data'
    $actualHash = ([string](Get-Prop $inspectData 'sha256')).ToLowerInvariant()
    $sig = [string](Get-Prop $inspectData 'signature')
    $decision = [string](Get-Prop $inspectData 'decision')
    if ($actualHash -ne $expectedHash) { throw 'Inspect SHA-256 mismatch.' }
    if ($sig -notmatch '^valid:[a-fA-F0-9]{64}$') { throw 'System binary signature verification failed.' }
    if ($decision -eq 'grenam_code_match') { throw 'Signed system binary matched malicious indicator.' }
    Write-Output 'Inspect smoke check passed.'

    # 2. Benign text-only Ground/Renamer pair vs false positives in fresh runner temp.
    $baseTemp = if (![string]::IsNullOrWhiteSpace($env:RUNNER_TEMP) -and (Test-Path -LiteralPath $env:RUNNER_TEMP -PathType Container)) {
        $env:RUNNER_TEMP
    } else {
        [System.IO.Path]::GetTempPath()
    }
    if ($baseTemp -match '~[0-9a-fA-F]{1,4}(\\|/|$)') {
        $fso = New-Object -ComObject Scripting.FileSystemObject
        $baseTemp = $fso.GetFolder($baseTemp).Path
        if ($baseTemp -match '~[0-9a-fA-F]{1,4}(\\|/|$)') {
            throw 'Temporary directory still contains an 8.3 short name segment.'
        }
    }
    $tempName = 'avrust-smoke-' + ([guid]::NewGuid().ToString('N'))
    $tempDir = Join-Path $baseTemp $tempName
    [void](New-Item -ItemType Directory -Path $tempDir)
    $normTemp = Normalize-Dir $tempDir
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)

    $fixtures = @(
        @{ Name = 'sample.exe';  Content = 'benign-visible-fixture-alpha'; Hidden = $false },
        @{ Name = 'gsample.exe'; Content = 'benign-hidden-fixture-beta';   Hidden = $true  },
        @{ Name = 'normal.exe';  Content = 'benign-nonhidden-pair-one';    Hidden = $false },
        @{ Name = 'gnormal.exe'; Content = 'benign-nonhidden-pair-two';    Hidden = $false },
        @{ Name = 'readme.txt';  Content = 'benign-text-one';              Hidden = $false },
        @{ Name = 'greadme.txt'; Content = 'benign-text-two';              Hidden = $true  },
        @{ Name = 'gsolo.exe';   Content = 'benign-orphan-hidden';         Hidden = $true  }
    )
    foreach ($f in $fixtures) {
        $fullPath = Join-Path $tempDir $f.Name
        [System.IO.File]::WriteAllText($fullPath, $f.Content, $utf8NoBom)
        if ($f.Hidden) {
            $curAttrs = [System.IO.File]::GetAttributes($fullPath)
            [System.IO.File]::SetAttributes($fullPath, ($curAttrs -bor [System.IO.FileAttributes]::Hidden))
        }
    }

    $beforeSnap = Get-FixtureSnapshot $tempDir
    $watchRaw = @(& $guard --once --watch $tempDir)
    if ($LASTEXITCODE -ne 0) { throw 'Watch smoke check exited non-zero.' }
    $watchEvents = Parse-JsonLines $watchRaw
    Assert-DryRunNoLiveActions $watchEvents $normTemp

    $pairAlerts = @($watchEvents | Where-Object {
        (Get-Prop $_ 'event') -eq 'ground_renamer_alert' -and
        (Normalize-Dir ([string](Get-Prop (Get-Prop $_ 'data') 'directory'))) -eq $normTemp
    })
    if ($pairAlerts.Count -ne 1) {
        throw 'Expected exactly one Ground/Renamer alert for benign fixture pair.'
    }
    $alertData = Get-Prop $pairAlerts[0] 'data'
    $visLeaf = [System.IO.Path]::GetFileName([string](Get-Prop $alertData 'visible')).ToLowerInvariant()
    $hidLeaf = [System.IO.Path]::GetFileName([string](Get-Prop $alertData 'hidden')).ToLowerInvariant()
    if ($visLeaf -ne 'sample.exe' -or $hidLeaf -ne 'gsample.exe') {
        throw 'False positive or unexpected pair alerted.'
    }
    if ((Get-Prop $alertData 'evidence_complete') -ne $true) {
        throw 'Expected complete evidence on benign fixture pair.'
    }
    if ((Get-Prop $alertData 'digests_match') -ne $false) {
        throw 'Expected distinct digests on benign fixture pair.'
    }
    $visEv = Get-Prop $alertData 'visible_evidence'
    $hidEv = Get-Prop $alertData 'hidden_evidence'
    if (([string](Get-Prop $visEv 'sha256')).ToLowerInvariant() -ne $beforeSnap['sample.exe'].Hash) {
        throw 'Visible fixture SHA-256 mismatch.'
    }
    if (([string](Get-Prop $hidEv 'sha256')).ToLowerInvariant() -ne $beforeSnap['gsample.exe'].Hash) {
        throw 'Hidden fixture SHA-256 mismatch.'
    }
    if ((Get-Prop $visEv 'known_code') -ne $false -or (Get-Prop $hidEv 'known_code') -ne $false) {
        throw 'Benign fixtures must not set known_code true.'
    }
    if (([string](Get-Prop $visEv 'signature_status')) -eq 'valid' -or ([string](Get-Prop $hidEv 'signature_status')) -eq 'valid') {
        throw 'Text-only fixtures must not report valid signatures.'
    }

    $afterWatchSnap = Get-FixtureSnapshot $tempDir
    Assert-FixturesUnchanged $beforeSnap $afterWatchSnap $fixtures.Count
    Write-Output 'Watch smoke check passed.'

    # 3. Verify read-only recovery plan refuses name-only benign pair.
    $planRaw = @(& $guard --recovery-plan --watch $tempDir)
    if ($LASTEXITCODE -ne 0) { throw 'Recovery plan exited non-zero.' }
    $planEvents = Parse-JsonLines $planRaw
    Assert-DryRunNoLiveActions $planEvents $normTemp

    $plans = @($planEvents | Where-Object { (Get-Prop $_ 'event') -eq 'recovery_plan' })
    if ($plans.Count -ne 1) {
        throw 'Expected exactly one recovery_plan event.'
    }
    $planData = Get-Prop $plans[0] 'data'
    if ((Get-Prop $planData 'offline_only') -ne $true -or (Get-Prop $planData 'auto_execution') -ne $false -or (Get-Prop $planData 'originals_preserved') -ne $true -or (Get-Prop $planData 'process_manipulation') -ne $false) {
        throw 'Recovery plan safety invariants missing.'
    }
    $planPairs = @(Get-Prop $planData 'pairs')
    if ($planPairs.Count -ne 1) {
        throw 'Expected exactly one pair in recovery plan.'
    }
    if ([string](Get-Prop $planPairs[0] 'classification') -ne 'name_pattern_only_needs_review') {
        throw 'Name-only pair must not be auto-classified as malicious.'
    }
    if ((Get-Prop $planPairs[0] 'quarantine_eligible') -ne $false) {
        throw 'Name-only pair must not be eligible for quarantine.'
    }

    $afterPlanSnap = Get-FixtureSnapshot $tempDir
    Assert-FixturesUnchanged $beforeSnap $afterPlanSnap $fixtures.Count
    Write-Output 'Recovery plan smoke check passed.'
    Write-Output 'Isolated CI smoke test passed.'
} finally {
    if (![string]::IsNullOrEmpty($tempDir) -and (Test-Path -LiteralPath $tempDir)) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    Pop-Location
}
