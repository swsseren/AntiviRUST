# Local non-admin Phase 1 overnight dry-run regression monitor.
# Compatible with Windows PowerShell 5.1 and PowerShell 7+ (pwsh).
# Run supervised from a standard (non-elevated) 64-bit Windows session.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [long]$UntilEpoch,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string]$GuardHash,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string]$WorkerHash,

    [ValidateRange(1, 86400)]
    [int]$IntervalSeconds = 600,

    [switch]$Once
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or ![Environment]::Is64BitProcess) {
    throw 'A 64-bit Windows PowerShell session is required.'
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run from a non-elevated (standard user) session.'
    }
} finally {
    $identity.Dispose()
}

function Get-UtcEpoch {
    return [long][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
}

function Format-UtcIso {
    return [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
}

function Stop-Check([string]$Status, [string]$Reason) {
    $script:failStatus = $Status
    $script:failReason = $Reason
    throw $Reason
}

function Assert-RegularDir([string]$Path, [string]$Reason) {
    if (![IO.Directory]::Exists($Path)) {
        Stop-Check 'fail_preflight' $Reason
    }
    $attrs = [IO.File]::GetAttributes($Path)
    if (($attrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-Check 'fail_preflight' 'reparse_point'
    }
}

function Assert-RegularFile([string]$Path, [string]$Reason) {
    if (![IO.File]::Exists($Path)) {
        Stop-Check 'fail_preflight' $Reason
    }
    $attrs = [IO.File]::GetAttributes($Path)
    if (($attrs -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Offline)) -ne 0) {
        Stop-Check 'fail_preflight' 'unsafe_file_attr'
    }
}

function Assert-NoTwin([string]$Path) {
    $exists = $false
    try {
        $null = [IO.File]::GetAttributes($Path)
        $exists = $true
    } catch [IO.FileNotFoundException] {
        $exists = $false
    } catch [IO.DirectoryNotFoundException] {
        $exists = $false
    }
    if ($exists) {
        Stop-Check 'fail_preflight' 'g_twin_present'
    }
}

function Test-HexEqual([string]$Left, [string]$Right) {
    return [string]::Equals($Left, $Right, [StringComparison]::OrdinalIgnoreCase)
}

function Has-Prop([object]$Obj, [string]$Name) {
    return ($null -ne $Obj -and $null -ne $Obj.PSObject.Properties[$Name])
}

function Resolve-EventPath([string]$Raw) {
    if ([string]::IsNullOrWhiteSpace($Raw) -or ![IO.Path]::IsPathRooted($Raw)) {
        Stop-Check 'fail_validation' 'invalid_event_path'
    }
    try {
        return [IO.Path]::GetFullPath($Raw)
    } catch {
        Stop-Check 'fail_validation' 'invalid_event_path'
    }
}

function Write-CycleLog(
    [string]$LogsDir,
    [string]$LogPath,
    [string]$Status,
    [string]$Reason,
    [long]$DurationMs,
    [hashtable]$Counts
) {
    if (![IO.Directory]::Exists($LogsDir)) {
        $null = [IO.Directory]::CreateDirectory($LogsDir)
    }
    Assert-RegularDir $LogsDir 'logs_dir_missing'
    if ([IO.File]::Exists($LogPath)) {
        Assert-RegularFile $LogPath 'log_file_missing'
    }
    $entry = [ordered]@{
        time        = Format-UtcIso
        status      = $Status
        duration_ms = $DurationMs
        counts      = [ordered]@{
            cycle        = [int]$Counts.cycle
            events       = [int]$Counts.events
            binary_check = [int]$Counts.binary_check
            inspect      = [int]$Counts.inspect
        }
    }
    if ($Reason) {
        $entry['reason'] = $Reason
    }
    $line = ($entry | ConvertTo-Json -Compress -Depth 3) + [Environment]::NewLine
    $utf8NoBom = [Text.UTF8Encoding]::new($false)
    $fs = $null
    $writer = $null
    try {
        $fs = [IO.FileStream]::new($LogPath, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read)
        $writer = [IO.StreamWriter]::new($fs, $utf8NoBom)
        $writer.Write($line)
    } finally {
        if ($null -ne $writer) {
            $writer.Dispose()
        } elseif ($null -ne $fs) {
            $fs.Dispose()
        }
    }
}

function Invoke-BoundedInspect([string]$ExePath, [string]$SubjectPath, [string]$WorkDir, [int]$TimeoutSec) {
    if ($SubjectPath.IndexOfAny([char[]]@('"', "`r", "`n", [char]0)) -ge 0) {
        Stop-Check 'fail_preflight' 'invalid_subject_path'
    }
    $psi = [Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $ExePath
    $psi.Arguments = '--inspect "' + $SubjectPath + '"'
    $psi.WorkingDirectory = $WorkDir
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [Text.Encoding]::UTF8

    $proc = [Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    $started = $false
    try {
        $started = $proc.Start()
        if (!$started) {
            Stop-Check 'fail_exit' 'process_start_failed'
        }
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        if (!$proc.WaitForExit($TimeoutSec * 1000)) {
            try {
                if (!$proc.HasExited) {
                    $proc.Kill()
                }
            } catch {}
            $null = $proc.WaitForExit(5000)
            try { $null = $stdoutTask.Wait(2000) } catch { $null = $stdoutTask.Exception }
            try { $null = $stderrTask.Wait(2000) } catch { $null = $stderrTask.Exception }
            Stop-Check 'fail_timeout' 'inspect_timeout'
        }
        $proc.WaitForExit()
        try {
            if (!$stdoutTask.Wait(5000) -or !$stderrTask.Wait(5000)) {
                Stop-Check 'fail_timeout' 'pipe_drain_timeout'
            }
        } catch [System.AggregateException] {
            Stop-Check 'fail_exit' 'pipe_read_error'
        }
        $exitCode = $proc.ExitCode
        $stdout = $stdoutTask.Result
        $stderr = $stderrTask.Result
        if ($exitCode -ne 0) {
            Stop-Check 'fail_exit' 'nonzero_exit'
        }
        if (![string]::IsNullOrEmpty($stderr)) {
            Stop-Check 'fail_exit' 'unexpected_stderr'
        }
        if ($stdout.Length -gt 65536) {
            Stop-Check 'fail_validation' 'output_too_large'
        }
        return $stdout
    } finally {
        if ($started) {
            try {
                if (!$proc.HasExited) {
                    $proc.Kill()
                    $null = $proc.WaitForExit(5000)
                }
            } catch {}
        }
        $proc.Dispose()
    }
}

if ($UntilEpoch -le (Get-UtcEpoch)) {
    throw 'UntilEpoch must be a future UTC Unix timestamp in seconds.'
}

$repoRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
$targetDir = Join-Path $repoRoot 'target'
$debugDir = Join-Path $targetDir 'debug'
$guardPath = Join-Path $debugDir 'core-guard.exe'
$workerPath = Join-Path $debugDir 'vt-worker.exe'
$guardTwin = Join-Path $debugDir 'gcore-guard.exe'
$workerTwin = Join-Path $debugDir 'gvt-worker.exe'
$sysDir = [Environment]::SystemDirectory
if ([string]::IsNullOrWhiteSpace($sysDir)) {
    throw 'System directory could not be resolved.'
}
$findPath = [IO.Path]::GetFullPath((Join-Path $sysDir 'find.exe'))
$logsDir = Join-Path $repoRoot 'logs'
$logPath = Join-Path $logsDir 'soak-phase1.jsonl'

$sha = [Security.Cryptography.SHA256]::Create()
try {
    $rootBytes = [Text.Encoding]::UTF8.GetBytes($repoRoot.ToLowerInvariant())
    $mutexKey = [BitConverter]::ToString($sha.ComputeHash($rootBytes)).Replace('-', '').Substring(0, 16)
} finally {
    $sha.Dispose()
}
$mutexName = "Local\AntiviRUST_Soak_Phase1_$mutexKey"
$mutex = [Threading.Mutex]::new($false, $mutexName)
$acquired = $false
$failed = $false
$baselineFindHash = $null
$cycle = 0

try {
    try {
        $acquired = $mutex.WaitOne(0)
    } catch [Threading.AbandonedMutexException] {
        $acquired = $true
    }
    if (!$acquired) {
        [Console]::Error.WriteLine('soak-phase1 failed: fail_overlap (instance_running)')
        $failed = $true
    } else {
        while ($true) {
            if ((Get-UtcEpoch) -ge $UntilEpoch) {
                break
            }
            $cycle++
            $watch = [Diagnostics.Stopwatch]::StartNew()
            $script:failStatus = 'fail_internal'
            $script:failReason = 'unexpected_error'
            $counts = @{ cycle = $cycle; events = 0; binary_check = 0; inspect = 0 }
            $cycleStatus = 'ok'
            $cycleReason = ''
            $timedOutBeforeRun = $false

            try {
                Assert-RegularDir $targetDir 'target_dir_missing'
                Assert-RegularDir $debugDir 'debug_dir_missing'
                Assert-NoTwin $guardTwin
                Assert-NoTwin $workerTwin
                Assert-RegularFile $guardPath 'guard_missing'
                Assert-RegularFile $workerPath 'worker_missing'
                Assert-RegularFile $findPath 'find_missing'

                $guardFileHash = (Get-FileHash -LiteralPath $guardPath -Algorithm SHA256 -ErrorAction Stop).Hash
                if (!(Test-HexEqual $guardFileHash $GuardHash)) {
                    Stop-Check 'fail_preflight' 'guard_hash_mismatch'
                }
                $workerFileHash = (Get-FileHash -LiteralPath $workerPath -Algorithm SHA256 -ErrorAction Stop).Hash
                if (!(Test-HexEqual $workerFileHash $WorkerHash)) {
                    Stop-Check 'fail_preflight' 'worker_hash_mismatch'
                }
                $findFileHash = (Get-FileHash -LiteralPath $findPath -Algorithm SHA256 -ErrorAction Stop).Hash
                if ($null -eq $baselineFindHash) {
                    $baselineFindHash = $findFileHash
                } elseif (!(Test-HexEqual $findFileHash $baselineFindHash)) {
                    Stop-Check 'fail_preflight' 'find_hash_changed'
                }

                $remaining = $UntilEpoch - (Get-UtcEpoch)
                if ($remaining -le 0) {
                    $timedOutBeforeRun = $true
                } else {
                    $timeoutSec = [int][Math]::Min([long]60, [long]$remaining)
                    $stdout = Invoke-BoundedInspect -ExePath $guardPath -SubjectPath $findPath -WorkDir $repoRoot -TimeoutSec $timeoutSec

                    $trimmed = $stdout.TrimEnd("`r", "`n")
                    if ([string]::IsNullOrEmpty($trimmed)) {
                        Stop-Check 'fail_parse' 'empty_output'
                    }
                    $lines = @($trimmed -split "\r?\n")
                    $events = New-Object System.Collections.Generic.List[object]
                    foreach ($line in $lines) {
                        if ([string]::IsNullOrWhiteSpace($line)) {
                            Stop-Check 'fail_parse' 'blank_line'
                        }
                        try {
                            $ev = ConvertFrom-Json -InputObject $line -ErrorAction Stop
                        } catch {
                            Stop-Check 'fail_parse' 'invalid_json'
                        }
                        if ($ev -isnot [pscustomobject]) {
                            Stop-Check 'fail_parse' 'json_not_object'
                        }
                        if (!(Has-Prop $ev 'dry_run') -or $ev.dry_run -isnot [bool] -or !$ev.dry_run) {
                            Stop-Check 'fail_validation' 'dry_run_invalid'
                        }
                        if (!(Has-Prop $ev 'event') -or $ev.event -isnot [string] -or !(Has-Prop $ev 'data') -or $ev.data -isnot [pscustomobject]) {
                            Stop-Check 'fail_validation' 'schema_invalid'
                        }
                        $events.Add($ev)
                    }

                    $checks = @($events | Where-Object { $_.event -eq 'binary_check' })
                    $results = @($events | Where-Object { $_.event -eq 'inspect' })
                    $counts.events = $events.Count
                    $counts.binary_check = $checks.Count
                    $counts.inspect = $results.Count
                    if ($events.Count -ne 3 -or $checks.Count -ne 2 -or $results.Count -ne 1) {
                        Stop-Check 'fail_validation' 'unexpected_event_count'
                    }

                    $seenGuard = $false
                    $seenWorker = $false
                    foreach ($chk in $checks) {
                        $d = $chk.data
                        if (!(Has-Prop $d 'path') -or $d.path -isnot [string] -or
                            !(Has-Prop $d 'sha256') -or $d.sha256 -isnot [string] -or
                            !(Has-Prop $d 'known_code') -or $d.known_code -isnot [bool] -or $d.known_code) {
                            Stop-Check 'fail_validation' 'binary_check_invalid'
                        }
                        if ($d.sha256 -notmatch '\A[0-9a-fA-F]{64}\z') {
                            Stop-Check 'fail_validation' 'binary_check_hash_format'
                        }
                        $chkPath = Resolve-EventPath $d.path
                        if ([string]::Equals($chkPath, $guardPath, [StringComparison]::OrdinalIgnoreCase)) {
                            if ($seenGuard -or !(Test-HexEqual $d.sha256 $GuardHash)) {
                                Stop-Check 'fail_validation' 'guard_binary_check_mismatch'
                            }
                            $seenGuard = $true
                        } elseif ([string]::Equals($chkPath, $workerPath, [StringComparison]::OrdinalIgnoreCase)) {
                            if ($seenWorker -or !(Test-HexEqual $d.sha256 $WorkerHash)) {
                                Stop-Check 'fail_validation' 'worker_binary_check_mismatch'
                            }
                            $seenWorker = $true
                        } else {
                            Stop-Check 'fail_validation' 'unexpected_binary_check_path'
                        }
                    }
                    if (!$seenGuard -or !$seenWorker) {
                        Stop-Check 'fail_validation' 'binary_check_incomplete'
                    }

                    $res = $results[0].data
                    if (!(Has-Prop $res 'path') -or $res.path -isnot [string] -or
                        !(Has-Prop $res 'sha256') -or $res.sha256 -isnot [string] -or
                        !(Has-Prop $res 'signature') -or $res.signature -isnot [string] -or
                        !(Has-Prop $res 'decision') -or $res.decision -isnot [string]) {
                        Stop-Check 'fail_validation' 'inspect_invalid'
                    }
                    $resPath = Resolve-EventPath $res.path
                    if (![string]::Equals($resPath, $findPath, [StringComparison]::OrdinalIgnoreCase)) {
                        Stop-Check 'fail_validation' 'inspect_path_mismatch'
                    }
                    if (!(Test-HexEqual $res.sha256 $findFileHash)) {
                        Stop-Check 'fail_validation' 'inspect_hash_mismatch'
                    }
                    if ($res.signature -notmatch '\Avalid:[0-9a-fA-F]{64}\z') {
                        Stop-Check 'fail_validation' 'invalid_signature'
                    }
                    if ($res.decision -eq 'grenam_code_match') {
                        Stop-Check 'fail_validation' 'known_code_match'
                    }
                }
            } catch {
                $cycleStatus = $script:failStatus
                $cycleReason = $script:failReason
                $failed = $true
            } finally {
                $watch.Stop()
            }

            if ($timedOutBeforeRun) {
                break
            }

            Write-CycleLog -LogsDir $logsDir -LogPath $logPath -Status $cycleStatus -Reason $cycleReason -DurationMs $watch.ElapsedMilliseconds -Counts $counts
            if ($failed) {
                [Console]::Error.WriteLine("soak-phase1 failed: $cycleStatus ($cycleReason)")
                break
            }
            if ($Once) {
                break
            }
            $remaining = $UntilEpoch - (Get-UtcEpoch)
            if ($remaining -le $IntervalSeconds) {
                break
            }
            Start-Sleep -Seconds $IntervalSeconds
        }
    }
} finally {
    if ($acquired) {
        $mutex.ReleaseMutex()
    }
    $mutex.Dispose()
}

if ($failed) {
    exit 1
}
