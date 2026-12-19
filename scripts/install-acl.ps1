# Reviewable source script: strict install and NTFS ACL hardening for AntiviRUST.
# Narrowly scoped to C:\Program Files\AntiviRUST\ and binaries core-guard.exe / vt-worker.exe ONLY.
# Requires elevated Administrator token. Prevents reparse/offline/recall attacks.
# Verifies binary SHA-256, Authenticode status Valid, and pinned DER cert SHA-256
# while holding FileShare.Read locks before copying. Applies locale-independent SID ACLs:
#   SYSTEM (S-1-5-18): FullControl
#   Administrators (S-1-5-32-544): FullControl (Owner)
#   Users (S-1-5-32-545): ReadAndExecute only
# Clean install only: refuses in-place updates (any existing entry in the install directory)
# before any write. Stages, ACLs, and verifies both binaries before moving either final path
# into place; rolls back newly published files on failure and never deletes pre-existing files.
# Compatible with Windows PowerShell 5.1 and PowerShell 7+ (pwsh).
# Supports -WhatIf and fails closed on every check.
#
# Rollback guidance (manual, user-initiated):
#   1. Stop any running core-guard.exe and vt-worker.exe processes.
#   2. Run core-guard.exe --cleanup in dry-run mode first to list any owned AntiviRUST_Block_
#      firewall rules; remove only owned rules with elevated opt-in if live rules were ever added.
#   3. From an elevated PowerShell prompt, back up and manually remove any prior install before
#      running a clean install. If a clean install fails while publishing the second binary,
#      the script attempts to roll back the first newly published file (never deleting
#      pre-existing files); if rollback fails, inspect C:\Program Files\AntiviRUST manually.
#   4. Note: This script creates NO firewall rules, services, scheduled tasks, or trust entries.
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$SourceDir,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string]$ExpectedCertSha256,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string]$ExpectedGuardHash,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string]$ExpectedWorkerHash,

    [string]$InstallDir = 'C:\Program Files\AntiviRUST'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or ![Environment]::Is64BitProcess) {
    throw 'A 64-bit Windows PowerShell session is required.'
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'An elevated Administrator session is required for install-acl.ps1.'
    }
} finally {
    $identity.Dispose()
}

$FIXED_INSTALL_DIR = 'C:\Program Files\AntiviRUST'
$UNSAFE_ATTR_MASK = 0x441400 # ReparsePoint | Offline | RecallOnOpen | RecallOnDataAccess
$CODE_SIGNING_EKU = '1.3.6.1.5.5.7.3.3'
$EKU_OID = '2.5.29.37'
$MAX_BINARY_BYTES = [long](256 * 1024 * 1024)

$SID_SYSTEM = 'S-1-5-18'
$SID_ADMINS = 'S-1-5-32-544'
$SID_USERS = 'S-1-5-32-545'

function Convert-BytesToHexLower([byte[]]$Bytes) {
    return [BitConverter]::ToString($Bytes).Replace('-', '').ToLowerInvariant()
}

function Get-CertDerSha256([Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return Convert-BytesToHexLower ($sha.ComputeHash($Cert.RawData))
    } finally {
        $sha.Dispose()
    }
}

function Test-HasCodeSigningEku([Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
    foreach ($ext in $Cert.Extensions) {
        if ($null -ne $ext.Oid -and $ext.Oid.Value -eq $EKU_OID) {
            if ($ext -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
                foreach ($oid in $ext.EnhancedKeyUsages) {
                    if ($null -ne $oid -and $oid.Value -eq $CODE_SIGNING_EKU) {
                        return $true
                    }
                }
            }
        }
    }
    return $false
}

function Test-DosShortName([string]$Segment) {
    $dot = $Segment.IndexOf('.')
    if ($dot -ge 0) {
        $stem = $Segment.Substring(0, $dot)
        $ext = $Segment.Substring($dot + 1)
        if ($ext.Length -gt 3 -or $ext.IndexOf('.') -ge 0) {
            return $false
        }
    } else {
        $stem = $Segment
    }
    if ($stem.Length -gt 8) {
        return $false
    }
    $tilde = $stem.LastIndexOf('~')
    if ($tilde -le 0) {
        return $false
    }
    $digits = $stem.Substring($tilde + 1)
    return ($digits -match '\A[0-9a-fA-F]{1,4}\z' -and $digits -match '[0-9]')
}

function Assert-StrictLocalPath([string]$Path, [bool]$AllowMissingLeaf, [bool]$ExpectDirectory) {
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.Length -lt 4) {
        throw "Absolute fixed-drive local path required: $Path"
    }
    if ($Path -notmatch '\A[A-Za-z]:\\') {
        throw "Local drive letter required: $Path"
    }
    if ($Path.IndexOfAny([char[]]@('/', '*', '?', '"', '<', '>', '|', '[', ']')) -ge 0) {
        throw "Forbidden characters in path: $Path"
    }
    if ($Path.Substring(2).IndexOf(':') -ge 0) {
        throw "Alternate data stream rejected: $Path"
    }
    if ($Path.Contains('\\')) {
        throw "Duplicate backslash rejected: $Path"
    }
    foreach ($ch in $Path.ToCharArray()) {
        if ([int]$ch -lt 0x20) {
            throw "Control character rejected in path: $Path"
        }
    }
    if ($Path.EndsWith('\') -or $Path.EndsWith(' ') -or $Path.EndsWith('.')) {
        throw "Trailing separator, space, or dot rejected: $Path"
    }
    $root = $Path.Substring(0, 3)
    $drive = [IO.DriveInfo]::new($root)
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) {
        throw "Fixed local drive required: $Path"
    }
    $segments = $Path.Substring(3).Split('\')
    $partial = $root.TrimEnd('\')
    for ($i = 0; $i -lt $segments.Length; $i++) {
        $seg = $segments[$i]
        if ([string]::IsNullOrEmpty($seg) -or $seg -eq '.' -or $seg -eq '..' -or $seg.EndsWith(' ') -or $seg.EndsWith('.') -or (Test-DosShortName $seg)) {
            throw "Ambiguous or 8.3 short path segment rejected: $seg"
        }
        $partial = "$partial\$seg"
        $isLeaf = ($i -eq ($segments.Length - 1))
        $exists = $false
        $attrs = 0
        try {
            $attrs = [int][IO.File]::GetAttributes($partial)
            $exists = $true
        } catch [IO.FileNotFoundException] {
            $exists = $false
        } catch [IO.DirectoryNotFoundException] {
            $exists = $false
        }
        if (!$exists) {
            if ($isLeaf -and $AllowMissingLeaf) {
                return $false
            }
            throw "Required path component does not exist: $partial"
        }
        if (($attrs -band $UNSAFE_ATTR_MASK) -ne 0) {
            throw "Reparse, offline, or recall attribute rejected: $partial"
        }
        $isDir = ($attrs -band 0x10) -ne 0
        if (!$isLeaf -and !$isDir) {
            throw "Non-directory ancestor rejected: $partial"
        }
        if ($isLeaf) {
            if ($ExpectDirectory -and !$isDir) {
                throw "Expected regular directory: $Path"
            }
            if (!$ExpectDirectory -and $isDir) {
                throw "Expected regular file: $Path"
            }
        }
    }
    return $true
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
        throw "Suspicious g-prefixed twin binary present: $Path"
    }
}

function Assert-EntryAbsent([string]$Path) {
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
        throw "In-place updates are refused (clean install only); existing entry present: $Path"
    }
}

function Test-DirectoryEmpty([string]$DirPath) {
    $entries = @([IO.Directory]::GetFileSystemEntries($DirPath))
    return ($entries.Count -eq 0)
}

function Verify-SignatureAndPin([string]$Path, [string]$PinSha256) {
    $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
    if ($null -eq $sig -or $null -eq $sig.SignerCertificate) {
        throw "Missing Authenticode signature on: $Path"
    }
    if ($sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
        throw "Authenticode signature not Valid on $Path (status=$($sig.Status): $($sig.StatusMessage))."
    }
    $cert = $sig.SignerCertificate
    $nowUtc = [DateTime]::UtcNow
    if ($cert.NotBefore.ToUniversalTime() -gt $nowUtc -or $cert.NotAfter.ToUniversalTime() -le $nowUtc) {
        throw "Signer certificate expired or not yet valid on: $Path"
    }
    if (!(Test-HasCodeSigningEku $cert)) {
        throw "Signer certificate missing Code Signing EKU on: $Path"
    }
    $actualPin = Get-CertDerSha256 $cert
    if (![string]::Equals($actualPin, $PinSha256, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Signer certificate DER SHA-256 mismatch on: $Path"
    }
}

function Verify-StreamAndPathIntegrity([IO.FileStream]$Stream, [string]$Path, [string]$ExpectedHash, [string]$PinSha256) {
    if ($Stream.Length -le 0 -or $Stream.Length -gt $MAX_BINARY_BYTES) {
        throw "Binary size out of bounds: $Path"
    }
    $Stream.Position = 0
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $actualHash = Convert-BytesToHexLower ($sha.ComputeHash($Stream))
    } finally {
        $sha.Dispose()
    }
    if (![string]::Equals($actualHash, $ExpectedHash, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Binary SHA-256 mismatch on: $Path"
    }
    Verify-SignatureAndPin $Path $PinSha256
    $Stream.Position = 0
}

function Verify-DiskBinary([string]$Path, [string]$ExpectedHash, [string]$PinSha256) {
    $null = Assert-StrictLocalPath $Path $false $false
    $fs = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        Verify-StreamAndPathIntegrity $fs $Path $ExpectedHash $PinSha256
    } finally {
        $fs.Dispose()
    }
}

function New-HardenedDirectoryAcl {
    $sysSid = [Security.Principal.SecurityIdentifier]::new($SID_SYSTEM)
    $admSid = [Security.Principal.SecurityIdentifier]::new($SID_ADMINS)
    $usrSid = [Security.Principal.SecurityIdentifier]::new($SID_USERS)
    $inherit = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    $propNone = [Security.AccessControl.PropagationFlags]::None
    $allow = [Security.AccessControl.AccessControlType]::Allow
    $full = [Security.AccessControl.FileSystemRights]::FullControl
    $rx = [Security.AccessControl.FileSystemRights]::ReadAndExecute

    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($admSid)
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sysSid, $full, $inherit, $propNone, $allow))
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($admSid, $full, $inherit, $propNone, $allow))
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($usrSid, $rx, $inherit, $propNone, $allow))
    return $acl
}

function New-HardenedFileAcl {
    $sysSid = [Security.Principal.SecurityIdentifier]::new($SID_SYSTEM)
    $admSid = [Security.Principal.SecurityIdentifier]::new($SID_ADMINS)
    $usrSid = [Security.Principal.SecurityIdentifier]::new($SID_USERS)
    $inheritNone = [Security.AccessControl.InheritanceFlags]::None
    $propNone = [Security.AccessControl.PropagationFlags]::None
    $allow = [Security.AccessControl.AccessControlType]::Allow
    $full = [Security.AccessControl.FileSystemRights]::FullControl
    $rx = [Security.AccessControl.FileSystemRights]::ReadAndExecute

    $acl = [Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner($admSid)
    $acl.SetAccessRuleProtection($true, $false)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sysSid, $full, $inheritNone, $propNone, $allow))
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($admSid, $full, $inheritNone, $propNone, $allow))
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($usrSid, $rx, $inheritNone, $propNone, $allow))
    return $acl
}

function Assert-AclMatchesExpected([string]$Path, [bool]$IsDirectory) {
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $ownerSid = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($ownerSid -ne $SID_ADMINS) {
        throw "Unexpected owner SID on ${Path}: $ownerSid (expected $SID_ADMINS)"
    }
    if (!$acl.AreAccessRulesProtected) {
        throw "ACL inheritance is not protected on: $Path"
    }
    $expectedInherit = if ($IsDirectory) {
        [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit
    } else {
        [Security.AccessControl.InheritanceFlags]::None
    }
    $expectedMap = @{}
    $expectedMap[$SID_SYSTEM] = [int][Security.AccessControl.FileSystemRights]::FullControl
    $expectedMap[$SID_ADMINS] = [int][Security.AccessControl.FileSystemRights]::FullControl
    $expectedMap[$SID_USERS] = [int][Security.AccessControl.FileSystemRights]::ReadAndExecute

    $seen = @{}
    $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if ($rules.Count -ne 3) {
        throw "Unexpected ACE count ($($rules.Count)) on: $Path"
    }
    foreach ($rule in $rules) {
        if ($rule.IsInherited -or $rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) {
            throw "Unexpected inherited or deny ACE on: $Path"
        }
        $sid = $rule.IdentityReference.Value
        if (!$expectedMap.ContainsKey($sid) -or $seen.ContainsKey($sid)) {
            throw "Unexpected or duplicate ACE SID ($sid) on: $Path"
        }
        if ([int]$rule.FileSystemRights -ne $expectedMap[$sid]) {
            throw "Unexpected rights ($($rule.FileSystemRights)) for SID $sid on: $Path"
        }
        if ($rule.InheritanceFlags -ne $expectedInherit -or $rule.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None) {
            throw "Unexpected inheritance/propagation flags for SID $sid on: $Path"
        }
        $seen[$sid] = $true
    }
}

# Strictly lock install target to C:\Program Files\AntiviRUST only.
if (![string]::Equals($InstallDir, $FIXED_INSTALL_DIR, [StringComparison]::OrdinalIgnoreCase)) {
    throw "InstallDir must strictly equal '$FIXED_INSTALL_DIR'."
}
$installExists = Assert-StrictLocalPath $FIXED_INSTALL_DIR $true $true
$null = Assert-StrictLocalPath $SourceDir $false $true
if ([string]::Equals($SourceDir, $FIXED_INSTALL_DIR, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'SourceDir must differ from C:\Program Files\AntiviRUST.'
}
if ($installExists) {
    Assert-NoTwin (Join-Path $FIXED_INSTALL_DIR 'gcore-guard.exe')
    Assert-NoTwin (Join-Path $FIXED_INSTALL_DIR 'gvt-worker.exe')
    Assert-EntryAbsent (Join-Path $FIXED_INSTALL_DIR 'core-guard.exe')
    Assert-EntryAbsent (Join-Path $FIXED_INSTALL_DIR 'vt-worker.exe')
    if (!(Test-DirectoryEmpty $FIXED_INSTALL_DIR)) {
        throw "In-place updates are refused: '$FIXED_INSTALL_DIR' is not empty. Clean install only; stop processes, back up, and remove existing files manually first."
    }
}

$plan = @(
    @{ Name = 'core-guard.exe'; ExpectedHash = $ExpectedGuardHash.ToLowerInvariant() },
    @{ Name = 'vt-worker.exe'; ExpectedHash = $ExpectedWorkerHash.ToLowerInvariant() }
)

$openSources = New-Object System.Collections.Generic.List[object]
try {
    # Open and verify both source binaries under FileShare.Read before mutating anything.
    foreach ($item in $plan) {
        $srcPath = Join-Path $SourceDir $item.Name
        $null = Assert-StrictLocalPath $srcPath $false $false
        Assert-NoTwin (Join-Path $SourceDir "g$($item.Name)")
        $fs = [IO.FileStream]::new($srcPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try {
            Verify-StreamAndPathIntegrity $fs $srcPath $item.ExpectedHash $ExpectedCertSha256
            $openSources.Add(@{
                Name         = $item.Name
                SrcPath      = $srcPath
                DstPath      = Join-Path $FIXED_INSTALL_DIR $item.Name
                ExpectedHash = $item.ExpectedHash
                Stream       = $fs
            })
        } catch {
            $fs.Dispose()
            throw
        }
    }

    if (!$PSCmdlet.ShouldProcess($FIXED_INSTALL_DIR, 'Install verified binaries and apply hardened SYSTEM/Admins(F) + Users(RX) NTFS ACLs')) {
        $preview = [ordered]@{
            action          = 'whatif_skipped'
            install_mode    = 'clean_install_only'
            install_dir     = $FIXED_INSTALL_DIR
            cert_sha256_pin = $ExpectedCertSha256.ToLowerInvariant()
            guard_sha256    = $ExpectedGuardHash.ToLowerInvariant()
            worker_sha256   = $ExpectedWorkerHash.ToLowerInvariant()
            acl             = 'SYSTEM:F, Administrators:F (Owner), Users:RX; inheritance disabled'
        }
        $preview | ConvertTo-Json -Compress
        return
    }

    $dirAcl = New-HardenedDirectoryAcl
    $fileAcl = New-HardenedFileAcl

    if (!$installExists) {
        $null = [IO.Directory]::CreateDirectory($FIXED_INSTALL_DIR)
    }
    $null = Assert-StrictLocalPath $FIXED_INSTALL_DIR $false $true
    Set-Acl -LiteralPath $FIXED_INSTALL_DIR -AclObject $dirAcl -ErrorAction Stop
    Assert-AclMatchesExpected $FIXED_INSTALL_DIR $true

    $staged = New-Object System.Collections.Generic.List[object]
    $published = New-Object System.Collections.Generic.List[object]
    try {
        # Stage, ACL, and verify both binaries on disk before moving either final path into place.
        foreach ($entry in $openSources) {
            $stagePath = Join-Path $FIXED_INSTALL_DIR (".{0}.tmp.{1}" -f $entry.Name, [Guid]::NewGuid().ToString('N'))
            $null = Assert-StrictLocalPath $stagePath $true $false
            $stageStream = [IO.FileStream]::new($stagePath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            $stageItem = @{
                Name         = $entry.Name
                StagePath    = $stagePath
                DstPath      = $entry.DstPath
                ExpectedHash = $entry.ExpectedHash
                Moved        = $false
            }
            $staged.Add($stageItem)
            try {
                $entry.Stream.Position = 0
                $entry.Stream.CopyTo($stageStream)
                $stageStream.Flush($true)
            } finally {
                $stageStream.Dispose()
            }

            Set-Acl -LiteralPath $stagePath -AclObject $fileAcl -ErrorAction Stop
            Verify-DiskBinary $stagePath $entry.ExpectedHash $ExpectedCertSha256
            Assert-AclMatchesExpected $stagePath $false
        }

        # Publish both verified binaries without overwriting; track moved items for rollback.
        foreach ($item in $staged) {
            Assert-EntryAbsent $item.DstPath
            [IO.File]::Move($item.StagePath, $item.DstPath)
            $item.Moved = $true
            $published.Add($item)
            Set-Acl -LiteralPath $item.DstPath -AclObject $fileAcl -ErrorAction Stop
            Verify-DiskBinary $item.DstPath $item.ExpectedHash $ExpectedCertSha256
            Assert-AclMatchesExpected $item.DstPath $false
        }

        # Final post-install audit of directory and both binaries.
        $null = Assert-StrictLocalPath $FIXED_INSTALL_DIR $false $true
        Assert-AclMatchesExpected $FIXED_INSTALL_DIR $true
        Assert-NoTwin (Join-Path $FIXED_INSTALL_DIR 'gcore-guard.exe')
        Assert-NoTwin (Join-Path $FIXED_INSTALL_DIR 'gvt-worker.exe')
    } catch {
        $installError = $_
        $rollbackErrors = New-Object System.Collections.Generic.List[string]
        for ($i = $published.Count - 1; $i -ge 0; $i--) {
            $item = $published[$i]
            try {
                $null = Assert-StrictLocalPath $item.DstPath $false $false
                Assert-EntryAbsent $item.StagePath
                [IO.File]::Move($item.DstPath, $item.StagePath)
                $item.Moved = $false
            } catch {
                $rollbackErrors.Add("Failed to roll back $($item.DstPath): $($_.Exception.Message)")
            }
        }
        if ($rollbackErrors.Count -eq 0) {
            foreach ($item in $staged) {
                if (!$item.Moved -and [IO.File]::Exists($item.StagePath)) {
                    try {
                        $null = Assert-StrictLocalPath $item.StagePath $false $false
                        Remove-Item -LiteralPath $item.StagePath -Force -ErrorAction Stop
                    } catch {
                        $rollbackErrors.Add("Failed to remove new staging file $($item.StagePath): $($_.Exception.Message)")
                    }
                }
            }
        }
        if ($rollbackErrors.Count -gt 0) {
            $joined = [string]::Join('; ', $rollbackErrors)
            throw "Clean install failed ($($installError.Exception.Message)). Incomplete rollback requires manual inspection of '$FIXED_INSTALL_DIR': $joined"
        }
        throw $installError
    }

    $summary = [ordered]@{
        action          = 'installed_and_verified'
        install_mode    = 'clean_install_only'
        install_dir     = $FIXED_INSTALL_DIR
        cert_sha256_pin = $ExpectedCertSha256.ToLowerInvariant()
        guard_sha256    = $ExpectedGuardHash.ToLowerInvariant()
        worker_sha256   = $ExpectedWorkerHash.ToLowerInvariant()
        acl_verified    = $true
        rollback_note   = 'Clean install only. Stop processes, run core-guard.exe --cleanup (dry-run first) if live rules were ever added, then remove/restore files manually from an elevated prompt.'
    }
    $summary | ConvertTo-Json -Compress
} finally {
    foreach ($entry in $openSources) {
        if ($null -ne $entry.Stream) {
            $entry.Stream.Dispose()
        }
    }
}
