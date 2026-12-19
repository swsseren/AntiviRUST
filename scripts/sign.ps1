# Reviewable source script: Authenticode signing with pinned thumbprint and post validation.
# Signs ONLY project binaries (core-guard.exe, vt-worker.exe) inside an explicitly validated local folder.
# Does NOT modify any certificate trust store or install binaries.
# Compatible with Windows PowerShell 5.1 and PowerShell 7+ (pwsh).
# Supports -WhatIf and fails closed on missing cert, mismatch, invalid status, or unsafe paths.
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{40}\z')]
    [string]$Thumbprint,

    [ValidatePattern('\A(|[0-9a-fA-F]{64})\z')]
    [string]$ExpectedCertSha256 = '',

    [string]$BinaryDir = '',

    [ValidateSet('core-guard.exe', 'vt-worker.exe')]
    [string[]]$Files = @('core-guard.exe', 'vt-worker.exe'),

    [ValidatePattern('\A(|https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[^\s]*)?)\z')]
    [string]$TimestampServer = '',

    [ValidateSet('CurrentUser', 'LocalMachine')]
    [string]$StoreLocation = 'CurrentUser'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or ![Environment]::Is64BitProcess) {
    throw 'A 64-bit Windows PowerShell session is required.'
}

$UNSAFE_ATTR_MASK = 0x441400 # ReparsePoint | Offline | RecallOnOpen | RecallOnDataAccess
$CODE_SIGNING_EKU = '1.3.6.1.5.5.7.3.3'
$EKU_OID = '2.5.29.37'
$MAX_BINARY_BYTES = [long](256 * 1024 * 1024)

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

function Test-AllowsDigitalSignature([Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
    foreach ($ext in $Cert.Extensions) {
        if ($ext -is [Security.Cryptography.X509Certificates.X509KeyUsageExtension]) {
            return (($ext.KeyUsages -band [Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature) -ne 0)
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

function Assert-StrictLocalPath([string]$Path, [bool]$ExpectDirectory) {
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
    $rest = $Path.Substring(3)
    $partial = $root.TrimEnd('\')
    foreach ($seg in $rest.Split('\')) {
        if ([string]::IsNullOrEmpty($seg) -or $seg -eq '.' -or $seg -eq '..' -or $seg.EndsWith(' ') -or $seg.EndsWith('.') -or (Test-DosShortName $seg)) {
            throw "Ambiguous or 8.3 short path segment rejected: $seg"
        }
        $partial = "$partial\$seg"
        $attrs = [int][IO.File]::GetAttributes($partial)
        if (($attrs -band $UNSAFE_ATTR_MASK) -ne 0) {
            throw "Reparse, offline, or recall attribute rejected: $partial"
        }
    }
    $finalAttrs = [int][IO.File]::GetAttributes($Path)
    $isDir = ($finalAttrs -band 0x10) -ne 0
    if ($ExpectDirectory -and !$isDir) {
        throw "Expected regular directory: $Path"
    }
    if (!$ExpectDirectory -and $isDir) {
        throw "Expected regular file: $Path"
    }
}

function Get-FileSha256Lower([string]$Path) {
    $fs = [IO.FileStream]::new($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        if ($fs.Length -le 0 -or $fs.Length -gt $MAX_BINARY_BYTES) {
            throw "Binary size out of bounds: $Path"
        }
        return Convert-BytesToHexLower ($sha.ComputeHash($fs))
    } finally {
        $sha.Dispose()
        $fs.Dispose()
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
        throw "Suspicious g-prefixed twin binary present: $Path"
    }
}

$repoRoot = [IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
if ([string]::IsNullOrEmpty($BinaryDir)) {
    $BinaryDir = Join-Path $repoRoot 'target\release'
}
Assert-StrictLocalPath $BinaryDir $true

$thumbUpper = $Thumbprint.ToUpperInvariant()
$certPath = "Cert:\$StoreLocation\My\$thumbUpper"
$certMatches = @(Get-Item -LiteralPath $certPath -ErrorAction Stop)
if ($certMatches.Count -ne 1) {
    throw "Expected exactly one certificate matching pinned thumbprint in $certPath."
}
$cert = $certMatches[0]
if (![string]::Equals($cert.Thumbprint, $thumbUpper, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Resolved certificate thumbprint did not match pinned Thumbprint.'
}
$certSha256 = Get-CertDerSha256 $cert
if (![string]::IsNullOrEmpty($ExpectedCertSha256) -and ![string]::Equals($certSha256, $ExpectedCertSha256, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Resolved certificate DER SHA-256 did not match ExpectedCertSha256.'
}
if (!$cert.HasPrivateKey) {
    throw 'Pinned certificate does not have an associated private key.'
}
$nowUtc = [DateTime]::UtcNow
if ($cert.NotBefore.ToUniversalTime() -gt $nowUtc -or $cert.NotAfter.ToUniversalTime() -le $nowUtc) {
    throw 'Pinned certificate is not currently valid (expired or not yet valid).'
}
if (!(Test-HasCodeSigningEku $cert)) {
    throw 'Pinned certificate is missing the Code Signing EKU (1.3.6.1.5.5.7.3.3).'
}
if (!(Test-AllowsDigitalSignature $cert)) {
    throw 'Pinned certificate is missing DigitalSignature KeyUsage.'
}

$uniqueFiles = @($Files | Select-Object -Unique)
$targets = New-Object System.Collections.Generic.List[string]
foreach ($name in $uniqueFiles) {
    $filePath = Join-Path $BinaryDir $name
    Assert-StrictLocalPath $filePath $false
    Assert-NoTwin (Join-Path $BinaryDir "g$name")
    $targets.Add($filePath)
}

$results = New-Object System.Collections.Generic.List[object]
foreach ($filePath in $targets) {
    $fileName = Split-Path -Leaf $filePath
    $preHash = Get-FileSha256Lower $filePath
    if (!$PSCmdlet.ShouldProcess($filePath, "Sign with pinned thumbprint $thumbUpper (SHA256)")) {
        $results.Add([ordered]@{
            file            = $fileName
            action          = 'whatif_skipped'
            pre_sha256      = $preHash
            cert_thumbprint = $thumbUpper
            cert_sha256_pin = $certSha256
        })
        continue
    }

    # Sign a temporary .exe copy first so failed post-validation leaves the original binary untouched.
    Assert-StrictLocalPath $filePath $false
    $stagePath = Join-Path $BinaryDir (".{0}.{1}.tmp.exe" -f $fileName, [Guid]::NewGuid().ToString('N'))
    $srcStream = $null
    $stageStream = $null
    try {
        $srcStream = [IO.FileStream]::new($filePath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        if ($srcStream.Length -le 0 -or $srcStream.Length -gt $MAX_BINARY_BYTES) {
            throw "Binary size out of bounds: $filePath"
        }
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $preHash = Convert-BytesToHexLower ($sha.ComputeHash($srcStream))
        } finally {
            $sha.Dispose()
        }
        $srcStream.Position = 0
        $stageStream = [IO.FileStream]::new($stagePath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $srcStream.CopyTo($stageStream)
        $stageStream.Flush($true)
        $stageStream.Dispose()
        $stageStream = $null
        $srcStream.Dispose()
        $srcStream = $null

        Assert-StrictLocalPath $stagePath $false
        # Use -FilePath for Windows PowerShell 5.1 compatibility (brackets/wildcards already rejected).
        $signParams = @{
            FilePath      = $stagePath
            Certificate   = $cert
            HashAlgorithm = 'SHA256'
            IncludeChain  = 'Signer'
            ErrorAction   = 'Stop'
        }
        if (![string]::IsNullOrEmpty($TimestampServer)) {
            $signParams['TimestampServer'] = $TimestampServer
        }
        $null = Set-AuthenticodeSignature @signParams

        # Fail-closed post-signing validation on the staged copy before touching the target.
        Assert-StrictLocalPath $stagePath $false
        $post = Get-AuthenticodeSignature -LiteralPath $stagePath -ErrorAction Stop
        if ($null -eq $post -or $null -eq $post.SignerCertificate) {
            throw "Post-signing validation failed: missing signer certificate on staged copy of $fileName"
        }
        if (![string]::Equals($post.SignerCertificate.Thumbprint, $thumbUpper, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Post-signing validation failed: thumbprint mismatch on staged copy of $fileName"
        }
        $postCertSha = Get-CertDerSha256 $post.SignerCertificate
        if (![string]::Equals($postCertSha, $certSha256, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Post-signing validation failed: DER SHA-256 mismatch on staged copy of $fileName"
        }
        if ($post.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
            throw "Post-signing validation failed for $fileName (status=$($post.Status): $($post.StatusMessage)). Original binary was left untouched. Self-signed certificates require explicit user trust in an isolated test VM; no trust store was modified."
        }
        $postHash = Get-FileSha256Lower $stagePath

        Assert-StrictLocalPath $filePath $false
        [IO.File]::Replace($stagePath, $filePath, [NullString]::Value, $true)

        # Re-verify target on disk after atomic replacement.
        Assert-StrictLocalPath $filePath $false
        $finalHash = Get-FileSha256Lower $filePath
        if (![string]::Equals($finalHash, $postHash, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Post-replace integrity check failed: hash mismatch on $filePath"
        }
        $finalSig = Get-AuthenticodeSignature -LiteralPath $filePath -ErrorAction Stop
        if ($null -eq $finalSig -or $null -eq $finalSig.SignerCertificate -or
            $finalSig.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or
            ![string]::Equals($finalSig.SignerCertificate.Thumbprint, $thumbUpper, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Post-replace signature verification failed on $filePath"
        }
        $results.Add([ordered]@{
            file            = $fileName
            action          = 'signed_and_verified'
            pre_sha256      = $preHash
            post_sha256     = $finalHash
            cert_thumbprint = $thumbUpper
            cert_sha256_pin = $postCertSha
            status          = [string]$finalSig.Status
        })
    } finally {
        if ($null -ne $stageStream) {
            $stageStream.Dispose()
        }
        if ($null -ne $srcStream) {
            $srcStream.Dispose()
        }
        if ([IO.File]::Exists($stagePath)) {
            try {
                Remove-Item -LiteralPath $stagePath -Force -ErrorAction SilentlyContinue
            } catch {}
        }
    }
}

$results | ConvertTo-Json -Compress -Depth 3
