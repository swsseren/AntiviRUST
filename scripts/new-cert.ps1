# Reviewable source script: user-initiated self-signed Authenticode certificate creation.
# Creates a NON-EXPORTABLE private key in Cert:\CurrentUser\My ONLY.
# Does NOT modify Root, TrustedPublisher, LocalMachine, or any system trust store.
# Compatible with Windows PowerShell 5.1 and PowerShell 7+ (pwsh).
# Supports -WhatIf and fails closed on validation errors.
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidatePattern('\ACN=[A-Za-z0-9][A-Za-z0-9 ._-]{1,62}\z')]
    [string]$Subject = 'CN=AntiviRUST Local Code Signing',

    [ValidateRange(1, 36)]
    [int]$ValidityMonths = 12,

    [ValidateSet(3072, 4096)]
    [int]$KeyLength = 3072,

    [string]$ExportPublicCerPath = '',

    [switch]$AllowDuplicate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or ![Environment]::Is64BitProcess) {
    throw 'A 64-bit Windows PowerShell session is required.'
}

$UNSAFE_ATTR_MASK = 0x441400 # ReparsePoint | Offline | RecallOnOpen | RecallOnDataAccess
$CODE_SIGNING_EKU = '1.3.6.1.5.5.7.3.3'
$EKU_OID = '2.5.29.37'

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

function Assert-StrictLocalCerPath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.Length -lt 8) {
        throw 'ExportPublicCerPath must be an absolute fixed-drive .cer path.'
    }
    if ($Path -notmatch '\A[A-Za-z]:\\') {
        throw 'ExportPublicCerPath must start with a local drive letter.'
    }
    if ($Path.IndexOfAny([char[]]@('/', '*', '?', '"', '<', '>', '|', '[', ']')) -ge 0) {
        throw 'ExportPublicCerPath contains forbidden characters.'
    }
    if ($Path.Substring(2).IndexOf(':') -ge 0) {
        throw 'ExportPublicCerPath must not contain alternate data streams.'
    }
    if ($Path.Contains('\\')) {
        throw 'ExportPublicCerPath must not contain duplicate backslashes.'
    }
    foreach ($ch in $Path.ToCharArray()) {
        if ([int]$ch -lt 0x20) {
            throw 'ExportPublicCerPath contains control characters.'
        }
    }
    if ($Path.EndsWith('\') -or $Path.EndsWith(' ') -or $Path.EndsWith('.')) {
        throw 'ExportPublicCerPath must not end with separator, space, or dot.'
    }
    if (!$Path.EndsWith('.cer', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'ExportPublicCerPath must use the .cer extension (public cert only; never .pfx).'
    }
    $root = $Path.Substring(0, 3)
    $drive = [IO.DriveInfo]::new($root)
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) {
        throw 'ExportPublicCerPath must reside on a fixed local drive.'
    }
    $rest = $Path.Substring(3)
    $segments = $rest.Split('\')
    $partial = $root.TrimEnd('\')
    foreach ($seg in $segments) {
        if ([string]::IsNullOrEmpty($seg) -or $seg -eq '.' -or $seg -eq '..' -or $seg.EndsWith(' ') -or $seg.EndsWith('.') -or (Test-DosShortName $seg)) {
            throw "Invalid or 8.3 short path segment in ExportPublicCerPath: $seg"
        }
        $partial = "$partial\$seg"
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
        if ($exists -and (($attrs -band $UNSAFE_ATTR_MASK) -ne 0)) {
            throw "Reparse, offline, or recall attribute rejected: $partial"
        }
    }
    $parent = Split-Path -Parent $Path
    if (![IO.Directory]::Exists($parent)) {
        throw "Parent directory does not exist: $parent"
    }
    $parentAttrs = [int][IO.File]::GetAttributes($parent)
    if (($parentAttrs -band $UNSAFE_ATTR_MASK) -ne 0 -or ($parentAttrs -band 0x10) -eq 0) {
        throw "Parent path is not a regular local directory: $parent"
    }
    if ([IO.File]::Exists($Path) -or [IO.Directory]::Exists($Path)) {
        throw "Refusing to overwrite existing file or directory: $Path"
    }
}

function Assert-CertNonExportable([Security.Cryptography.X509Certificates.X509Certificate2]$Cert) {
    if (!$Cert.HasPrivateKey) {
        throw 'Created certificate is missing its private key.'
    }
    $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Cert)
    try {
        if ($null -eq $rsa) {
            throw 'Unable to inspect RSA private key export policy.'
        }
        if ($rsa -is [Security.Cryptography.RSACng]) {
            if ($rsa.Key.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None) {
                throw 'Private key export policy is not strictly NonExportable.'
            }
        } else {
            throw 'Unexpected private key provider type; expected CNG KSP.'
        }
    } finally {
        if ($null -ne $rsa) {
            $rsa.Dispose()
        }
    }
}

if (![string]::IsNullOrEmpty($ExportPublicCerPath)) {
    Assert-StrictLocalCerPath $ExportPublicCerPath
}

$existing = @(Get-ChildItem -LiteralPath 'Cert:\CurrentUser\My' -ErrorAction Stop | Where-Object {
    $_.Subject -eq $Subject
})
if ($existing.Count -gt 0 -and !$AllowDuplicate) {
    throw "A certificate with subject '$Subject' already exists in Cert:\CurrentUser\My. Review it or pass -AllowDuplicate."
}

$notAfter = [DateTime]::UtcNow.AddMonths($ValidityMonths).ToLocalTime()
$targetDesc = "Cert:\CurrentUser\My ($Subject, RSA-$KeyLength, SHA256, NonExportable, expires $($notAfter.ToString('yyyy-MM-dd')))"

if (!$PSCmdlet.ShouldProcess($targetDesc, 'Create self-signed Authenticode code signing certificate (no trust store changes)')) {
    return
}

$cert = New-SelfSignedCertificate `
    -Type 'CodeSigningCert' `
    -Subject $Subject `
    -CertStoreLocation 'Cert:\CurrentUser\My' `
    -KeyAlgorithm 'RSA' `
    -KeyLength $KeyLength `
    -HashAlgorithm 'SHA256' `
    -KeyExportPolicy 'NonExportable' `
    -KeyUsage 'DigitalSignature' `
    -Provider 'Microsoft Software Key Storage Provider' `
    -NotAfter $notAfter `
    -ErrorAction Stop

if ($null -eq $cert) {
    throw 'New-SelfSignedCertificate returned no certificate object.'
}
Assert-CertNonExportable $cert
if (!(Test-HasCodeSigningEku $cert)) {
    throw 'Created certificate is missing the Code Signing EKU (1.3.6.1.5.5.7.3.3).'
}

$thumbprint = $cert.Thumbprint.ToUpperInvariant()
$certSha256 = Get-CertDerSha256 $cert

if (![string]::IsNullOrEmpty($ExportPublicCerPath)) {
    if ($PSCmdlet.ShouldProcess($ExportPublicCerPath, 'Export public .cer certificate (no private key)')) {
        Assert-StrictLocalCerPath $ExportPublicCerPath
        $null = Export-Certificate -Cert $cert -FilePath $ExportPublicCerPath -Type 'CERT' -NoClobber -ErrorAction Stop
        $cerAttrs = [int][IO.File]::GetAttributes($ExportPublicCerPath)
        if (($cerAttrs -band $UNSAFE_ATTR_MASK) -ne 0 -or ![IO.File]::Exists($ExportPublicCerPath)) {
            throw "Exported public certificate failed integrity check: $ExportPublicCerPath"
        }
    }
}

$result = [ordered]@{
    store           = 'Cert:\CurrentUser\My'
    subject         = $cert.Subject
    thumbprint_sha1 = $thumbprint
    cert_sha256_pin = $certSha256
    key_length      = $KeyLength
    exportable      = $false
    not_after_utc   = $cert.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    trust_changed   = $false
    note            = 'No Root, TrustedPublisher, or LocalMachine trust store was modified. Review manually before trusting in an isolated test VM.'
}
$result | ConvertTo-Json -Compress
