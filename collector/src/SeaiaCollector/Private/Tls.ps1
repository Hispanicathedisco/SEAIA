using assembly System.Net.Http

# Tls.ps1 - strict TLS policy for the outbound-only collector (PM1 Task 23).

function Test-SeaiaCertificateTrust {
    param([Parameter(Mandatory = $true)]$Certificate,
          [Parameter(Mandatory = $true)][bool]$ChainTrusted,
          [Parameter(Mandatory = $true)][bool]$HostnameValid,
          [AllowNull()][string]$ExpectedSha256,
          [bool]$AllowPinnedUntrustedLabCertificate = $false,
          [datetime]$Now = [datetime]::UtcNow)
    if (-not $HostnameValid) { return $false }
    $utc = $Now.ToUniversalTime()
    if ($utc -lt $Certificate.NotBefore.ToUniversalTime() -or $utc -gt $Certificate.NotAfter.ToUniversalTime()) { return $false }
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { $actual = ([BitConverter]::ToString($hasher.ComputeHash($Certificate.RawData))).Replace('-','') }
    finally { $hasher.Dispose() }
    $hasPin = -not [string]::IsNullOrEmpty($ExpectedSha256)
    if ($hasPin -and $actual -cne $ExpectedSha256.ToUpperInvariant()) { return $false }
    if ($ChainTrusted) { return $true }
    return $AllowPinnedUntrustedLabCertificate -and $hasPin -and $actual -ceq $ExpectedSha256.ToUpperInvariant()
}

function New-SeaiaStrictCertificateCallback {
    param([AllowNull()][string]$ExpectedSha256,
          [bool]$AllowPinnedUntrustedLabCertificate = $false)
    $pin = $ExpectedSha256
    $allowFallback = $AllowPinnedUntrustedLabCertificate
    return {
        param($Request, $Certificate, $Chain, $Errors)
        if ($null -eq $Certificate) { return $false }
        $cert2 = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $Certificate
        $nameMismatch = [Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch
        $chainErrors = [Net.Security.SslPolicyErrors]::RemoteCertificateChainErrors
        $hostnameValid = ($Errors -band $nameMismatch) -eq 0
        $unexpected = $Errors -band (-bnot $chainErrors)
        if ($unexpected -ne [Net.Security.SslPolicyErrors]::None) { return $false }
        $chainTrusted = ($Errors -band $chainErrors) -eq 0
        return Test-SeaiaCertificateTrust -Certificate $cert2 -ChainTrusted $chainTrusted `
            -HostnameValid $hostnameValid -ExpectedSha256 $pin `
            -AllowPinnedUntrustedLabCertificate $allowFallback
    }.GetNewClosure()
}

function New-SeaiaHttpHandler {
    param([bool]$UseSystemProxy = $false,
          [AllowNull()][string]$ExpectedSha256,
          [bool]$AllowPinnedUntrustedLabCertificate = $false)
    $handler = New-Object System.Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $false
    $handler.UseProxy = $UseSystemProxy
    try { $handler.SslProtocols = [Security.Authentication.SslProtocols]::Tls12 } catch { throw 'tls12_unavailable' }
    if (-not [string]::IsNullOrEmpty($ExpectedSha256) -or $AllowPinnedUntrustedLabCertificate) {
        if ($null -eq $handler.PSObject.Properties['ServerCertificateCustomValidationCallback']) { throw 'tls_pin_unsupported' }
        $handler.ServerCertificateCustomValidationCallback = New-SeaiaStrictCertificateCallback $ExpectedSha256 $AllowPinnedUntrustedLabCertificate
    }
    return $handler
}
