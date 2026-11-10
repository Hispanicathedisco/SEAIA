using assembly System.Security

# Enroll.ps1 - enrollment response validation and DPAPI token storage (PM1 Task 23).

function Test-SeaiaCollectorId {
    param([string]$Value)
    return $null -ne $Value -and [regex]::IsMatch($Value, '^col_[a-z2-7]{26}$')
}

function Test-SeaiaBearerToken {
    param([string]$Value)
    if ($null -eq $Value -or -not [regex]::IsMatch($Value, '^col_[a-z2-7]{26}\.[A-Za-z0-9_-]{43}$')) { return $false }
    $parts = $Value.Split('.')
    try {
        $encoded = $parts[1].Replace('-','+').Replace('_','/') + '='
        $chars = $encoded.ToCharArray()
        $raw = [Convert]::FromBase64CharArray($chars, 0, $chars.Length)
        return $raw.Length -eq 32 -and [Convert]::ToBase64String($raw).TrimEnd('=').Replace('+','-').Replace('/','_') -ceq $parts[1]
    }
    catch { return $false }
}

function Get-SeaiaDpapiTypes {
    $protectedDataType = $null
    $scopeType = $null
    foreach ($assembly in [AppDomain]::CurrentDomain.GetAssemblies()) {
        if ($assembly.GetName().Name -cne 'System.Security') { continue }
        $protectedDataType = $assembly.GetType('System.Security.Cryptography.ProtectedData', $false, $false)
        $scopeType = $assembly.GetType('System.Security.Cryptography.DataProtectionScope', $false, $false)
        if ($null -ne $protectedDataType -and $null -ne $scopeType) { break }
    }
    if ($null -eq $protectedDataType -or $null -eq $scopeType) { throw 'dpapi_unavailable' }
    return [pscustomobject]@{ ProtectedData=$protectedDataType; Scope=$scopeType }
}

function Invoke-SeaiaDpapi {
    param([Parameter(Mandatory = $true)][ValidateSet('Protect','Unprotect')][string]$Operation,
          [Parameter(Mandatory = $true)][byte[]]$Bytes,
          [Parameter(Mandatory = $true)][ValidateSet('CurrentUser','LocalMachine')][string]$Scope)
    $types = Get-SeaiaDpapiTypes
    $scopeValue = [Enum]::Parse($types.Scope, $Scope)
    $signature = [type[]]@([byte[]], [byte[]], $types.Scope)
    $method = $types.ProtectedData.GetMethod($Operation, $signature)
    if ($null -eq $method) { throw 'dpapi_unavailable' }
    $arguments = New-Object object[] 3
    $arguments[0] = $Bytes
    $arguments[1] = $null
    $arguments[2] = $scopeValue
    try { return [byte[]]$method.Invoke($null, $arguments) }
    catch { throw 'dpapi_failed' }
}

function Protect-SeaiaToken {
    param([Parameter(Mandatory = $true)][string]$Value,
          [ValidateSet('CurrentUser','LocalMachine')][string]$Scope = 'CurrentUser')
    if (-not (Test-SeaiaBearerToken $Value)) { throw 'token_invalid' }
    $bytes = (New-Object System.Text.UTF8Encoding($false, $true)).GetBytes($Value)
    try { return Invoke-SeaiaDpapi -Operation Protect -Bytes $bytes -Scope $Scope }
    finally { [Array]::Clear($bytes, 0, $bytes.Length) }
}

function Unprotect-SeaiaToken {
    param([Parameter(Mandatory = $true)][byte[]]$ProtectedBytes,
          [ValidateSet('CurrentUser','LocalMachine')][string]$Scope = 'CurrentUser')
    $plain = $null
    try {
        $plain = Invoke-SeaiaDpapi -Operation Unprotect -Bytes $ProtectedBytes -Scope $Scope
        $value = (New-Object System.Text.UTF8Encoding($false, $true)).GetString($plain)
        if (-not (Test-SeaiaBearerToken $value)) { throw 'token_invalid' }
        return $value
    }
    catch { throw 'token_unprotect_failed' }
    finally { if ($null -ne $plain) { [Array]::Clear($plain, 0, $plain.Length) } }
}

function Save-SeaiaProtectedToken {
    param([Parameter(Mandatory = $true)][string]$Path,
          [Parameter(Mandatory = $true)][string]$Value,
          [ValidateSet('CurrentUser','LocalMachine')][string]$Scope = 'CurrentUser')
    $protected = Protect-SeaiaToken -Value $Value -Scope $Scope
    $text = 'SEAIA-DPAPI-1:' + $Scope + ':' + [Convert]::ToBase64String($protected)
    Write-SeaiaAtomicUtf8File -Path $Path -Text $text
}

function Read-SeaiaProtectedToken {
    param([Parameter(Mandatory = $true)][string]$Path)
    try {
        $text = [IO.File]::ReadAllText($Path, (New-Object Text.UTF8Encoding($false, $true)))
        $parts = $text.Split(':')
        if ($parts.Count -ne 3 -or $parts[0] -cne 'SEAIA-DPAPI-1' -or $parts[1] -notin @('CurrentUser','LocalMachine')) { throw 'invalid' }
        $chars = $parts[2].ToCharArray()
        $protected = [Convert]::FromBase64CharArray($chars, 0, $chars.Length)
        return Unprotect-SeaiaToken -ProtectedBytes $protected -Scope $parts[1]
    }
    catch { throw 'token_file_invalid' }
}

function Read-SeaiaEnrollResponse {
    param([Parameter(Mandatory = $true)][string]$Text)
    try { $response = ConvertFrom-Json -InputObject $Text } catch { throw 'enroll_response_invalid' }
    foreach ($required in @('api_version','collector_id','host_label','token')) {
        if ($null -eq $response.PSObject.Properties[$required]) { throw 'enroll_response_invalid' }
    }
    if ($response.api_version -isnot [int] -or $response.api_version -ne 1 -or
        -not (Test-SeaiaCollectorId ([string]$response.collector_id)) -or
        -not (Test-SeaiaBearerToken ([string]$response.token)) -or
        $response.host_label -isnot [string] -or [string]::IsNullOrWhiteSpace($response.host_label) -or $response.host_label.Length -gt 128) {
        throw 'enroll_response_invalid'
    }
    return [pscustomobject]@{ collector_id=[string]$response.collector_id; token=[string]$response.token;
        host_label=[string]$response.host_label; api_version=1 }
}

function Invoke-SeaiaEnrollment {
    param([Parameter(Mandatory = $true)][System.Net.Http.HttpClient]$Client,
          [Parameter(Mandatory = $true)][uri]$ServerUri,
          [Parameter(Mandatory = $true)][string]$EnrollmentCode,
          [Parameter(Mandatory = $true)][string]$CollectorVersion,
          [Parameter(Mandatory = $true)][string]$TokenPath,
          [ValidateSet('CurrentUser','LocalMachine')][string]$Scope = 'CurrentUser')
    if (-not [regex]::IsMatch($EnrollmentCode, '^[a-z2-7]{32}$')) { throw 'enrollment_code_invalid' }
    if (-not [regex]::IsMatch($CollectorVersion, '^[A-Za-z0-9._+-]{1,64}$')) { throw 'collector_version_invalid' }
    $body = ConvertTo-SeaiaStateJson @{ schema_version=1; enrollment_code=$EnrollmentCode; collector_version=$CollectorVersion }
    $bytes = (New-Object Text.UTF8Encoding($false, $true)).GetBytes($body)
    $result = Invoke-SeaiaRequest -Client $Client -Uri (Get-SeaiaApiUri $ServerUri 'enroll') -BodyBytes $bytes -BearerValue $null
    if (-not $result.ok) { throw [string]$result.code }
    $response = Read-SeaiaEnrollResponse $result.text
    Save-SeaiaProtectedToken -Path $TokenPath -Value ([string]$response.token) -Scope $Scope
    return [pscustomobject]@{ collector_id=[string]$response.collector_id; host_label=[string]$response.host_label; api_version=1 }
}
