# Send.ps1 - bounded outbound requests and allowlisted responses (PM1 Task 23).

function Protect-SeaiaLogText {
    param([AllowNull()][string]$Text)
    if ($null -eq $Text) { return '' }
    $clean = [regex]::Replace($Text, '(?i)Authorization\s*:\s*Bearer\s+\S+', 'Authorization: [REDACTED]')
    $clean = [regex]::Replace($clean, 'col_[a-z2-7]{26}\.[A-Za-z0-9_-]{43}', '[REDACTED]')
    return [regex]::Replace($clean, '(?<![a-z2-7])[a-z2-7]{32}(?![a-z2-7])', '[REDACTED]')
}

function Get-SeaiaApiUri {
    param([Parameter(Mandatory = $true)][uri]$ServerUri,
          [Parameter(Mandatory = $true)][ValidateSet('enroll','batches','heartbeat','rotate')][string]$Endpoint)
    return [uri]::new($ServerUri, 'api/collector/v1/' + $Endpoint)
}

function Get-SeaiaBackoffSeconds {
    param([Parameter(Mandatory = $true)][int]$Attempt,
          [double]$JitterFraction = 0.0)
    if ($Attempt -lt 0 -or $JitterFraction -lt -0.2 -or $JitterFraction -gt 0.2) { throw 'backoff_invalid' }
    $power = [Math]::Min($Attempt, 9)
    $base = [Math]::Min([Math]::Pow(2, $power), 300.0)
    return [Math]::Max(1.0, [Math]::Min(300.0, $base * (1.0 + $JitterFraction)))
}

function ConvertTo-SeaiaBoundedResponseText {
    param([Parameter(Mandatory = $true)][byte[]]$Bytes, [int]$MaximumBytes = 262144)
    if ($Bytes.Length -gt $MaximumBytes) { throw 'response_too_large' }
    try { return (New-Object Text.UTF8Encoding($false, $true)).GetString($Bytes) }
    catch { throw 'response_invalid_utf8' }
}

function Get-SeaiaResponseDisposition {
    param([Parameter(Mandatory = $true)][int]$StatusCode)
    if ($StatusCode -eq 401) { return [pscustomobject]@{ ok=$false; code='authentication_failed'; retryable=$false } }
    if ($StatusCode -ge 300 -and $StatusCode -le 399) { return [pscustomobject]@{ ok=$false; code='redirect_refused'; retryable=$false } }
    if ($StatusCode -ge 200 -and $StatusCode -le 299) { return [pscustomobject]@{ ok=$true; code='ok'; retryable=$false } }
    if ($StatusCode -eq 408 -or $StatusCode -eq 429 -or $StatusCode -ge 500) { return [pscustomobject]@{ ok=$false; code='server_unavailable'; retryable=$true } }
    return [pscustomobject]@{ ok=$false; code='request_refused'; retryable=$false }
}

function Invoke-SeaiaRequest {
    param([Parameter(Mandatory = $true)][System.Net.Http.HttpClient]$Client,
          [Parameter(Mandatory = $true)][uri]$Uri,
          [Parameter(Mandatory = $true)][byte[]]$BodyBytes,
          [AllowNull()][object]$BearerValue,
          [int]$MaximumResponseBytes = 262144)
    $request = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Post, $Uri)
    try {
        $request.Content = New-Object System.Net.Http.ByteArrayContent -ArgumentList (,$BodyBytes)
        $request.Content.Headers.ContentType = New-Object System.Net.Http.Headers.MediaTypeHeaderValue('application/json')
        if ($null -ne $BearerValue) {
            if ($BearerValue -isnot [string] -or -not (Test-SeaiaBearerToken ([string]$BearerValue))) { throw 'token_invalid' }
            $request.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue('Bearer', ([string]$BearerValue))
        }
        try { $response = $Client.SendAsync($request).GetAwaiter().GetResult() }
        catch { return [pscustomobject]@{ ok=$false; code='transport_error'; retryable=$true; status=0; text='' } }
        try {
            $status = [int]$response.StatusCode
            $disposition = Get-SeaiaResponseDisposition $status
            $text = ''
            if ($disposition.ok) {
                $bytes = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
                $text = ConvertTo-SeaiaBoundedResponseText $bytes $MaximumResponseBytes
            }
            return [pscustomobject]@{ ok=$disposition.ok; code=$disposition.code; retryable=$disposition.retryable; status=$status; text=$text }
        }
        finally { $response.Dispose() }
    }
    finally { $request.Dispose() }
}

function Read-SeaiaHeartbeatResponse {
    param([Parameter(Mandatory = $true)][string]$Text)
    try { $response = ConvertFrom-Json -InputObject $Text } catch { throw 'heartbeat_response_invalid' }
    foreach ($required in @('api_version','ok','server_time')) {
        if ($null -eq $response.PSObject.Properties[$required]) { throw 'heartbeat_response_invalid' }
    }
    if ($response.ok -isnot [bool] -or
        -not $response.ok -or $response.api_version -isnot [int] -or $response.api_version -ne 1 -or
        $response.server_time -isnot [string]) { throw 'heartbeat_response_invalid' }
    if (-not [regex]::IsMatch($response.server_time, '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$')) { throw 'heartbeat_response_invalid' }
    $parsed = [datetimeoffset]::MinValue
    if (-not [datetimeoffset]::TryParse($response.server_time, [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::RoundtripKind, [ref]$parsed)) { throw 'heartbeat_response_invalid' }
    return [pscustomobject]@{ ok=$true; server_time=$response.server_time; api_version=1 }
}

function Read-SeaiaBatchResponse {
    param([Parameter(Mandatory = $true)][string]$Text,
          [Parameter(Mandatory = $true)][string]$ExpectedBatchId,
          [Parameter(Mandatory = $true)][string]$VerifiedBodyText)
    try { $response = ConvertFrom-Json -InputObject $Text } catch { throw 'batch_response_invalid' }
    if ($null -eq $response.PSObject.Properties['ack'] -or $null -eq $response.PSObject.Properties['detection'] -or
        [string]$response.detection -notin @('pending','completed','failed')) {
        throw 'batch_response_invalid'
    }
    $ackText = ConvertTo-SeaiaStateJson $response.ack
    $validated = Read-SeaiaStrictAck -Text $ackText -ExpectedBatchId $ExpectedBatchId -VerifiedBodyText $VerifiedBodyText
    return [pscustomobject]@{ Ack=$validated.Ack; AckText=$ackText; Detection=[string]$response.detection }
}
