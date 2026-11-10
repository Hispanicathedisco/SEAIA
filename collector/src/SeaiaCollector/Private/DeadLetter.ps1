# DeadLetter.ps1 - durable, bounded, idempotent evidence-free failure ledger (PM1 Task 21).

$script:SeaiaLedgerLimit = 1MB
$script:SeaiaLedgerBackups = 5

function Get-SeaiaLedgerPaths {
    param([string]$Path)
    $paths = New-Object System.Collections.Generic.List[string]
    $paths.Add($Path)
    for ($number = 1; $number -le $script:SeaiaLedgerBackups; $number += 1) { $paths.Add($Path + '.' + $number) }
    return $paths.ToArray()
}

function Test-SeaiaLedgerIdentity {
    param([string]$Path, [string]$Kind, [string]$Identity)
    foreach ($candidate in (Get-SeaiaLedgerPaths $Path)) {
        if (-not [System.IO.File]::Exists($candidate)) { continue }
        foreach ($line in [System.IO.File]::ReadLines($candidate)) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            try { $item = ConvertFrom-Json -InputObject $line } catch { throw 'deadletter_corrupt' }
            if ([string]$item.kind -ceq $Kind -and [string]$item.identity -ceq $Identity) { return $true }
        }
    }
    return $false
}

function Invoke-SeaiaLedgerRotation {
    param([string]$Path, [long]$IncomingBytes)
    if (-not [System.IO.File]::Exists($Path)) { return }
    if (([System.IO.FileInfo]$Path).Length + $IncomingBytes -le $script:SeaiaLedgerLimit) { return }
    for ($number = $script:SeaiaLedgerBackups; $number -ge 1; $number -= 1) {
        $destination = $Path + '.' + $number
        $source = if ($number -eq 1) { $Path } else { $Path + '.' + ($number - 1) }
        if ([System.IO.File]::Exists($destination)) { [System.IO.File]::Delete($destination) }
        if ([System.IO.File]::Exists($source)) { [System.IO.File]::Move($source, $destination) }
    }
    $directory = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($Path))
    $prefix = [System.IO.Path]::GetFileName($Path) + '.'
    foreach ($candidate in [System.IO.Directory]::GetFiles($directory, ($prefix + '*'))) {
        $suffix = [System.IO.Path]::GetFileName($candidate).Replace($prefix, '')
        $numberValue = 0
        if ([int]::TryParse($suffix, [ref]$numberValue) -and $numberValue -gt $script:SeaiaLedgerBackups) {
            [System.IO.File]::Delete($candidate)
        }
    }
}

function Add-SeaiaLedgerRecord {
    param([Parameter(Mandatory = $true)][string]$Path,
          [Parameter(Mandatory = $true)][hashtable]$Record)
    if (Test-SeaiaLedgerIdentity -Path $Path -Kind ([string]$Record.kind) -Identity ([string]$Record.identity)) { return $false }
    $line = (ConvertTo-SeaiaStateJson $Record) + "`n"
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($line)
    $directory = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($Path))
    if (-not [System.IO.Directory]::Exists($directory)) { [void][System.IO.Directory]::CreateDirectory($directory) }
    Invoke-SeaiaLedgerRotation -Path $Path -IncomingBytes $bytes.Length
    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::Read, 4096, [System.IO.FileOptions]::WriteThrough)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    return $true
}

function Read-SeaiaOversizeCounter {
    param([string]$Path)
    if (-not [System.IO.File]::Exists($Path)) { return [long]0 }
    try { $document = ConvertFrom-Json ([System.IO.File]::ReadAllText($Path)) } catch { throw 'counter_corrupt' }
    $content = @{ oversized_values_rejected = [long]$document.oversized_values_rejected; v = 1 }
    if ($document.v -ne 1 -or [long]$document.oversized_values_rejected -lt 0 -or
        [string]$document.content_sha256 -cne (Get-SeaiaSha256Hex (ConvertTo-SeaiaStateJson $content))) { throw 'counter_corrupt' }
    return [long]$document.oversized_values_rejected
}

function Add-SeaiaOversizeCounter {
    param([string]$Path)
    $value = (Read-SeaiaOversizeCounter -Path $Path) + 1
    $content = @{ oversized_values_rejected = [long]$value; v = 1 }
    $document = @{ content_sha256 = (Get-SeaiaSha256Hex (ConvertTo-SeaiaStateJson $content)); oversized_values_rejected = [long]$value; v = 1 }
    Write-SeaiaAtomicUtf8File -Path $Path -Text (ConvertTo-SeaiaStateJson $document)
    return $value
}

function Write-SeaiaLocalRejection {
    param([Parameter(Mandatory = $true)][string]$LedgerPath,
          [Parameter(Mandatory = $true)][string]$CounterPath,
          [Parameter(Mandatory = $true)][string]$Channel,
          [Parameter(Mandatory = $true)][long]$SourceRecordId,
          [Parameter(Mandatory = $true)][string]$Field,
          [Parameter(Mandatory = $true)][long]$OriginalChars,
          [Parameter(Mandatory = $true)][long]$OriginalBytes,
          [Parameter(Mandatory = $true)][string]$ValueSha256,
          [Parameter(Mandatory = $true)][string]$Timestamp)
    if (-not (Test-SeaiaChannelName $Channel) -or $SourceRecordId -lt 0 -or $OriginalChars -lt 0 -or $OriginalBytes -lt 0 -or
        -not [regex]::IsMatch($Field, '^[a-z][a-z0-9_]{0,63}$') -or -not [regex]::IsMatch($ValueSha256, '^[0-9a-f]{64}$')) {
        throw 'local_rejection_invalid'
    }
    $identity = $Channel + '|' + $SourceRecordId + '|' + $Field
    $record = @{ channel = $Channel; code = 'source_value_too_large'; field = $Field; identity = $identity;
        kind = 'local_rejection'; original_bytes = $OriginalBytes; original_chars = $OriginalChars;
        source_record_id = $SourceRecordId; ts = $Timestamp; value_sha256 = $ValueSha256 }
    $added = Add-SeaiaLedgerRecord -Path $LedgerPath -Record $record
    if ($added) { [void](Add-SeaiaOversizeCounter -Path $CounterPath) }
    return $added
}

function Write-SeaiaServerOutcome {
    param([Parameter(Mandatory = $true)][string]$LedgerPath,
          [Parameter(Mandatory = $true)][string]$BatchId,
          [Parameter(Mandatory = $true)][int]$Index,
          [Parameter(Mandatory = $true)][string]$Outcome,
          [AllowEmptyString()][string]$Code,
          [AllowEmptyString()][string]$ContentSha16,
          [Parameter(Mandatory = $true)][string]$Channel,
          [Parameter(Mandatory = $true)][long]$SourceRecordId,
          [Parameter(Mandatory = $true)][string]$Timestamp)
    $closedCodes = @('', 'unknown_field', 'invalid_type', 'missing_field', 'value_out_of_range', 'field_too_long',
        'event_too_large', 'invalid_timestamp', 'ts_future', 'ts_stale', 'invalid_guid', 'invalid_ip',
        'invalid_hash', 'invalid_enum', 'invalid_text', 'host_mismatch', 'channel_not_allowed',
        'server_owned_field', 'event_conflict')
    if (-not [regex]::IsMatch($BatchId, '^[a-z0-9][a-z0-9-]{15,63}$') -or $Index -lt 0 -or
        $Outcome -notin @('duplicate', 'conflict', 'rejected') -or -not [regex]::IsMatch($ContentSha16, '^[0-9a-f]{16}$') -or
        $Code -notin $closedCodes -or -not (Test-SeaiaChannelName $Channel) -or $SourceRecordId -lt 0) { throw 'server_outcome_invalid' }
    if (($Outcome -ceq 'duplicate' -and $Code -cne '') -or ($Outcome -ceq 'conflict' -and $Code -cne 'event_conflict') -or
        ($Outcome -ceq 'rejected' -and ($Code -ceq '' -or $Code -ceq 'event_conflict'))) { throw 'server_outcome_invalid' }
    $record = @{ batch_id = $BatchId; channel = $Channel; code = $Code; content_sha16 = $ContentSha16;
        identity = ($BatchId + '|' + $Index); index = $Index; kind = 'server_outcome'; outcome = $Outcome;
        source_record_id = $SourceRecordId; ts = $Timestamp }
    return Add-SeaiaLedgerRecord -Path $LedgerPath -Record $record
}
