# Ack.ps1 - strict durable acknowledgment journal and recovery step (PM1 Task 21).

function Get-SeaiaExactKeys {
    param($Object)
    return @($Object.PSObject.Properties.Name | Sort-Object) -join ','
}

function Read-SeaiaStrictAck {
    param([Parameter(Mandatory = $true)][string]$Text,
          [Parameter(Mandatory = $true)][string]$ExpectedBatchId,
          [Parameter(Mandatory = $true)][string]$VerifiedBodyText)
    try { $ack = ConvertFrom-Json -InputObject $Text; $body = ConvertFrom-Json -InputObject $VerifiedBodyText } catch { throw 'ack_invalid' }
    if ((Get-SeaiaExactKeys $ack) -cne 'accepted,batch_id,conflicting,duplicate,event_count,received_ts,rejected,results,v') { throw 'ack_invalid' }
    if ($ack.v -isnot [int] -or $ack.v -ne 1 -or [string]$ack.batch_id -cne $ExpectedBatchId) { throw 'ack_invalid' }
    $events = @($body.events)
    foreach ($name in @('event_count', 'accepted', 'duplicate', 'conflicting', 'rejected')) {
        $value = $ack.$name
        if (($value -isnot [int] -and $value -isnot [long]) -or [long]$value -lt 0) { throw 'ack_invalid' }
    }
    if ([long]$ack.event_count -ne $events.Count -or
        ([long]$ack.accepted + [long]$ack.duplicate + [long]$ack.conflicting + [long]$ack.rejected) -ne $events.Count) { throw 'ack_invalid' }
    $results = @($ack.results)
    if ($events.Count -eq 0 -and (([long]$ack.accepted + [long]$ack.duplicate + [long]$ack.conflicting + [long]$ack.rejected) -ne 0 -or $results.Count -ne 0)) {
        throw 'ack_zero_event_invalid'
    }
    $seen = @{}
    $counts = @{ duplicate = 0; conflict = 0; rejected = 0 }
    $previous = -1
    $closedCodes = @('unknown_field', 'invalid_type', 'missing_field', 'value_out_of_range', 'field_too_long',
        'event_too_large', 'invalid_timestamp', 'ts_future', 'ts_stale', 'invalid_guid', 'invalid_ip',
        'invalid_hash', 'invalid_enum', 'invalid_text', 'host_mismatch', 'channel_not_allowed',
        'server_owned_field', 'event_conflict')
    foreach ($result in $results) {
        $keys = Get-SeaiaExactKeys $result
        if ($keys -cne 'i,o' -and $keys -cne 'c,i,o,sha') { throw 'ack_invalid' }
        if ($result.i -isnot [int] -or [int]$result.i -lt 0 -or [int]$result.i -ge $events.Count -or
            [int]$result.i -le $previous -or $seen.ContainsKey([int]$result.i)) { throw 'ack_invalid' }
        $seen[[int]$result.i] = $true
        $previous = [int]$result.i
        if ([string]$result.o -notin @('duplicate', 'conflict', 'rejected')) { throw 'ack_invalid' }
        $counts[[string]$result.o] += 1
        if ([string]$result.o -ceq 'duplicate') {
            if ($keys -cne 'i,o') { throw 'ack_invalid' }
        }
        elseif ($keys -cne 'c,i,o,sha' -or [string]$result.c -notin $closedCodes -or
            -not [regex]::IsMatch([string]$result.sha, '^[0-9a-f]{16}$')) { throw 'ack_invalid' }
        if ([string]$result.o -ceq 'conflict' -and [string]$result.c -cne 'event_conflict') { throw 'ack_invalid' }
        if ([string]$result.o -ceq 'rejected' -and [string]$result.c -ceq 'event_conflict') { throw 'ack_invalid' }
    }
    if ($counts.duplicate -ne [long]$ack.duplicate -or $counts.conflict -ne [long]$ack.conflicting -or
        $counts.rejected -ne [long]$ack.rejected -or $results.Count -ne ($counts.duplicate + $counts.conflict + $counts.rejected)) { throw 'ack_invalid' }
    return [pscustomobject]@{ Ack = $ack; Body = $body }
}

function Save-SeaiaValidatedAck {
    param([Parameter(Mandatory = $true)][string]$Path,
          [Parameter(Mandatory = $true)][string]$Text,
          [Parameter(Mandatory = $true)][string]$ExpectedBatchId,
          [Parameter(Mandatory = $true)][string]$VerifiedBodyText)
    [void](Read-SeaiaStrictAck -Text $Text -ExpectedBatchId $ExpectedBatchId -VerifiedBodyText $VerifiedBodyText)
    Write-SeaiaAtomicUtf8File -Path $Path -Text $Text
}

function Complete-SeaiaAcknowledgedBatch {
    param([Parameter(Mandatory = $true)][string]$AckPath,
          [Parameter(Mandatory = $true)][string]$QueuePath,
          [Parameter(Mandatory = $true)][string]$CheckpointPath,
          [Parameter(Mandatory = $true)][string]$LedgerPath,
          [Parameter(Mandatory = $true)][string]$ExpectedBatchId,
          [Parameter(Mandatory = $true)][long]$BatchSequence,
          [Parameter(Mandatory = $true)][object[]]$VerifiedRanges,
          [Parameter(Mandatory = $true)][string]$VerifiedBodyText)
    if (-not [System.IO.File]::Exists($AckPath) -or -not [System.IO.File]::Exists($QueuePath)) { return $false }
    $ackText = [System.IO.File]::ReadAllText($AckPath, (New-Object System.Text.UTF8Encoding($false, $true)))
    $validated = Read-SeaiaStrictAck -Text $ackText -ExpectedBatchId $ExpectedBatchId -VerifiedBodyText $VerifiedBodyText
    $events = @($validated.Body.events)
    foreach ($result in @($validated.Ack.results)) {
        $event = $events[[int]$result.i]
        if ($null -eq $event -or -not (Test-SeaiaChannelName ([string]$event.channel)) -or
            ($event.source_record_id -isnot [int] -and $event.source_record_id -isnot [long])) { throw 'ack_event_identity_invalid' }
        $eventJson = ConvertTo-SeaiaStateJson $event
        $match = [regex]::Match((Get-SeaiaSha256Hex $eventJson), '^[0-9a-f]{16}')
        $code = ''
        if ($null -ne $result.PSObject.Properties['c']) { $code = [string]$result.c }
        [void](Write-SeaiaServerOutcome -LedgerPath $LedgerPath -BatchId $ExpectedBatchId -Index ([int]$result.i) `
            -Outcome ([string]$result.o) -Code $code -ContentSha16 $match.Value -Channel ([string]$event.channel) `
            -SourceRecordId ([long]$event.source_record_id) -Timestamp ([string]$validated.Ack.received_ts))
    }
    [void](Update-SeaiaCheckpointFromVerifiedRanges -Path $CheckpointPath -VerifiedRanges $VerifiedRanges -BatchSequence $BatchSequence)
    if ([System.IO.File]::Exists($QueuePath)) { [System.IO.File]::Delete($QueuePath) }
    if ([System.IO.File]::Exists($AckPath)) { [System.IO.File]::Delete($AckPath) }
    return $true
}
