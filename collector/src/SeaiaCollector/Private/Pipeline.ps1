# Pipeline.ps1 - production wiring for the read/convert/queue/send/ack state machine.

$script:SeaiaCollectorVersion = '1.0.0'

function Get-SeaiaEventIds {
    param([Parameter(Mandatory = $true)][string]$Channel)
    switch -CaseSensitive ($Channel) {
        'Microsoft-Windows-Sysmon/Operational' { return @(1,3,4,8,10,11,12,13,14,16,22,23,25,26) }
        'Microsoft-Windows-PowerShell/Operational' { return @(4104) }
        'Security' { return @(1102,4624,4625,4648,4688) }
        default { throw 'pipeline_channel_invalid' }
    }
}

function Get-SeaiaSourcePage {
    param([Parameter(Mandatory = $true)][string]$Channel,
          [Parameter(Mandatory = $true)][long]$AfterRecordId,
          [Parameter(Mandatory = $true)][int]$MaximumRecords,
          [Parameter(Mandatory = $true)][long]$MaximumBytes)
    $clauses = @(Get-SeaiaEventIds $Channel | ForEach-Object { 'EventID=' + $_ }) -join ' or '
    $xpath = '*[System[((' + $clauses + ') and EventRecordID > ' + $AfterRecordId + ')]]'
    try {
        $records = @(Get-WinEvent -LogName $Channel -FilterXPath $xpath -Oldest -MaxEvents $MaximumRecords -ErrorAction Stop)
    }
    catch {
        # Get-WinEvent reports an ordinary empty filtered result as an error.
        # Once a channel is caught up, that is the normal steady state rather
        # than a read failure.  Preserve every other error for the scheduler to
        # classify as access_denied/read_error.
        if ([string]$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*') { return }
        throw
    }
    $page = New-Object System.Collections.Generic.List[object]
    $bytes = [long]0
    foreach ($record in $records) {
        $xml = [string]($record.ToXml())
        $size = [System.Text.Encoding]::UTF8.GetByteCount($xml)
        if ($page.Count -gt 0 -and $bytes + $size -gt $MaximumBytes) { break }
        if ($size -gt $MaximumBytes) { throw 'source_record_too_large' }
        $page.Add([pscustomobject]@{ RecordId=[long]$record.RecordId; Xml=$xml })
        $bytes += $size
    }
    # Let PowerShell enumerate the records here.  Callers wrap this function in
    # @(...), which preserves the required zero/one/many result shape.  A unary
    # comma here creates a nested Object[]; the production pipeline then sees
    # the inner array as one record and cannot obtain a scalar RecordId.
    return $page.ToArray()
}

function Get-SeaiaNextBatchSequence {
    param([string]$CheckpointPath, [string]$QueuePath)
    $maximum = [long]((Read-SeaiaCheckpoint $CheckpointPath).seq)
    if ([System.IO.Directory]::Exists($QueuePath)) {
        foreach ($path in [System.IO.Directory]::GetFiles($QueuePath, '*.batch')) {
            $match = [regex]::Match([System.IO.Path]::GetFileName($path), '^([1-9][0-9]*)-')
            if ($match.Success -and [long]$match.Groups[1].Value -gt $maximum) { $maximum = [long]$match.Groups[1].Value }
        }
    }
    return $maximum + 1
}

function New-SeaiaBatchBody {
    param([long]$Sequence, [string]$BatchId, [object[]]$Events, [datetime]$NowUtc = [datetime]::UtcNow)
    $document = @{ schema_version=1; batch_id=$BatchId; batch_seq=$Sequence;
        collector_version=$script:SeaiaCollectorVersion;
        sent_ts=$NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ'); events=@($Events) }
    return ConvertTo-SeaiaStateJson $document
}

function Add-SeaiaSourcePageToQueue {
    param([Parameter(Mandatory = $true)]$Context,
          [Parameter(Mandatory = $true)][string]$Channel)
    $checkpoint = Get-SeaiaCheckpointPosition $Context.CheckpointPath $Channel
    $queued = Get-SeaiaQueuedRangeEnd $Context.QueuePath $Channel
    $cursor = [Math]::Max($checkpoint, $queued)
    $limit = [Math]::Min([int]$Context.Config.page_max_records, [int]$Context.Config.batch_max_events)
    $page = @(Get-SeaiaSourcePage -Channel $Channel -AfterRecordId $cursor -MaximumRecords $limit -MaximumBytes ([long]$Context.Config.page_max_bytes))
    if ($page.Count -eq 0) {
        return Get-SeaiaChannelCoverage -Channel $Channel -CheckpointRecordId $checkpoint -PolicyVerified (Test-SeaiaSourcePolicy $Channel)
    }

    $events = New-Object System.Collections.Generic.List[object]
    foreach ($record in $page) {
        $Context.Counters.events_read += 1
        $result = Convert-SeaiaEventRecord -Xml $record.Xml -IncludeScriptText:([bool]$Context.Config.collect_script_text)
        if ($result.Outcome -ceq 'event') { $events.Add($result.Event); continue }
        if ($result.Outcome -ceq 'rejected' -and $result.Stage -ceq 'field') {
            foreach ($rejection in @($result.Rejections)) {
                [void](Write-SeaiaLocalRejection -LedgerPath $Context.LedgerPath -CounterPath $Context.CounterPath `
                    -Channel $Channel -SourceRecordId $record.RecordId -Field ([string]$rejection.Field) `
                    -OriginalChars ([long]$rejection.OriginalChars) -OriginalBytes ([long]$rejection.OriginalBytes) `
                    -ValueSha256 ([string]$rejection.ValueSha256) -Timestamp ([datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ')))
                $Context.Counters.dead_lettered += 1
            }
        }
    }
    $sequence = Get-SeaiaNextBatchSequence $Context.CheckpointPath $Context.QueuePath
    $batchId = 'batch-' + [guid]::NewGuid().ToString('N')
    $body = New-SeaiaBatchBody -Sequence $sequence -BatchId $batchId -Events $events.ToArray()
    $bodyBytes = (New-Object System.Text.UTF8Encoding($false, $true)).GetBytes($body)
    if ($bodyBytes.Length -gt [long]$Context.Config.batch_max_bytes) { throw 'batch_too_large' }
    $ranges = @(@{ channel=$Channel; first=[long]$page[0].RecordId; last=[long]$page[-1].RecordId })
    [void](Write-SeaiaQueueFile -QueuePath $Context.QueuePath -TemporaryPath $Context.TemporaryPath `
        -BatchSequence $sequence -BatchId $batchId -BodyBytes $bodyBytes -Ranges $ranges `
        -Created ([datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ')))
    return Get-SeaiaChannelCoverage -Channel $Channel -CheckpointRecordId $checkpoint -PolicyVerified (Test-SeaiaSourcePolicy $Channel)
}

function Send-SeaiaQueuedBatches {
    param([Parameter(Mandatory = $true)]$Context)
    [void](Move-SeaiaExpiredQueueFiles -QueuePath $Context.QueuePath -QuarantinePath $Context.QuarantinePath `
        -CounterPath $Context.QuarantineCounterPath)
    foreach ($path in @([System.IO.Directory]::GetFiles($Context.QueuePath, '*.batch') | Sort-Object)) {
        $queued = Test-SeaiaQueueFileOrQuarantine -Path $path -QuarantinePath $Context.QuarantinePath -CounterPath $Context.QuarantineCounterPath
        if ($null -ne $queued.PSObject.Properties['Error']) { continue }
        $bodyText = (New-Object System.Text.UTF8Encoding($false, $true)).GetString($queued.BodyBytes)
        $ackPath = [System.IO.Path]::Combine($Context.AckPath, ($queued.BatchId + '.ack'))
        if (-not [System.IO.File]::Exists($ackPath)) {
            $response = Invoke-SeaiaRequest -Client $Context.Client -Uri (Get-SeaiaApiUri $Context.Config.validated_server_uri 'batches') `
                -BodyBytes $queued.BodyBytes -BearerValue $Context.Token
            if (-not $response.ok) {
                $Context.Counters.send_failures += 1
                if ($response.code -ceq 'authentication_failed') { $Context.Counters.auth_failures += 1 }
                if (-not $response.retryable) { throw [string]$response.code }
                break
            }
            $parsed = Read-SeaiaBatchResponse -Text $response.text -ExpectedBatchId $queued.BatchId -VerifiedBodyText $bodyText
            Save-SeaiaValidatedAck -Path $ackPath -Text $parsed.AckText -ExpectedBatchId $queued.BatchId -VerifiedBodyText $bodyText
        }
        [void](Complete-SeaiaAcknowledgedBatch -AckPath $ackPath -QueuePath $queued.Path `
            -CheckpointPath $Context.CheckpointPath -LedgerPath $Context.LedgerPath -ExpectedBatchId $queued.BatchId `
            -BatchSequence $queued.BatchSequence -VerifiedRanges $queued.Ranges -VerifiedBodyText $bodyText)
        $body = ConvertFrom-Json $bodyText
        $Context.Counters.batches_sent += 1
        $Context.Counters.events_sent += @($body.events).Count
    }
}

function Send-SeaiaHeartbeat {
    param([Parameter(Mandatory = $true)]$Context, [object[]]$Coverage)
    $Context.Counters.oversized_values_rejected = Read-SeaiaOversizeCounter $Context.CounterPath
    $counter = Read-SeaiaQuarantineCounter $Context.QuarantineCounterPath
    $Context.Counters.quarantined_files = $counter.Quarantined
    $document = New-SeaiaHeartbeatDocument -CollectorVersion $script:SeaiaCollectorVersion `
        -Queue (Get-SeaiaQueueHealth $Context.QueuePath) -Sources @($Coverage) -Counters $Context.Counters
    $bytes = (New-Object System.Text.UTF8Encoding($false, $true)).GetBytes((ConvertTo-SeaiaStateJson $document))
    $response = Invoke-SeaiaRequest -Client $Context.Client -Uri (Get-SeaiaApiUri $Context.Config.validated_server_uri 'heartbeat') `
        -BodyBytes $bytes -BearerValue $Context.Token
    if (-not $response.ok) { $Context.Counters.send_failures += 1; return }
    [void](Read-SeaiaHeartbeatResponse $response.text)
}
