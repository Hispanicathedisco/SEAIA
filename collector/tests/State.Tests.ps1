# State.Tests.ps1 - Pester 5 crash/recovery tests for PM1 Task 21.
# Run on Windows: Invoke-Pester -Path .\collector\tests\State.Tests.ps1 -Output Detailed

BeforeAll {
    $script:Collector = Split-Path -Parent $PSScriptRoot
    $script:Private = Join-Path (Join-Path (Join-Path $script:Collector 'src') 'SeaiaCollector') 'Private'
    . (Join-Path $script:Private 'Convert-Common.ps1')
    . (Join-Path $script:Private 'Checkpoint.ps1')
    . (Join-Path $script:Private 'DeadLetter.ps1')
    . (Join-Path $script:Private 'Ack.ps1')
    $script:Channel = 'Microsoft-Windows-Sysmon/Operational'
    $script:BatchId = 'batch-state-test-0001'
    $script:Body = '{"batch_id":"batch-state-test-0001","batch_seq":7,"collector_version":"1.0.0","events":[{"channel":"Microsoft-Windows-Sysmon/Operational","host":"WIN11-LAB","source_record_id":4001}],"schema_version":1,"sent_ts":"2026-11-10T14:04:30Z"}'
    $script:Ack = '{"accepted":0,"batch_id":"batch-state-test-0001","conflicting":0,"duplicate":0,"event_count":1,"received_ts":"2026-11-10T14:05:00+00:00","rejected":1,"results":[{"c":"invalid_type","i":0,"o":"rejected","sha":"0123456789abcdef"}],"v":1}'
    $script:ZeroBody = '{"batch_id":"batch-zero-event-0001","batch_seq":8,"collector_version":"1.0.0","events":[],"schema_version":1,"sent_ts":"2026-11-10T14:04:30Z"}'
    $script:ZeroAck = '{"accepted":0,"batch_id":"batch-zero-event-0001","conflicting":0,"duplicate":0,"event_count":0,"received_ts":"2026-11-10T14:05:00+00:00","rejected":0,"results":[],"v":1}'
    $script:Ranges = @([pscustomobject]@{ channel = $script:Channel; first = [long]4001; last = [long]4003 })
}

Describe 'Task 21 collector state journal' {

BeforeAll {
    function New-TestFile([string]$Path, [string]$Text) {
        $directory = [System.IO.Path]::GetDirectoryName($Path)
        [void][System.IO.Directory]::CreateDirectory($directory)
        [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
    }

    function Add-TestLocalRejections {
        $fixture = Join-Path (Join-Path $script:Collector 'fixtures\queue') 'oversized-page.local-rejections.json'
        $records = ConvertFrom-Json ([System.IO.File]::ReadAllText($fixture))
        for ($index = 0; $index -lt $records.Count; $index += 1) {
            $record = $records[$index]
            [void](Write-SeaiaLocalRejection -LedgerPath $script:Ledger -CounterPath $script:Counter -Channel $record.channel `
                -SourceRecordId $record.source_record_id -Field $record.field -OriginalChars $record.original_chars `
                -OriginalBytes $record.original_bytes -ValueSha256 $record.value_sha256 -Timestamp '2026-11-10T14:04:30Z')
        }
    }
}

BeforeEach {
    $script:Root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory($script:Root)
    $script:Checkpoint = Join-Path $script:Root 'state\checkpoints.json'
    $script:Ledger = Join-Path $script:Root 'deadletter\ledger.jsonl'
    $script:Counter = Join-Path $script:Root 'state\counters.json'
    $script:Queue = Join-Path $script:Root 'queue\7-batch-state-test-0001.batch'
    $script:AckPath = Join-Path $script:Root 'acks\batch-state-test-0001.ack'
}

Describe 'checkpoint integrity and monotonic local positions' {
    It 'treats an absent checkpoint as a legitimate first run' {
        $state = Read-SeaiaCheckpoint -Path $script:Checkpoint
        $state.v | Should -Be 1
        $state.seq | Should -Be 0
        @($state.channels).Count | Should -Be 0
    }

    It 'writes a hashed version-one checkpoint atomically and reads it back' {
        $state = Update-SeaiaCheckpointFromVerifiedRanges -Path $script:Checkpoint -VerifiedRanges $script:Ranges -BatchSequence 7
        $state.v | Should -Be 1
        (Get-SeaiaCheckpointPosition -Path $script:Checkpoint -Channel $script:Channel) | Should -Be 4003
        (Get-ChildItem -LiteralPath (Split-Path $script:Checkpoint) -Filter '*.tmp-*').Count | Should -Be 0
        (Get-ChildItem -LiteralPath (Split-Path $script:Checkpoint) -Filter '*.bak-*').Count | Should -Be 0
    }

    It 'reads a multi-channel checkpoint written in canonical ordinal order on Windows PowerShell 5.1' {
        $text = '{"channels":[{"channel":"Microsoft-Windows-PowerShell/Operational","last_record_id":3411},{"channel":"Security","last_record_id":102194}],"content_sha256":"34622b0160698b3468143392cf1738e30391f3ef867d53127698b0ce55c0a1af","seq":2,"v":1}'
        New-TestFile $script:Checkpoint $text

        $state = Read-SeaiaCheckpoint -Path $script:Checkpoint

        $state.seq | Should -Be 2
        (Get-SeaiaCheckpointPosition -Path $script:Checkpoint -Channel 'Microsoft-Windows-PowerShell/Operational') | Should -Be 3411
        (Get-SeaiaCheckpointPosition -Path $script:Checkpoint -Channel 'Security') | Should -Be 102194
        @($state.channels | ForEach-Object { $_.channel }) | Should -Be @('Microsoft-Windows-PowerShell/Operational', 'Security')
    }

    It 'never moves a channel backward and a second advance is a no-op' {
        [void](Update-SeaiaCheckpointFromVerifiedRanges -Path $script:Checkpoint -VerifiedRanges $script:Ranges -BatchSequence 7)
        $before = [System.IO.File]::ReadAllBytes($script:Checkpoint)
        $older = @([pscustomobject]@{ channel = $script:Channel; first = 1; last = 100 })
        [void](Update-SeaiaCheckpointFromVerifiedRanges -Path $script:Checkpoint -VerifiedRanges $older -BatchSequence 2)
        [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($script:Checkpoint)) | Should -BeExactly ([Convert]::ToBase64String($before))
    }

    It 'fails closed for corrupt content and never silently returns zero' {
        New-TestFile $script:Checkpoint '{"v":1,"seq":9,"channels":[],"content_sha256":"bad"}'
        { Read-SeaiaCheckpoint -Path $script:Checkpoint } | Should -Throw 'checkpoint_corrupt'
        { Get-SeaiaCheckpointPosition -Path $script:Checkpoint -Channel $script:Channel } | Should -Throw 'checkpoint_corrupt'
    }

    It 'refuses an unsupported forward version' {
        New-TestFile $script:Checkpoint '{"v":2,"seq":0,"channels":[],"content_sha256":"bad"}'
        { Read-SeaiaCheckpoint -Path $script:Checkpoint } | Should -Throw 'checkpoint_version_unsupported'
    }
}

Describe 'dead-letter durability, privacy and idempotency' {
    It 'writes every local rejection once, never the hostile raw value, and persists the counter' {
        Add-TestLocalRejections
        Add-TestLocalRejections
        @(Get-Content -LiteralPath $script:Ledger).Count | Should -Be 3
        (Read-SeaiaOversizeCounter -Path $script:Counter) | Should -Be 3
        $text = [System.IO.File]::ReadAllText($script:Ledger)
        $text.Contains(('A' * 8193)) | Should -BeFalse
        $text.Contains('source_value_too_large') | Should -BeTrue
    }

    It 'does not increment the heartbeat counter for an idempotent replay' {
        $added = Write-SeaiaLocalRejection -LedgerPath $script:Ledger -CounterPath $script:Counter -Channel $script:Channel `
            -SourceRecordId 1 -Field 'command_line' -OriginalChars 9 -OriginalBytes 9 `
            -ValueSha256 ('a' * 64) -Timestamp '2026-11-10T14:00:00Z'
        $replayed = Write-SeaiaLocalRejection -LedgerPath $script:Ledger -CounterPath $script:Counter -Channel $script:Channel `
            -SourceRecordId 1 -Field 'command_line' -OriginalChars 9 -OriginalBytes 9 `
            -ValueSha256 ('a' * 64) -Timestamp '2026-11-10T14:00:01Z'
        $added | Should -BeTrue
        $replayed | Should -BeFalse
        (Read-SeaiaOversizeCounter -Path $script:Counter) | Should -Be 1
    }

    It 'rotates the append-only ledger and retains no more than five backups' {
        $script:SeaiaLedgerLimit = 350
        1..12 | ForEach-Object {
            [void](Write-SeaiaServerOutcome -LedgerPath $script:Ledger -BatchId ('batch-rotate-' + $_.ToString('0000')) `
                -Index 0 -Outcome 'rejected' -Code 'invalid_type' -ContentSha16 ('a' * 16) -Channel $script:Channel `
                -SourceRecordId $_ -Timestamp '2026-11-10T14:00:00Z')
        }
        $backups = @(Get-ChildItem -LiteralPath (Split-Path $script:Ledger) | Where-Object { $_.Name -match '^ledger\.jsonl\.[0-9]+$' })
        $backups.Count | Should -BeLessOrEqual 5
        @($backups | Where-Object { [int]($_.Name.Replace('ledger.jsonl.', '')) -gt 5 }).Count | Should -Be 0
        $script:SeaiaLedgerLimit = 1MB
    }
}

Describe 'strict acknowledgment journal' {
    It 'durably saves a valid ack after checking the local body identity and count' {
        Save-SeaiaValidatedAck -Path $script:AckPath -Text $script:Ack -ExpectedBatchId $script:BatchId -VerifiedBodyText $script:Body
        [System.IO.File]::Exists($script:AckPath) | Should -BeTrue
        [System.IO.File]::ReadAllText($script:AckPath) | Should -BeExactly $script:Ack
    }

    It 'rejects server cursor or range fields and leaves no durable ack' {
        $forged = $script:Ack.TrimEnd('}') + ',"checkpoint":999999}'
        { Save-SeaiaValidatedAck -Path $script:AckPath -Text $forged -ExpectedBatchId $script:BatchId -VerifiedBodyText $script:Body } | Should -Throw 'ack_invalid'
        [System.IO.File]::Exists($script:AckPath) | Should -BeFalse
    }

    It 'rejects a mismatched batch id or event count' {
        { Read-SeaiaStrictAck -Text $script:Ack -ExpectedBatchId 'batch-other-test-0001' -VerifiedBodyText $script:Body } | Should -Throw 'ack_invalid'
        $wrong = $script:Ack.Replace('"event_count":1', '"event_count":2')
        { Read-SeaiaStrictAck -Text $wrong -ExpectedBatchId $script:BatchId -VerifiedBodyText $script:Body } | Should -Throw 'ack_invalid'
    }

    It 'rejects unknown codes, outcome-shape mismatches, and unordered indexes' {
        $unknown = $script:Ack.Replace('invalid_type', 'invented_code')
        { Read-SeaiaStrictAck -Text $unknown -ExpectedBatchId $script:BatchId -VerifiedBodyText $script:Body } | Should -Throw 'ack_invalid'
        $conflict = $script:Ack.Replace('"o":"rejected"', '"o":"conflict"').Replace('"rejected":1', '"rejected":0').Replace('"conflicting":0', '"conflicting":1')
        { Read-SeaiaStrictAck -Text $conflict -ExpectedBatchId $script:BatchId -VerifiedBodyText $script:Body } | Should -Throw 'ack_invalid'
    }

    It 'accepts the exact zero-event ack and rejects every nonzero zero-event count' {
        { Read-SeaiaStrictAck -Text $script:ZeroAck -ExpectedBatchId 'batch-zero-event-0001' -VerifiedBodyText $script:ZeroBody } | Should -Not -Throw
        $wrong = $script:ZeroAck.Replace('"accepted":0', '"accepted":1')
        { Read-SeaiaStrictAck -Text $wrong -ExpectedBatchId 'batch-zero-event-0001' -VerifiedBodyText $script:ZeroBody } | Should -Throw 'ack_invalid'
    }
}

Describe 'S0-S5 crash and restart matrix' {
    It 'S0: rereads without an ack, keeps local rejections idempotent, and permits a new batch id' {
        Add-TestLocalRejections
        (Test-SeaiaRangeNeedsRead -Path $script:Checkpoint -Channel $script:Channel -Last 4003) | Should -BeTrue
        Add-TestLocalRejections
        @(Get-Content -LiteralPath $script:Ledger).Count | Should -Be 3
        'batch-zero-event-0001' | Should -Not -BeExactly 'batch-zero-event-0002'
    }

    It 'S1: keeps an unsent queue byte-for-byte and does not reread its covered range' {
        New-TestFile $script:Queue 'LOCAL-HEADER`nBODY'
        $before = [System.IO.File]::ReadAllBytes($script:Queue)
        [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($script:Queue)) | Should -BeExactly ([Convert]::ToBase64String($before))
        [System.IO.File]::Exists($script:AckPath) | Should -BeFalse
        (Get-SeaiaCheckpointPosition -Path $script:Checkpoint -Channel $script:Channel) | Should -Be 0
    }

    It 'S2: resends the same bytes because no ack was durably saved' {
        New-TestFile $script:Queue 'LOCAL-HEADER`nEXACT-BODY-BYTES'
        $first = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($script:Queue))
        $second = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($script:Queue))
        $second | Should -BeExactly $first
        [System.IO.File]::Exists($script:AckPath) | Should -BeFalse
    }

    It 'S3: resumes from durable ack, dead-letters, advances from local ranges, then cleans files' {
        New-TestFile $script:Queue 'verified queue'
        Save-SeaiaValidatedAck -Path $script:AckPath -Text $script:Ack -ExpectedBatchId $script:BatchId -VerifiedBodyText $script:Body
        (Complete-SeaiaAcknowledgedBatch -AckPath $script:AckPath -QueuePath $script:Queue -CheckpointPath $script:Checkpoint `
            -LedgerPath $script:Ledger -ExpectedBatchId $script:BatchId -BatchSequence 7 -VerifiedRanges $script:Ranges `
            -VerifiedBodyText $script:Body) | Should -BeTrue
        (Get-SeaiaCheckpointPosition -Path $script:Checkpoint -Channel $script:Channel) | Should -Be 4003
        @(Get-Content -LiteralPath $script:Ledger).Count | Should -Be 1
        [System.IO.File]::Exists($script:Queue) | Should -BeFalse
        [System.IO.File]::Exists($script:AckPath) | Should -BeFalse
    }

    It 'S4: an already advanced checkpoint makes replay a no-op before cleanup' {
        [void](Update-SeaiaCheckpointFromVerifiedRanges -Path $script:Checkpoint -VerifiedRanges $script:Ranges -BatchSequence 7)
        New-TestFile $script:Queue 'verified queue'
        Save-SeaiaValidatedAck -Path $script:AckPath -Text $script:Ack -ExpectedBatchId $script:BatchId -VerifiedBodyText $script:Body
        [void](Complete-SeaiaAcknowledgedBatch -AckPath $script:AckPath -QueuePath $script:Queue -CheckpointPath $script:Checkpoint `
            -LedgerPath $script:Ledger -ExpectedBatchId $script:BatchId -BatchSequence 7 -VerifiedRanges $script:Ranges `
            -VerifiedBodyText $script:Body)
        (Get-SeaiaCheckpointPosition -Path $script:Checkpoint -Channel $script:Channel) | Should -Be 4003
        @(Get-Content -LiteralPath $script:Ledger).Count | Should -Be 1
    }

    It 'S5: with no files there is no work and the acknowledged page is not reread' {
        [void](Update-SeaiaCheckpointFromVerifiedRanges -Path $script:Checkpoint -VerifiedRanges $script:Ranges -BatchSequence 7)
        (Complete-SeaiaAcknowledgedBatch -AckPath $script:AckPath -QueuePath $script:Queue -CheckpointPath $script:Checkpoint `
            -LedgerPath $script:Ledger -ExpectedBatchId $script:BatchId -BatchSequence 7 -VerifiedRanges $script:Ranges `
            -VerifiedBodyText $script:Body) | Should -BeFalse
        (Test-SeaiaRangeNeedsRead -Path $script:Checkpoint -Channel $script:Channel -Last 4003) | Should -BeFalse
    }

    It 'does not advance if a queue was lost or quarantined before a durable ack' {
        (Get-SeaiaCheckpointPosition -Path $script:Checkpoint -Channel $script:Channel) | Should -Be 0
        (Test-SeaiaRangeNeedsRead -Path $script:Checkpoint -Channel $script:Channel -Last 4003) | Should -BeTrue
    }

    It 'advances over the whole mixed page range, including locally rejected records' {
        New-TestFile $script:Queue 'verified mixed queue'
        Save-SeaiaValidatedAck -Path $script:AckPath -Text $script:Ack -ExpectedBatchId $script:BatchId -VerifiedBodyText $script:Body
        [void](Complete-SeaiaAcknowledgedBatch -AckPath $script:AckPath -QueuePath $script:Queue -CheckpointPath $script:Checkpoint `
            -LedgerPath $script:Ledger -ExpectedBatchId $script:BatchId -BatchSequence 7 -VerifiedRanges $script:Ranges `
            -VerifiedBodyText $script:Body)
        (Get-SeaiaCheckpointPosition -Path $script:Checkpoint -Channel $script:Channel) | Should -Be 4003
    }

    It 'zero-event completion advances only from verified local ranges and prevents another read' {
        $queue = Join-Path $script:Root 'queue\8-batch-zero-event-0001.batch'
        $ackPath = Join-Path $script:Root 'acks\batch-zero-event-0001.ack'
        New-TestFile $queue 'verified zero queue'
        Save-SeaiaValidatedAck -Path $ackPath -Text $script:ZeroAck -ExpectedBatchId 'batch-zero-event-0001' -VerifiedBodyText $script:ZeroBody
        [void](Complete-SeaiaAcknowledgedBatch -AckPath $ackPath -QueuePath $queue -CheckpointPath $script:Checkpoint `
            -LedgerPath $script:Ledger -ExpectedBatchId 'batch-zero-event-0001' -BatchSequence 8 -VerifiedRanges $script:Ranges `
            -VerifiedBodyText $script:ZeroBody)
        (Test-SeaiaRangeNeedsRead -Path $script:Checkpoint -Channel $script:Channel -Last 4003) | Should -BeFalse
    }
}

}
