Describe 'Task 24B production collector pipeline' {
    BeforeAll {
        $script:Collector = Split-Path -Parent $PSScriptRoot
        $private = Join-Path $script:Collector 'src\SeaiaCollector\Private'
        foreach ($name in @('Convert-Common','Convert-EventXml','Convert-SysmonEvent','Convert-SecurityEvent','Convert-PowerShellEvent',
            'Convert-SeaiaRecord','Checkpoint','DeadLetter','Queue','Ack','Enroll','Tls','Send','Config','Coverage','Pipeline')) {
            . (Join-Path $private ($name + '.ps1'))
        }
        Initialize-SeaiaContract (Join-Path $script:Collector 'contract\event-contract-v1.json')
    }
    AfterAll { Clear-SeaiaContract }
    BeforeEach {
        $script:Temp = Join-Path ([IO.Path]::GetTempPath()) ('seaia-pipeline-' + [guid]::NewGuid().ToString('N'))
        foreach ($name in @('queue','tmp','acks','quarantine','state','deadletter')) {
            [void][IO.Directory]::CreateDirectory((Join-Path $script:Temp $name))
        }
        $script:Context = [pscustomobject]@{
            Config=[pscustomobject]@{ page_max_records=200; batch_max_events=200; page_max_bytes=8388608;
                batch_max_bytes=1048576; collect_script_text=$false }
            QueuePath=(Join-Path $script:Temp 'queue'); TemporaryPath=(Join-Path $script:Temp 'tmp');
            AckPath=(Join-Path $script:Temp 'acks'); QuarantinePath=(Join-Path $script:Temp 'quarantine');
            CheckpointPath=(Join-Path $script:Temp 'state\checkpoints.json');
            LedgerPath=(Join-Path $script:Temp 'deadletter\ledger.jsonl');
            CounterPath=(Join-Path $script:Temp 'state\oversized.json');
            QuarantineCounterPath=(Join-Path $script:Temp 'state\quarantine.json');
            Counters=@{ batches_sent=[long]0; events_sent=[long]0; events_read=[long]0; dead_lettered=[long]0;
                oversized_values_rejected=[long]0; quarantined_files=[long]0; send_failures=[long]0; auth_failures=[long]0;
                clock_skew_events=[long]0; restarts=[long]0 }
        }
    }
    AfterEach { if ([IO.Directory]::Exists($script:Temp)) { [IO.Directory]::Delete($script:Temp, $true) } }

    It 'uses only the fixed event-id allowlists' {
        Get-SeaiaEventIds 'Microsoft-Windows-PowerShell/Operational' | Should -Be @(4104)
        Get-SeaiaEventIds 'Security' | Should -Be @(1102,4624,4625,4648,4688)
        { Get-SeaiaEventIds 'Unknown' } | Should -Throw 'pipeline_channel_invalid'
    }

    It 'returns source records as a flat collection for range construction' {
        $first = [pscustomobject]@{ RecordId=101 }
        $first | Add-Member ScriptMethod ToXml { '<Event />' }
        $second = [pscustomobject]@{ RecordId=102 }
        $second | Add-Member ScriptMethod ToXml { '<Event />' }
        Mock Get-WinEvent { @($first, $second) }

        $page = @(Get-SeaiaSourcePage 'Security' 0 10 1048576)

        $page.Count | Should -Be 2
        @($page.RecordId) | Should -Be @(101, 102)
    }

    It 'treats no newer matching Windows events as an empty page' {
        Mock Get-WinEvent {
            $exception = New-Object System.Exception('no matching events')
            $record = [System.Management.Automation.ErrorRecord]::new(
                $exception,
                'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand',
                [System.Management.Automation.ErrorCategory]::ObjectNotFound,
                $null)
            throw $record
        }

        @(Get-SeaiaSourcePage 'Security' 102194 10 1048576).Count | Should -Be 0
    }

    It 'builds a strict zero-event envelope with a local sequence' {
        $text = New-SeaiaBatchBody 7 'batch-0123456789abcdef0123456789abcdef' @() ([datetime]'2026-11-10T12:00:00Z')
        $body = ConvertFrom-Json $text
        @($body.PSObject.Properties.Name | Sort-Object) | Should -Be @('batch_id','batch_seq','collector_version','events','schema_version','sent_ts')
        $body.batch_seq | Should -Be 7
        @($body.events).Count | Should -Be 0
    }

    It 'chooses a sequence above both checkpoint and queued local state' {
        [void](Write-SeaiaCheckpoint $script:Context.CheckpointPath (New-SeaiaCheckpointDocument 4 @()))
        $body = (New-Object Text.UTF8Encoding($false)).GetBytes((New-SeaiaBatchBody 9 'batch-0123456789abcdef0123456789abcdef' @()))
        [void](Write-SeaiaQueueFile $script:Context.QueuePath $script:Context.TemporaryPath 9 `
            'batch-0123456789abcdef0123456789abcdef' $body @(@{channel='Security';first=1;last=1}) `
            '2026-11-10T12:00:00.000000Z')
        (Get-SeaiaNextBatchSequence $script:Context.CheckpointPath $script:Context.QueuePath) | Should -Be 10
    }

    It 'queues a converted page and records its complete local range' {
        $script:Xml = [IO.File]::ReadAllText((Join-Path $script:Collector 'fixtures\events\security-4688-process-creation.xml'))
        Mock Get-SeaiaSourcePage { @([pscustomobject]@{ RecordId=100; Xml=$script:Xml }) }
        Mock Get-SeaiaChannelCoverage { New-SeaiaCoverageResult 'Security' 'ok' 100 100 0 }
        Mock Test-SeaiaSourcePolicy { return (1 -eq 1) }
        [void](Add-SeaiaSourcePageToQueue $script:Context 'Security')
        $paths = @([IO.Directory]::GetFiles($script:Context.QueuePath, '*.batch'))
        $paths.Count | Should -Be 1
        $queued = Read-SeaiaQueueFile $paths[0]
        $queued.Ranges[0].first | Should -Be 100
        $queued.Ranges[0].last | Should -Be 100
        $body = ConvertFrom-Json ((New-Object Text.UTF8Encoding($false,$true)).GetString($queued.BodyBytes))
        @($body.events).Count | Should -Be 1
    }

    It 'does not let a server response provide checkpoint ranges' {
        $source = [IO.File]::ReadAllText((Join-Path $private 'Pipeline.ps1'))
        $source | Should -Match 'Complete-SeaiaAcknowledgedBatch'
        $source | Should -Match '-VerifiedRanges \$queued\.Ranges'
        $source | Should -Not -Match 'response\.(cursor|ranges|record_id)'
    }
}
