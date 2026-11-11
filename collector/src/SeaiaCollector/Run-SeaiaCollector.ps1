param([string]$ConfigPath = "$env:ProgramData\SEAIA\Collector\config\collector.json")

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$private = Join-Path $root 'Private'
foreach ($name in @('Convert-Common','Convert-EventXml','Convert-SysmonEvent','Convert-SecurityEvent','Convert-PowerShellEvent',
    'Convert-SeaiaRecord','Checkpoint','DeadLetter','Queue','Ack','Enroll','Tls','Send','Config','Coverage','Log','Pipeline')) {
    . (Join-Path $private ($name + '.ps1'))
}
. (Join-Path $root 'Public\Start-SeaiaCollector.ps1')

$dataRoot = Split-Path -Parent (Split-Path -Parent $ConfigPath)
$config = Read-SeaiaCollectorConfig $ConfigPath
Initialize-SeaiaContract (Join-Path (Split-Path -Parent (Split-Path -Parent $root)) 'contract\event-contract-v1.json')
$script:SeaiaQueueMaxFiles = [int]$config.queue_max_files
$script:SeaiaQueueMaxBytes = [long]$config.queue_max_bytes
$script:SeaiaQueueMaxAge = [TimeSpan]::FromDays([int]$config.queue_max_age_days)
$script:SeaiaLedgerLimit = [long]$config.dead_letter_max_bytes
$script:SeaiaLedgerBackups = [int]$config.dead_letter_keep_files

$handler = New-SeaiaHttpHandler -UseSystemProxy $config.validated_use_system_proxy `
    -ExpectedSha256 $config.validated_server_cert_sha256 `
    -AllowPinnedUntrustedLabCertificate $config.validated_lab_certificate_fallback
$client = New-Object System.Net.Http.HttpClient -ArgumentList (,$handler)
$client.Timeout = [TimeSpan]::FromSeconds(60)
$context = [pscustomobject]@{
    Config=$config; Client=$client; Token=(Read-SeaiaProtectedToken (Join-Path $dataRoot 'data\token.dat'));
    QueuePath=(Join-Path $dataRoot 'data\queue'); TemporaryPath=(Join-Path $dataRoot 'data\tmp');
    AckPath=(Join-Path $dataRoot 'data\acks'); QuarantinePath=(Join-Path $dataRoot 'data\quarantine');
    CheckpointPath=(Join-Path $dataRoot 'data\state\checkpoints.json'); LedgerPath=(Join-Path $dataRoot 'data\deadletter\ledger.jsonl');
    CounterPath=(Join-Path $dataRoot 'data\state\oversized-counter.json');
    QuarantineCounterPath=(Join-Path $dataRoot 'data\state\quarantine-counter.json');
    Counters=@{ batches_sent=[long]0; events_sent=[long]0; events_read=[long]0; dead_lettered=[long]0;
        oversized_values_rejected=[long]0; quarantined_files=[long]0; send_failures=[long]0; auth_failures=[long]0;
        clock_skew_events=[long]0; restarts=[long]0 }
}
$actions = @{}
foreach ($channel in @($config.channels)) {
    $captured = [string]$channel
    $actions[$captured] = ({ Add-SeaiaSourcePageToQueue -Context $context -Channel $captured }).GetNewClosure()
}
$heartbeatCycles = [Math]::Max(1, [int][Math]::Ceiling([double]$config.heartbeat_interval_seconds / [double]$config.poll_interval_seconds))
$queueAction = ({ Send-SeaiaQueuedBatches $context; return (Get-SeaiaQueueHealth $context.QueuePath).state -ceq 'full' }).GetNewClosure()
$heartbeatAction = ({ param($coverage,$full) Send-SeaiaQueuedBatches $context; Send-SeaiaHeartbeat $context $coverage }).GetNewClosure()
try {
    $exit = Start-SeaiaCollector -LockPath (Join-Path $dataRoot 'data\lock') -SourceActions $actions `
        -PollIntervalSeconds ([int]$config.poll_interval_seconds) -HeartbeatEveryCycles $heartbeatCycles `
        -QueueFullAction $queueAction -HeartbeatAction $heartbeatAction
    exit $exit
}
finally { $client.Dispose(); Clear-SeaiaContract }
