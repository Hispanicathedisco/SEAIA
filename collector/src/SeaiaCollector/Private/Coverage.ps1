# Coverage.ps1 - read-only source probes and heartbeat shaping (PM1 Task 24).

$script:SeaiaCoverageStates = @('ok','channel_missing','access_denied','policy_unverified','read_error',
    'gap_possible','log_cleared','disabled_by_config','queue_full')
$script:SeaiaHeartbeatCounters = @('batches_sent','events_sent','events_read','dead_lettered',
    'oversized_values_rejected','quarantined_files','send_failures','auth_failures','clock_skew_events','restarts')

function Get-SeaiaSourceName {
    param([Parameter(Mandatory = $true)][string]$Channel)
    switch -CaseSensitive ($Channel) {
        'Microsoft-Windows-Sysmon/Operational' { return 'sysmon' }
        'Microsoft-Windows-PowerShell/Operational' { return 'powershell' }
        'Security' { return 'security' }
        default { throw 'coverage_channel_invalid' }
    }
}

function Resolve-SeaiaCoverageState {
    param([bool]$Enabled = $true, [bool]$ChannelPresent = $true, [bool]$AccessAllowed = $true,
          [bool]$PolicyVerified = $true, [bool]$ReadSucceeded = $true, [bool]$LogCleared = $false,
          [bool]$QueueFull = $false, [bool]$WrapRisk = $false)
    if (-not $Enabled) { return 'disabled_by_config' }
    if (-not $ChannelPresent) { return 'channel_missing' }
    if (-not $AccessAllowed) { return 'access_denied' }
    if ($QueueFull) { return 'queue_full' }
    if ($LogCleared) { return 'log_cleared' }
    if ($WrapRisk) { return 'gap_possible' }
    if (-not $ReadSucceeded) { return 'read_error' }
    if (-not $PolicyVerified) { return 'policy_unverified' }
    return 'ok'
}

function New-SeaiaCoverageResult {
    param([Parameter(Mandatory = $true)][string]$Channel,
          [Parameter(Mandatory = $true)][string]$State,
          [AllowNull()][Nullable[long]]$OldestRecordId,
          [AllowNull()][Nullable[long]]$NewestRecordId,
          [AllowNull()][Nullable[long]]$CheckpointRecordId)
    if (-not (Test-SeaiaChannelName $Channel) -or $State -notin $script:SeaiaCoverageStates) { throw 'coverage_invalid' }
    $result = [ordered]@{ source=(Get-SeaiaSourceName $Channel); channel=$Channel; state=$State }
    if ($null -ne $OldestRecordId) { $result.oldest_record_id = [long]$OldestRecordId }
    if ($null -ne $NewestRecordId) { $result.newest_record_id = [long]$NewestRecordId }
    if ($null -ne $CheckpointRecordId) { $result.checkpoint_record_id = [long]$CheckpointRecordId }
    return [pscustomobject]$result
}

function Get-SeaiaChannelCoverage {
    param([Parameter(Mandatory = $true)][string]$Channel,
          [long]$CheckpointRecordId = 0,
          [bool]$PolicyVerified = $true,
          [bool]$QueueFull = $false)
    if (-not (Test-SeaiaChannelName $Channel)) { throw 'coverage_channel_invalid' }
    try { $log = Get-WinEvent -ListLog $Channel -ErrorAction Stop }
    catch [System.UnauthorizedAccessException] { return New-SeaiaCoverageResult $Channel 'access_denied' $null $null $CheckpointRecordId }
    catch { return New-SeaiaCoverageResult $Channel 'channel_missing' $null $null $CheckpointRecordId }
    if (-not $log.IsEnabled) { return New-SeaiaCoverageResult $Channel 'channel_missing' $null $null $CheckpointRecordId }
    try {
        $oldest = Get-WinEvent -LogName $Channel -Oldest -MaxEvents 1 -ErrorAction Stop
        $newest = Get-WinEvent -LogName $Channel -MaxEvents 1 -ErrorAction Stop
    }
    catch [System.UnauthorizedAccessException] { return New-SeaiaCoverageResult $Channel 'access_denied' $null $null $CheckpointRecordId }
    catch { return New-SeaiaCoverageResult $Channel 'read_error' $null $null $CheckpointRecordId }
    $oldestId = if ($null -eq $oldest) { $null } else { [Nullable[long]]([long]$oldest.RecordId) }
    $newestId = if ($null -eq $newest) { $null } else { [Nullable[long]]([long]$newest.RecordId) }
    $wrap = $false
    $cleared = $false
    if ($null -ne $oldestId -and $null -ne $newestId) {
        $wrap = Test-SeaiaWrapRisk -OldestRecordId $oldestId -NewestRecordId $newestId -Cursor $CheckpointRecordId
        $cleared = $CheckpointRecordId -gt $newestId
    }
    $state = Resolve-SeaiaCoverageState -PolicyVerified $PolicyVerified -QueueFull $QueueFull -LogCleared $cleared -WrapRisk $wrap
    return New-SeaiaCoverageResult $Channel $state $oldestId $newestId $CheckpointRecordId
}

function Test-SeaiaSourcePolicy {
    param([Parameter(Mandatory = $true)][string]$Channel)
    if (-not (Test-SeaiaChannelName $Channel)) { throw 'coverage_channel_invalid' }
    try {
        if ($Channel -ceq 'Microsoft-Windows-PowerShell/Operational') {
            $value = Get-ItemProperty -LiteralPath 'HKLM:\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' `
                -Name EnableScriptBlockLogging -ErrorAction Stop
            return [int]$value.EnableScriptBlockLogging -eq 1
        }
        if ($Channel -ceq 'Security') {
            $value = Get-ItemProperty -LiteralPath 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit' `
                -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction Stop
            return [int]$value.ProcessCreationIncludeCmdLine_Enabled -eq 1
        }
        $service = Get-Service -Name 'Sysmon64' -ErrorAction SilentlyContinue
        if ($null -eq $service) { $service = Get-Service -Name 'Sysmon' -ErrorAction SilentlyContinue }
        return $null -ne $service -and [string]$service.Status -ceq 'Running'
    }
    catch { return $false }
}

function Get-SeaiaQueueHealth {
    param([Parameter(Mandatory = $true)][string]$QueuePath)
    $usage = Get-SeaiaQueueUsage $QueuePath
    $countRatio = [double]$usage.Count / [double]$script:SeaiaQueueMaxFiles
    $byteRatio = [double]$usage.Bytes / [double]$script:SeaiaQueueMaxBytes
    $ratio = [Math]::Max($countRatio, $byteRatio)
    $state = if ($usage.Count -ge $script:SeaiaQueueMaxFiles -or $usage.Bytes -ge $script:SeaiaQueueMaxBytes) { 'full' }
        elseif ($usage.Count -eq 0) { 'empty' } elseif ($ratio -ge 0.8) { 'high' } else { 'normal' }
    $depthBucket = if ($usage.Count -eq 0) { 0 } elseif ($ratio -lt 0.25) { 1 } elseif ($ratio -lt 0.5) { 2 } elseif ($ratio -lt 0.8) { 3 } else { 4 }
    $oldestBucket = 0
    if ($usage.Count -gt 0) {
        $oldest = @([IO.Directory]::GetFiles($QueuePath, '*.batch') | ForEach-Object { ([IO.FileInfo]$_).LastWriteTimeUtc } | Sort-Object | Select-Object -First 1)
        $age = [datetime]::UtcNow - $oldest[0]
        $oldestBucket = if ($age.TotalMinutes -lt 5) { 1 } elseif ($age.TotalHours -lt 1) { 2 } elseif ($age.TotalHours -lt 24) { 3 } else { 4 }
    }
    return [pscustomobject]@{ state=$state; depth_bucket=$depthBucket; oldest_age_bucket=$oldestBucket; count=$usage.Count; bytes=$usage.Bytes }
}

function New-SeaiaHeartbeatDocument {
    param([Parameter(Mandatory = $true)][string]$CollectorVersion,
          [Parameter(Mandatory = $true)]$Queue,
          [Parameter(Mandatory = $true)][AllowEmptyCollection()][object[]]$Sources,
          [hashtable]$Counters = @{},
          [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not [regex]::IsMatch($CollectorVersion, '^[A-Za-z0-9._+-]{1,64}$')) { throw 'heartbeat_version_invalid' }
    if ([string]$Queue.state -notin @('empty','normal','high','full','unknown') -or
        $Queue.depth_bucket -isnot [int] -or $Queue.oldest_age_bucket -isnot [int] -or
        [int]$Queue.depth_bucket -lt 0 -or [int]$Queue.depth_bucket -gt 4 -or
        [int]$Queue.oldest_age_bucket -lt 0 -or [int]$Queue.oldest_age_bucket -gt 4) { throw 'heartbeat_queue_invalid' }
    $seenChannels = @{}
    foreach ($source in $Sources) {
        if ([string]$source.channel -notin @('Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-PowerShell/Operational','Security') -or
            [string]$source.state -notin $script:SeaiaCoverageStates -or $seenChannels.ContainsKey([string]$source.channel) -or
            [string]$source.source -cne (Get-SeaiaSourceName ([string]$source.channel))) { throw 'heartbeat_source_invalid' }
        $seenChannels[[string]$source.channel] = $true
    }
    $closedCounters = @{}
    foreach ($name in $Counters.Keys) {
        if ([string]$name -notin $script:SeaiaHeartbeatCounters -or ($Counters[$name] -isnot [int] -and $Counters[$name] -isnot [long]) -or [long]$Counters[$name] -lt 0) { throw 'heartbeat_counter_invalid' }
        $closedCounters[[string]$name] = [long]$Counters[$name]
    }
    return @{ schema_version=1; sent_ts=$NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ');
        collector_version=$CollectorVersion; queue=@{ state=[string]$Queue.state; depth_bucket=[int]$Queue.depth_bucket;
        oldest_age_bucket=[int]$Queue.oldest_age_bucket }; sources=@($Sources); counters=$closedCounters }
}
