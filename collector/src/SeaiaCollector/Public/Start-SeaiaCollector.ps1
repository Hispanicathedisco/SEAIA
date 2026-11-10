# Start-SeaiaCollector.ps1 - bounded source scheduler and single-instance guard (PM1 Task 24).

function Enter-SeaiaInstanceLock {
    param([Parameter(Mandatory = $true)][string]$Path)
    $directory = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Path))
    if (-not [IO.Directory]::Exists($directory)) { [void][IO.Directory]::CreateDirectory($directory) }
    try {
        $stream = New-Object IO.FileStream($Path, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite,
            [IO.FileShare]::None, 128, [IO.FileOptions]::WriteThrough)
    }
    catch [IO.IOException] { throw 'instance_already_running' }
    $stream.SetLength(0)
    $bytes = [Text.Encoding]::ASCII.GetBytes("SEAIA collector lock`n")
    $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true)
    return $stream
}

function Invoke-SeaiaSourceCycles {
    param([Parameter(Mandatory = $true)][hashtable]$SourceActions,
          [bool]$QueueFull = $false)
    $results = New-Object System.Collections.Generic.List[object]
    foreach ($channel in @('Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-PowerShell/Operational','Security')) {
        if (-not $SourceActions.ContainsKey($channel)) { continue }
        if ($QueueFull) { $results.Add((New-SeaiaCoverageResult $channel 'queue_full' $null $null $null)); continue }
        try {
            $value = & $SourceActions[$channel]
            if ($null -ne $value) { $results.Add($value) }
        }
        catch [System.UnauthorizedAccessException] { $results.Add((New-SeaiaCoverageResult $channel 'access_denied' $null $null $null)) }
        catch { $results.Add((New-SeaiaCoverageResult $channel 'read_error' $null $null $null)) }
    }
    return $results.ToArray()
}

function Start-SeaiaCollector {
    param([Parameter(Mandatory = $true)][string]$LockPath,
          [Parameter(Mandatory = $true)][hashtable]$SourceActions,
          [Parameter(Mandatory = $true)][scriptblock]$HeartbeatAction,
          [scriptblock]$ShouldStop = { $false },
          [scriptblock]$SleepAction = { param($Seconds) Start-Sleep -Seconds $Seconds },
          [int]$PollIntervalSeconds = 30,
          [int]$HeartbeatEveryCycles = 2,
          [int]$MaximumCycles = 0,
          [scriptblock]$QueueFullAction = { $false })
    $lock = $null
    try { $lock = Enter-SeaiaInstanceLock $LockPath }
    catch { if ([string]$_.Exception.Message -ceq 'instance_already_running') { return 3 }; throw }
    try {
        $cycle = 0
        while (-not (& $ShouldStop)) {
            $cycle += 1
            $queueFull = [bool](& $QueueFullAction)
            $coverage = Invoke-SeaiaSourceCycles -SourceActions $SourceActions -QueueFull $queueFull
            if ($cycle -eq 1 -or ($cycle % $HeartbeatEveryCycles) -eq 0) { & $HeartbeatAction $coverage $queueFull }
            if ($MaximumCycles -gt 0 -and $cycle -ge $MaximumCycles) { break }
            & $SleepAction $PollIntervalSeconds
        }
        return 0
    }
    finally { if ($null -ne $lock) { $lock.Dispose() } }
}
