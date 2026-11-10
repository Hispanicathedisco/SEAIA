Describe 'Task 24 collector loop, coverage, heartbeat, logging and lock' {
    BeforeAll {
        $private = Join-Path $PSScriptRoot '..\src\SeaiaCollector\Private'
        . (Join-Path $private 'Convert-Common.ps1')
        . (Join-Path $private 'Checkpoint.ps1')
        . (Join-Path $private 'Queue.ps1')
        . (Join-Path $private 'Send.ps1')
        . (Join-Path $private 'Coverage.ps1')
        . (Join-Path $private 'Log.ps1')
        . (Join-Path $PSScriptRoot '..\src\SeaiaCollector\Public\Start-SeaiaCollector.ps1')
    }
    BeforeEach {
        $script:temp = Join-Path ([IO.Path]::GetTempPath()) ('seaia-loop-' + [guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($script:temp)
    }
    AfterEach { if ([IO.Directory]::Exists($script:temp)) { [IO.Directory]::Delete($script:temp,$true) } }

    Context 'closed coverage state decisions' {
        It 'reports missing channel, access denied and policy unverified' {
            (Resolve-SeaiaCoverageState -ChannelPresent $false) | Should -BeExactly 'channel_missing'
            (Resolve-SeaiaCoverageState -AccessAllowed $false) | Should -BeExactly 'access_denied'
            (Resolve-SeaiaCoverageState -PolicyVerified $false) | Should -BeExactly 'policy_unverified'
        }
        It 'reports Sysmon stopped or unreadable as read_error' {
            (Resolve-SeaiaCoverageState -ReadSucceeded $false) | Should -BeExactly 'read_error'
        }
        It 'gives queue full, cleared and wrap risk their closed states' {
            (Resolve-SeaiaCoverageState -QueueFull $true) | Should -BeExactly 'queue_full'
            (Resolve-SeaiaCoverageState -LogCleared $true) | Should -BeExactly 'log_cleared'
            (Resolve-SeaiaCoverageState -WrapRisk $true) | Should -BeExactly 'gap_possible'
        }
        It 'maps channels to their fixed source names' {
            (Get-SeaiaSourceName 'Microsoft-Windows-Sysmon/Operational') | Should -BeExactly 'sysmon'
            (Get-SeaiaSourceName 'Microsoft-Windows-PowerShell/Operational') | Should -BeExactly 'powershell'
            (Get-SeaiaSourceName 'Security') | Should -BeExactly 'security'
        }
        It 'refuses unknown coverage vocabulary' {
            { New-SeaiaCoverageResult 'Security' 'run_command' $null $null $null } | Should -Throw 'coverage_invalid'
        }
    }

    Context 'source isolation and queue pressure' {
        It 'continues healthy sources when one source fails' {
            $script:securityRan = $false
            $actions = @{
                'Microsoft-Windows-Sysmon/Operational' = { throw 'source failed' }
                'Microsoft-Windows-PowerShell/Operational' = { New-SeaiaCoverageResult 'Microsoft-Windows-PowerShell/Operational' 'ok' 1 2 1 }
                'Security' = { $script:securityRan=$true; New-SeaiaCoverageResult 'Security' 'ok' 1 2 1 }
            }
            $result = @(Invoke-SeaiaSourceCycles $actions)
            $result.Count | Should -Be 3
            $result[0].state | Should -BeExactly 'read_error'
            $script:securityRan | Should -BeTrue
        }
        It 'pauses every reader when the queue is full' {
            $script:called = 0
            $actions = @{ 'Security' = { $script:called += 1 } }
            $result = @(Invoke-SeaiaSourceCycles $actions $true)
            $script:called | Should -Be 0
            $result[0].state | Should -BeExactly 'queue_full'
        }
        It 'reports wrap risk at the queue helper boundary' {
            (Test-SeaiaWrapRisk 100 200 120) | Should -BeTrue
            (Test-SeaiaWrapRisk 100 200 121) | Should -BeFalse
        }
    }

    Context 'heartbeat projection' {
        It 'includes only closed counters including oversized values' {
            $queue = [pscustomobject]@{ state='normal'; depth_bucket=1; oldest_age_bucket=2 }
            $sources = @((New-SeaiaCoverageResult 'Security' 'ok' 1 2 1))
            $heartbeat = New-SeaiaHeartbeatDocument '1.0.0' $queue $sources @{ oversized_values_rejected=7; events_read=8 } ([datetime]'2026-11-10T12:00:00Z')
            $heartbeat.counters.oversized_values_rejected | Should -Be 7
            (ConvertTo-SeaiaStateJson $heartbeat) | Should -Not -Match 'oversized source content'
        }
        It 'rejects unknown or negative counters' {
            $queue = [pscustomobject]@{ state='empty'; depth_bucket=0; oldest_age_bucket=0 }
            { New-SeaiaHeartbeatDocument '1.0.0' $queue @() @{ commands_run=1 } } | Should -Throw 'heartbeat_counter_invalid'
            { New-SeaiaHeartbeatDocument '1.0.0' $queue @() @{ events_read=-1 } } | Should -Throw 'heartbeat_counter_invalid'
        }
        It 'classifies empty normal high and full queue states' {
            $queue = Join-Path $temp 'queue'; [void][IO.Directory]::CreateDirectory($queue)
            (Get-SeaiaQueueHealth $queue).state | Should -BeExactly 'empty'
            $oldFiles=$script:SeaiaQueueMaxFiles; $oldBytes=$script:SeaiaQueueMaxBytes
            try {
                $script:SeaiaQueueMaxFiles=2; $script:SeaiaQueueMaxBytes=100
                [IO.File]::WriteAllBytes((Join-Path $queue 'a.batch'), (New-Object byte[] 10))
                (Get-SeaiaQueueHealth $queue).state | Should -BeExactly 'normal'
                [IO.File]::WriteAllBytes((Join-Path $queue 'b.batch'), (New-Object byte[] 80))
                (Get-SeaiaQueueHealth $queue).state | Should -BeExactly 'full'
            } finally { $script:SeaiaQueueMaxFiles=$oldFiles; $script:SeaiaQueueMaxBytes=$oldBytes }
        }
    }

    Context 'exclusive instance lock and graceful release' {
        It 'refuses a second instance and permits one after release' {
            $path = Join-Path $temp 'collector.lock'
            $first = Enter-SeaiaInstanceLock $path
            try { { Enter-SeaiaInstanceLock $path } | Should -Throw 'instance_already_running' }
            finally { $first.Dispose() }
            $second = Enter-SeaiaInstanceLock $path
            $second.Dispose()
        }
        It 'returns exit code 3 for a locked second instance' {
            $path = Join-Path $temp 'collector.lock'; $first = Enter-SeaiaInstanceLock $path
            try { (Start-SeaiaCollector $path @{} {} -MaximumCycles 1) | Should -Be 3 }
            finally { $first.Dispose() }
        }
        It 'releases the lock after graceful stop' {
            $path = Join-Path $temp 'collector.lock'
            (Start-SeaiaCollector $path @{} {} -MaximumCycles 1) | Should -Be 0
            $next = Enter-SeaiaInstanceLock $path; $next.Dispose()
        }
        It 'releases the lock after a loop exception' {
            $path = Join-Path $temp 'collector.lock'
            { Start-SeaiaCollector $path @{} { throw 'heartbeat failed' } -MaximumCycles 1 } | Should -Throw 'heartbeat failed'
            $next = Enter-SeaiaInstanceLock $path; $next.Dispose()
        }
    }

    Context 'bounded redacted operational log' {
        It 'never writes bearer values, enrollment shapes, or telemetry fields' {
            $path = Join-Path $temp 'collector.log'
            $bearerValue = ('col_' + ('a' * 26) + '.' + ('B' * 43))
            Write-SeaiaOperationalLog $path 'send_failed' @{ status=$bearerValue }
            Write-SeaiaOperationalLog $path 'send_failed' @{ status='transport_error'; count=1 }
            $text = [IO.File]::ReadAllText($path)
            $text | Should -Not -Match ([regex]::Escape($bearerValue))
            $text | Should -Match '\[REDACTED\]'
            $text | Should -Not -Match 'command_line|script_text|dest_ip|Authorization|col_[a-z2-7]'
        }
        It 'rotates at the exact bound and keeps only configured backups' {
            $path = Join-Path $temp 'collector.log'
            [IO.File]::WriteAllText($path, ('x' * 1020))
            Write-SeaiaOperationalLog $path 'cycle_ok' @{ count=1 } 1024 2
            [IO.File]::Exists($path + '.1') | Should -BeTrue
            [IO.File]::Exists($path + '.3') | Should -BeFalse
        }
    }
}
