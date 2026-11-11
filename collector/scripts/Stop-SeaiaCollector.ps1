# Stop-SeaiaCollector.ps1 - stops the collector scheduled task and waits (bounded) for the lock to release
# (PM1 Task 25). Run elevated. No process is ever terminated by this script. Exit codes: 0 stopped; 23 timeout.
[CmdletBinding()]
param([ValidateRange(1, 300)][int]$TimeoutSeconds = 30)
. (Join-Path $PSScriptRoot 'Lifecycle-Common.ps1')
exit (Invoke-SeaiaGuarded { Invoke-SeaiaCollectorStop -TimeoutSeconds $TimeoutSeconds })
