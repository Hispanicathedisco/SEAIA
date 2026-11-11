# Uninstall-SeaiaCollector.ps1 - removes the task, service account and program files (PM1 Task 25). Run elevated.
# -KeepData keeps config, data (checkpoints, acks, dead-letter, quarantine, token) and logs.
# Nothing outside the exact SEAIA installation roots is ever deleted. Exit codes: 0 ok; 23 collector still running.
[CmdletBinding()]
param([switch]$KeepData, [ValidateRange(1, 300)][int]$TimeoutSeconds = 30)
. (Join-Path $PSScriptRoot 'Lifecycle-Common.ps1')
exit (Invoke-SeaiaGuarded { Invoke-SeaiaUninstall -KeepData $KeepData.IsPresent -TimeoutSeconds $TimeoutSeconds })
