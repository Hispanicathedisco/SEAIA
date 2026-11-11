# Restore-SeaiaCollector.ps1 - puts Collector.previous back as the installed program (PM1 Task 25). Run elevated.
# Checkpoints and config are never changed; an unsupported checkpoint version refuses the restore (exit 22).
[CmdletBinding()]
param([ValidateRange(1, 300)][int]$TimeoutSeconds = 30)
. (Join-Path $PSScriptRoot 'Lifecycle-Common.ps1')
exit (Invoke-SeaiaGuarded { Invoke-SeaiaRestore -TimeoutSeconds $TimeoutSeconds })
