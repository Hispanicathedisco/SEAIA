# Start-SeaiaCollector.ps1 - starts the collector scheduled task (PM1 Task 25). Run elevated.
# The collector's own lock file still refuses a second instance (exit code 3 inside the collector).
# Exit codes: 0 requested; 30 task missing; 31 start failed.
[CmdletBinding()]
param()
. (Join-Path $PSScriptRoot 'Lifecycle-Common.ps1')
exit (Invoke-SeaiaGuarded { Invoke-SeaiaCollectorStart })
