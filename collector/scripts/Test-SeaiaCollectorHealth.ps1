# Test-SeaiaCollectorHealth.ps1 - bounded, secret-free health check (PM1 Task 25). Run elevated.
# Prints fixed health codes and counts only. Exit codes: 0 healthy; 1 degraded; 2 unhealthy; 10 not administrator.
[CmdletBinding()]
param()
. (Join-Path $PSScriptRoot 'Lifecycle-Common.ps1')
exit (Invoke-SeaiaGuarded { Invoke-SeaiaHealth })
