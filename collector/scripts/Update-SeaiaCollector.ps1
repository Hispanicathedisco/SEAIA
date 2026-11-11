# Update-SeaiaCollector.ps1 - upgrades the installed program files from THIS package (PM1 Task 25). Run elevated.
# Stops safely, keeps the running version as Collector.previous, swaps the new files in, restarts and verifies
# health; on failure it restores the previous version automatically (exit 24). Config and data are never touched;
# an unsupported checkpoint version stops the upgrade before anything changes (exit 22).
[CmdletBinding()]
param([ValidateRange(1, 300)][int]$TimeoutSeconds = 30)
. (Join-Path $PSScriptRoot 'Lifecycle-Common.ps1')
$packageRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
exit (Invoke-SeaiaGuarded { Invoke-SeaiaUpgrade -PackageRoot $packageRoot -TimeoutSeconds $TimeoutSeconds })
