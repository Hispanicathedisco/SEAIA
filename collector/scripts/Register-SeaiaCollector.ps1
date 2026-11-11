# Register-SeaiaCollector.ps1 - enrolls an installed collector with its one-time code (PM1 Task 25). Run elevated.
# The code is read as a SecureString (a masked prompt when not supplied), exchanged through the existing
# enrollment function, and the token is stored with the existing DPAPI helpers. Neither value is printed.
# Exit codes: 0 enrolled or already enrolled; 19 enrollment failed; 21 not installed.
[CmdletBinding()]
param([Parameter(Mandatory = $true)][System.Security.SecureString]$EnrollmentCode)
. (Join-Path $PSScriptRoot 'Lifecycle-Common.ps1')
exit (Invoke-SeaiaGuarded { Invoke-SeaiaRegister -Code $EnrollmentCode })
