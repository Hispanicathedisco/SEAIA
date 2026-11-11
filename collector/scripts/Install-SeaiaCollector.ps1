# Install-SeaiaCollector.ps1 - installs the SEAIA collector (PM1 Task 25; design 8.8). Run elevated.
# Exit codes: 0 ok; 10 not administrator; 11 path; 12 volume; 13 account; 14 ACL; 15 copy; 16 config;
# 19 enrollment; 18 task; 20 package/runner missing; 99 unexpected. Nothing secret is ever printed.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ServerUrl,
    [switch]$CollectScriptText,
    [string]$ServerCertSha256,
    [switch]$AllowLoopbackHttp,
    [System.Security.SecureString]$EnrollmentCode
)
. (Join-Path $PSScriptRoot 'Lifecycle-Common.ps1')
$packageRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
exit (Invoke-SeaiaGuarded {
        Invoke-SeaiaInstall -PackageRoot $packageRoot -ServerUrl $ServerUrl -CollectScriptText $CollectScriptText.IsPresent `
            -ServerCertSha256 $ServerCertSha256 -AllowLoopbackHttp $AllowLoopbackHttp.IsPresent -EnrollmentCode $EnrollmentCode
    })
