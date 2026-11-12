# Lifecycle-Common.ps1 - shared logic for the SEAIA collector lifecycle scripts (PM1 Task 25; design 8.2, 8.7, 8.8).
#
# The scripts in this folder are thin wrappers; every decision lives here so it can be tested with mocks and
# temporary directories. Every change to the machine (account, group, scheduled task, event-log probe, volume
# probe, administrator check) goes through ONE small wrapper function so tests replace it. Nothing here edits
# event-channel ACLs, firewall rules or execution policy, terminates processes, or runs
# server- or telemetry-provided content. Output is limited to fixed codes and safe counts.

. (Join-Path $PSScriptRoot '..\src\SeaiaCollector\Private\Convert-Common.ps1')
. (Join-Path $PSScriptRoot '..\src\SeaiaCollector\Private\Checkpoint.ps1')
. (Join-Path $PSScriptRoot '..\src\SeaiaCollector\Private\Acl.ps1')
. (Join-Path $PSScriptRoot '..\src\SeaiaCollector\Private\Config.ps1')
. (Join-Path $PSScriptRoot '..\src\SeaiaCollector\Private\Queue.ps1')
. (Join-Path $PSScriptRoot '..\src\SeaiaCollector\Private\Tls.ps1')
. (Join-Path $PSScriptRoot '..\src\SeaiaCollector\Private\Send.ps1')
. (Join-Path $PSScriptRoot '..\src\SeaiaCollector\Private\Enroll.ps1')
. (Join-Path $PSScriptRoot '..\src\SeaiaCollector\Private\Coverage.ps1')

$script:SeaiaAccountName = 'svc-seaia-collector'
$script:SeaiaAccountMarker = 'SEAIA collector service account (managed by the SEAIA lifecycle scripts)'
$script:SeaiaTaskName = 'Collector'
$script:SeaiaTaskPath = '\SEAIA\'
$script:SeaiaRunnerRelativePath = 'src\SeaiaCollector\Run-SeaiaCollector.ps1'
$script:SeaiaCheckpointVersionSupported = 1
$script:SeaiaDefaultStopTimeoutSeconds = 30
$script:SeaiaMaxStopTimeoutSeconds = 300
$script:SeaiaExitCodes = @{
    not_administrator = 10; path_invalid = 11; volume_invalid = 12; account_failed = 13; acl_failed = 14
    copy_failed = 15; config_invalid = 16; channel_access_failed = 17; task_failed = 18; enroll_failed = 19
    runner_missing = 20; not_installed = 21; checkpoint_version_unsupported = 22; lock_timeout = 23
    upgrade_rolled_back = 24; no_previous_version = 25; checkpoint_corrupt = 26; package_blocked = 27; task_missing = 30
    task_start_failed = 31; outside_install_root = 32; invalid_argument = 33; unexpected_failure = 99
}
$script:SeaiaPackageDirectories = @('src\SeaiaCollector\Private', 'src\SeaiaCollector\Public', 'src\SeaiaCollector', 'scripts')
$script:SeaiaPackageFiles = @('contract\event-contract-v1.json', 'config\collector.example.json')

# ------------------------------------------------------------------------------------------ output

# Only fixed codes, counts and short words are ever printed. Anything else is replaced.
function Write-SeaiaLifecycleLine {
    param([Parameter(Mandatory = $true)][string]$Text)
    # Host/information stream, so the line never mixes into a function's return value (the exit code).
    if ([regex]::IsMatch($Text, '^[A-Za-z0-9_ =.,:-]{1,160}$')) { Write-Host $Text }
    else { Write-Host 'LINE invalid_output' }
}

function Invoke-SeaiaGuarded {
    param([Parameter(Mandatory = $true)][scriptblock]$Body)
    try {
        $values = @(& $Body)
        return [int]$values[$values.Count - 1]
    }
    catch {
        $message = [string]$_.Exception.Message
        if ($script:SeaiaExitCodes.ContainsKey($message)) {
            Write-SeaiaLifecycleLine ('ERROR ' + $message)
            return [int]$script:SeaiaExitCodes[$message]
        }
        Write-SeaiaLifecycleLine 'ERROR unexpected_failure'
        return 99
    }
}

# Runs one phase; any failure becomes the phase's fixed code (known codes pass through untouched).
function Invoke-SeaiaPhase {
    param([Parameter(Mandatory = $true)][string]$FailureCode, [Parameter(Mandatory = $true)][scriptblock]$Body)
    try { & $Body }
    catch {
        $message = [string]$_.Exception.Message
        if ($script:SeaiaExitCodes.ContainsKey($message)) { throw $message }
        throw $FailureCode
    }
}

# ------------------------------------------------------------------------------------------ layout

function Test-SeaiaRootPath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.StartsWith('\\') -or $Path.StartsWith('//')) { return $false }
    if (-not [System.IO.Path]::IsPathRooted($Path) -or $Path.Contains('..') -or $Path.Contains('~')) { return $false }
    return [string]::Equals([System.IO.Path]::GetFullPath($Path).TrimEnd('\'), $Path.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)
}

# The layout is fixed: scripts call this with no arguments (environment roots). The parameters exist only so
# tests can point at temporary directories; no script exposes them.
function Get-SeaiaLayout {
    param([string]$ProgramFilesRoot = $env:ProgramFiles, [string]$ProgramDataRoot = $env:ProgramData)
    if (-not (Test-SeaiaRootPath $ProgramFilesRoot) -or -not (Test-SeaiaRootPath $ProgramDataRoot)) { throw 'path_invalid' }
    $programBase = [System.IO.Path]::Combine($ProgramFilesRoot.TrimEnd('\'), 'SEAIA')
    $dataBase = [System.IO.Path]::Combine($ProgramDataRoot.TrimEnd('\'), 'SEAIA')
    $dataRoot = [System.IO.Path]::Combine($dataBase, 'Collector')
    $data = [System.IO.Path]::Combine($dataRoot, 'data')
    $subs = @('queue', 'state', 'acks', 'deadletter', 'quarantine', 'tmp') | ForEach-Object { [System.IO.Path]::Combine($data, $_) }
    $layout = [pscustomobject]@{
        ProgramBase = $programBase
        Program     = [System.IO.Path]::Combine($programBase, 'Collector')
        Previous    = [System.IO.Path]::Combine($programBase, 'Collector.previous')
        Staging     = [System.IO.Path]::Combine($programBase, 'Collector.staging')
        Failed      = [System.IO.Path]::Combine($programBase, 'Collector.failed')
        DataBase    = $dataBase
        DataRoot    = $dataRoot
        Config      = [System.IO.Path]::Combine($dataRoot, 'config')
        ConfigFile  = [System.IO.Path]::Combine($dataRoot, 'config\collector.json')
        Data        = $data
        DataDirs    = @($subs)
        Logs        = [System.IO.Path]::Combine($dataRoot, 'logs')
        TokenFile   = [System.IO.Path]::Combine($data, 'token.dat')
        LockFile    = [System.IO.Path]::Combine($data, 'lock')
        Checkpoint  = [System.IO.Path]::Combine($data, 'state\checkpoint.json')
        Queue       = [System.IO.Path]::Combine($data, 'queue')
        Quarantine  = [System.IO.Path]::Combine($data, 'quarantine')
        Acks        = [System.IO.Path]::Combine($data, 'acks')
        DeadLetter  = [System.IO.Path]::Combine($data, 'deadletter')
        Owned       = @()
    }
    $layout.Owned = @($layout.Program, $layout.Previous, $layout.Staging, $layout.Failed, $layout.DataRoot)
    return $layout
}

function Get-SeaiaVolumeInfo {
    param([Parameter(Mandatory = $true)][string]$Path)
    $root = [System.IO.Path]::GetPathRoot([System.IO.Path]::GetFullPath($Path))
    $isFixed = $false
    $format = ''
    try {
        $drive = New-Object System.IO.DriveInfo($root)
        $isFixed = ($drive.DriveType -eq [System.IO.DriveType]::Fixed)
        $format = [string]$drive.DriveFormat
    }
    catch { }
    return [pscustomobject]@{ Root = $root; IsFixed = $isFixed; Format = $format }
}

function Assert-SeaiaLayoutVolumes {
    param([Parameter(Mandatory = $true)]$Layout)
    $paths = @($Layout.Program, $Layout.DataRoot) + @($Layout.DataDirs)
    foreach ($path in $paths) {
        if ($path.StartsWith('\\')) { throw 'path_invalid' }
        $info = Get-SeaiaVolumeInfo -Path $path
        if (-not $info.IsFixed -or $info.Format -cne 'NTFS') { throw 'volume_invalid' }
    }
    foreach ($path in @($Layout.DataDirs) + @($Layout.Logs, $Layout.Config)) {
        if (-not (Test-SeaiaLocalSameVolume -FirstPath $Layout.Data -SecondPath $path)) { throw 'volume_invalid' }
    }
}

# Deletion is allowed ONLY inside the exact SEAIA roots of the layout. The path is fully resolved first
# ("..", mixed separators), reparse points anywhere in the tree are refused, and the walk is bounded.
function Test-SeaiaOwnedPath {
    param([Parameter(Mandatory = $true)]$Layout, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path) -or $Path.StartsWith('\\')) { return $false }
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    foreach ($root in $Layout.Owned) {
        $rootFull = $root.TrimEnd('\')
        if ([string]::Equals($full, $rootFull, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
        if ($full.StartsWith($rootFull + '\', [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Assert-SeaiaNoReparsePoints {
    param([Parameter(Mandatory = $true)][string]$Path)
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($Path)
    $seen = 0
    while ($stack.Count -gt 0) {
        $current = $stack.Pop()
        $info = New-Object System.IO.DirectoryInfo($current)
        if (($info.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'outside_install_root' }
        foreach ($entry in $info.GetFileSystemInfos()) {
            $seen += 1
            if ($seen -gt 200000) { throw 'outside_install_root' }
            if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'outside_install_root' }
            if (($entry.Attributes -band [System.IO.FileAttributes]::Directory) -ne 0) { $stack.Push($entry.FullName) }
        }
    }
}

function Remove-SeaiaOwnedPath {
    param([Parameter(Mandatory = $true)]$Layout, [Parameter(Mandatory = $true)][string]$Path)
    if (-not (Test-SeaiaOwnedPath -Layout $Layout -Path $Path)) { throw 'outside_install_root' }
    $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ([System.IO.File]::Exists($full)) { [System.IO.File]::Delete($full); return }
    if (-not [System.IO.Directory]::Exists($full)) { return }
    Assert-SeaiaNoReparsePoints -Path $full
    [System.IO.Directory]::Delete($full, $true)
}

# The SEAIA parent folders are removed only when they are already empty (never recursively).
function Remove-SeaiaEmptyBase {
    param([Parameter(Mandatory = $true)]$Layout)
    foreach ($base in @($Layout.ProgramBase, $Layout.DataBase)) {
        if ([System.IO.Directory]::Exists($base) -and
            @([System.IO.Directory]::GetFileSystemEntries($base)).Count -eq 0 -and
            [string]::Equals([System.IO.Path]::GetFileName($base), 'SEAIA', [System.StringComparison]::Ordinal)) {
            [System.IO.Directory]::Delete($base, $false)
        }
    }
}

# ------------------------------------------------------------------------------------------ machine wrappers (mocked in tests)

function Test-SeaiaAdministrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-SeaiaAdministrator {
    if (-not (Test-SeaiaAdministrator)) { throw 'not_administrator' }
}

# A 40-character random secret from a 64-symbol alphabet (no modulo bias). It exists only as a SecureString.
function New-SeaiaRandomSecret {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#'
    $generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        for ($attempt = 0; $attempt -lt 20; $attempt += 1) {
            $bytes = New-Object byte[] 40
            $generator.GetBytes($bytes)
            $chars = New-Object char[] 40
            for ($i = 0; $i -lt 40; $i += 1) { $chars[$i] = $alphabet[$bytes[$i] % 64] }
            $text = New-Object string (, $chars)
            if ([regex]::IsMatch($text, '[A-Z]') -and [regex]::IsMatch($text, '[a-z]') -and
                [regex]::IsMatch($text, '[0-9]') -and [regex]::IsMatch($text, '[!#]')) {
                $secure = New-Object System.Security.SecureString
                foreach ($c in $chars) { $secure.AppendChar($c) }
                $secure.MakeReadOnly()
                [Array]::Clear($chars, 0, $chars.Length)
                [Array]::Clear($bytes, 0, $bytes.Length)
                return $secure
            }
        }
    }
    finally { $generator.Dispose() }
    throw 'account_failed'
}

function ConvertFrom-SeaiaSecureString {
    param([Parameter(Mandatory = $true)][System.Security.SecureString]$Secret)
    $pointer = [IntPtr]::Zero
    try {
        $pointer = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secret)
        return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
    }
    finally { if ($pointer -ne [IntPtr]::Zero) { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) } }
}

function Get-SeaiaGroupName {
    param([Parameter(Mandatory = $true)][string]$Sid)
    $account = (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value
    return $account.Split('\')[-1]
}

function Get-SeaiaServiceAccountInfo {
    param([Parameter(Mandatory = $true)][string]$Name)
    $path = 'WinNT://' + $env:COMPUTERNAME + '/' + $Name + ',user'
    try { $exists = [ADSI]::Exists($path) }
    catch {
        # WinNT ADSI is inconsistent across Windows builds: a missing local user may
        # return false or throw NERR_UserNotFound (0x800708AD). Treat only that exact
        # native result as "absent"; every other directory-service failure remains
        # fail-closed and is handled by the install account phase.
        $native = $_.Exception.InnerException
        if ($null -eq $native -or $native.HResult -ne -2147022675) { throw }
        $exists = $false
    }
    if (-not $exists) { return [pscustomobject]@{ Exists = $false; Managed = $false; Enabled = $false; Members = @{} } }
    $user = [ADSI]$path
    $managed = ([string]$user.Description.Value -ceq $script:SeaiaAccountMarker)
    $enabled = (([int]$user.UserFlags.Value -band 2) -eq 0)
    $members = @{}
    foreach ($sid in @('S-1-5-32-544', 'S-1-5-32-545', 'S-1-5-32-555', 'S-1-5-32-573')) {
        $found = $false
        try {
            foreach ($member in @(Get-LocalGroupMember -Group (Get-SeaiaGroupName $sid) -ErrorAction Stop)) {
                if ([string]$member.Name -like ('*\' + $Name)) { $found = $true }
            }
        }
        catch { }
        $members[$sid] = $found
    }
    return [pscustomobject]@{ Exists = $true; Managed = $managed; Enabled = $enabled; Members = $members }
}

# The account is created with NO group membership (not even Users), so it has no interactive-logon right by
# default. SEAIA separately grants only the batch-logon right required by Task Scheduler. See README.
function New-SeaiaServiceAccount {
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][System.Security.SecureString]$Secret)
    $computer = [ADSI]('WinNT://' + $env:COMPUTERNAME + ',computer')
    $user = $computer.Create('User', $Name)
    $user.SetInfo()
    $plain = ConvertFrom-SeaiaSecureString $Secret
    try { $user.SetPassword($plain) } finally { $plain = $null }
    $user.Put('Description', $script:SeaiaAccountMarker)
    $user.Put('UserFlags', (65536 -bor 64))
    $user.SetInfo()
}

function Reset-SeaiaServiceAccountSecret {
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][System.Security.SecureString]$Secret)
    $user = [ADSI]('WinNT://' + $env:COMPUTERNAME + '/' + $Name + ',user')
    if ([string]$user.Description.Value -cne $script:SeaiaAccountMarker) { throw 'account_failed' }
    $plain = ConvertFrom-SeaiaSecureString $Secret
    try { $user.SetPassword($plain) } finally { $plain = $null }
}

function Remove-SeaiaServiceAccount {
    param([Parameter(Mandatory = $true)][string]$Name)
    $info = Get-SeaiaServiceAccountInfo -Name $Name
    if (-not $info.Exists) { return }
    if (-not $info.Managed) { throw 'account_failed' }       # never delete an account SEAIA did not create
    ([ADSI]('WinNT://' + $env:COMPUTERNAME + ',computer')).Delete('User', $Name)
}

function Add-SeaiaEventLogReader {
    param([Parameter(Mandatory = $true)][string]$Name)
    $group = [ADSI]('WinNT://' + $env:COMPUTERNAME + '/' + (Get-SeaiaGroupName 'S-1-5-32-573') + ',group')
    $group.Add('WinNT://' + $env:COMPUTERNAME + '/' + $Name + ',user')
}

function Remove-SeaiaEventLogReader {
    param([Parameter(Mandatory = $true)][string]$Name)
    $group = [ADSI]('WinNT://' + $env:COMPUTERNAME + '/' + (Get-SeaiaGroupName 'S-1-5-32-573') + ',group')
    $group.Remove('WinNT://' + $env:COMPUTERNAME + '/' + $Name + ',user')
}

# Exporting and applying user-rights assignments are isolated wrappers so tests never touch local policy.
# The configure input contains only SeBatchLogonRight and always starts from the exported assignment, so
# existing principals are preserved. The exact result is exported and verified after every change.
function Invoke-SeaiaUserRightsExport {
    param([Parameter(Mandatory = $true)][string]$Path)
    $tool = [System.IO.Path]::Combine($env:SystemRoot, 'System32\secedit.exe')
    & $tool /export /cfg $Path /areas USER_RIGHTS /quiet | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not [System.IO.File]::Exists($Path)) { throw 'account_failed' }
}

function Invoke-SeaiaUserRightsConfigure {
    param([Parameter(Mandatory = $true)][string]$DatabasePath, [Parameter(Mandatory = $true)][string]$ConfigPath)
    $tool = [System.IO.Path]::Combine($env:SystemRoot, 'System32\secedit.exe')
    & $tool /configure /db $DatabasePath /cfg $ConfigPath /areas USER_RIGHTS /quiet | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'account_failed' }
}

function Get-SeaiaBatchLogonSids {
    param([Parameter(Mandatory = $true)][string[]]$Lines)
    foreach ($line in $Lines) {
        $match = [regex]::Match($line, '^\s*SeBatchLogonRight\s*=\s*(.*)$')
        if (-not $match.Success) { continue }
        if ([string]::IsNullOrWhiteSpace($match.Groups[1].Value)) { return }
        return @($match.Groups[1].Value.Split(',') | ForEach-Object { $_.Trim().TrimStart('*') } | Where-Object { $_ -ne '' })
    }
    return
}

function Test-SeaiaUserRightPrincipalMatchesSid {
    param([Parameter(Mandatory = $true)][string]$Principal, [Parameter(Mandatory = $true)][string]$Sid)
    if ($Principal -ceq $Sid) { return $true }
    try {
        $resolved = (New-Object System.Security.Principal.NTAccount($Principal)).Translate([System.Security.Principal.SecurityIdentifier]).Value
        return ($resolved -ceq $Sid)
    }
    catch { return $false }
}

function Set-SeaiaBatchLogonRight {
    param([Parameter(Mandatory = $true)][string]$ServiceSid, [Parameter(Mandatory = $true)][bool]$Present)
    if (-not [regex]::IsMatch($ServiceSid, '^S-1-(?:\d+-){1,14}\d+$')) { throw 'account_failed' }
    $temporary = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), 'seaia-rights-' + [guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory($temporary)
    try {
        $export = [System.IO.Path]::Combine($temporary, 'rights.inf')
        Invoke-SeaiaUserRightsExport -Path $export
        $current = @(Get-SeaiaBatchLogonSids -Lines ([System.IO.File]::ReadAllLines($export)))
        $exists = @($current | Where-Object { Test-SeaiaUserRightPrincipalMatchesSid -Principal $_ -Sid $ServiceSid }).Count -gt 0
        if ($exists -eq $Present) { return $false }
        $updated = @($current | Where-Object { -not (Test-SeaiaUserRightPrincipalMatchesSid -Principal $_ -Sid $ServiceSid) })
        if ($Present) { $updated += $ServiceSid }
        $assignment = ($updated | ForEach-Object { if ([regex]::IsMatch($_, '^S-1-(?:\d+-){1,14}\d+$')) { '*' + $_ } else { $_ } }) -join ','
        $config = [System.IO.Path]::Combine($temporary, 'apply.inf')
        $text = "[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[Privilege Rights]`r`nSeBatchLogonRight = $assignment`r`n"
        [System.IO.File]::WriteAllText($config, $text, [System.Text.Encoding]::Unicode)
        Invoke-SeaiaUserRightsConfigure -DatabasePath ([System.IO.Path]::Combine($temporary, 'rights.sdb')) -ConfigPath $config
        $verify = [System.IO.Path]::Combine($temporary, 'verify.inf')
        Invoke-SeaiaUserRightsExport -Path $verify
        $verified = @((Get-SeaiaBatchLogonSids -Lines ([System.IO.File]::ReadAllLines($verify))) |
            Where-Object { Test-SeaiaUserRightPrincipalMatchesSid -Principal $_ -Sid $ServiceSid }).Count -gt 0
        if ($verified -ne $Present) { throw 'account_failed' }
        return $true
    }
    finally { if ([System.IO.Directory]::Exists($temporary)) { [System.IO.Directory]::Delete($temporary, $true) } }
}

function Grant-SeaiaBatchLogonRight {
    param([Parameter(Mandatory = $true)][string]$Name)
    return Set-SeaiaBatchLogonRight -ServiceSid (Resolve-SeaiaSid $Name) -Present $true
}

function Remove-SeaiaBatchLogonRight {
    param([Parameter(Mandatory = $true)][string]$Name)
    return Set-SeaiaBatchLogonRight -ServiceSid (Resolve-SeaiaSid $Name) -Present $false
}

function Test-SeaiaBatchLogonRight {
    param([Parameter(Mandatory = $true)][string]$Name)
    $temporary = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), 'seaia-rights-' + [guid]::NewGuid().ToString('N') + '.inf')
    try {
        Invoke-SeaiaUserRightsExport -Path $temporary
        $sid = Resolve-SeaiaSid $Name
        return (@((Get-SeaiaBatchLogonSids -Lines ([System.IO.File]::ReadAllLines($temporary))) |
            Where-Object { Test-SeaiaUserRightPrincipalMatchesSid -Principal $_ -Sid $sid }).Count -gt 0)
    }
    finally { if ([System.IO.File]::Exists($temporary)) { [System.IO.File]::Delete($temporary) } }
}

# Read-only probe of a channel's access descriptor (wevtutil gl). Nothing is changed.
function Invoke-SeaiaChannelProbe {
    param([Parameter(Mandatory = $true)][string]$Channel)
    if (-not (Test-SeaiaChannelName $Channel)) { throw 'channel_access_failed' }
    $tool = [System.IO.Path]::Combine($env:SystemRoot, 'System32\wevtutil.exe')
    return @(& $tool gl $Channel)
}

function Get-SeaiaChannelAccess {
    param([Parameter(Mandatory = $true)][string]$Channel, [Parameter(Mandatory = $true)][string]$ServiceSid)
    try { $lines = @(Invoke-SeaiaChannelProbe -Channel $Channel) } catch { return 'unavailable' }
    $descriptorText = $null
    foreach ($line in $lines) {
        $match = [regex]::Match([string]$line, '^\s*channelAccess:\s*(\S+)\s*$')
        if ($match.Success) { $descriptorText = $match.Groups[1].Value }
    }
    if ($null -eq $descriptorText) { return 'unavailable' }
    try {
        $descriptor = New-Object System.Security.AccessControl.RawSecurityDescriptor($descriptorText)
        foreach ($ace in $descriptor.DiscretionaryAcl) {
            $sid = $ace.SecurityIdentifier.Value
            if ($ace.AceType -eq [System.Security.AccessControl.AceType]::AccessAllowed -and ($ace.AccessMask -band 1) -ne 0 -and
                ($sid -ceq $ServiceSid -or $sid -ceq 'S-1-5-32-573')) { return 'readable' }
        }
        return 'denied'
    }
    catch { return 'unavailable' }
}

# ------------------------------------------------------------------------------------------ ACLs

function Get-SeaiaRestrictedAclSpecs {
    param([Parameter(Mandatory = $true)][string]$ServiceSid, [Parameter(Mandatory = $true)][ValidateSet('ReadAndExecute', 'Modify', 'FullControl')][string]$ServiceRights)
    return @(
        [pscustomobject]@{ Sid = 'S-1-5-18'; Rights = 'FullControl' },
        [pscustomobject]@{ Sid = 'S-1-5-32-544'; Rights = 'FullControl' },
        [pscustomobject]@{ Sid = $ServiceSid; Rights = $ServiceRights })
}

function Set-SeaiaRestrictedAcl {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$ServiceIdentity,
          [Parameter(Mandatory = $true)][ValidateSet('ReadAndExecute', 'Modify')][string]$ServiceRights)
    $serviceSid = Resolve-SeaiaSid $ServiceIdentity
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetAccessRuleProtection($true, $false)
    foreach ($spec in (Get-SeaiaRestrictedAclSpecs -ServiceSid $serviceSid -ServiceRights $ServiceRights)) {
        $rights = [System.Security.AccessControl.FileSystemRights]$spec.Rights
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($spec.Sid)),
            $rights, ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
            [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow)
        [void]$security.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $security
}

function Get-SeaiaAclRules {
    param([Parameter(Mandatory = $true)][string]$Path)
    $security = Get-Acl -LiteralPath $Path
    return [pscustomobject]@{ Protected = [bool]$security.AreAccessRulesProtected
        Rules = @($security.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) }
}

# Pure evaluator: exactly SYSTEM, Administrators and the service account; allow rules only; explicit (not
# inherited); no Everyone / Authenticated Users / Users; the service account has exactly the expected rights.
function Test-SeaiaAclRuleSet {
    param([Parameter(Mandatory = $true)]$Acl, [Parameter(Mandatory = $true)][string]$ServiceSid,
          [Parameter(Mandatory = $true)][ValidateSet('ReadAndExecute', 'Modify', 'FullControl')][string]$ServiceRights)
    if (-not $Acl.Protected) { return $false }
    $expected = @{}
    foreach ($spec in (Get-SeaiaRestrictedAclSpecs -ServiceSid $ServiceSid -ServiceRights $ServiceRights)) { $expected[$spec.Sid] = [System.Security.AccessControl.FileSystemRights]$spec.Rights }
    $forbidden = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545')
    $seen = @{}
    foreach ($rule in $Acl.Rules) {
        $sid = [string]$rule.IdentityReference.Value
        if ($rule.IsInherited -or $sid -in $forbidden -or -not $expected.ContainsKey($sid) -or [string]$rule.AccessControlType -cne 'Allow') { return $false }
        $granted = [System.Security.AccessControl.FileSystemRights]$rule.FileSystemRights
        $needed = $expected[$sid]
        if (($granted -band $needed) -ne $needed) { return $false }
        if ($sid -ceq $ServiceSid -and $ServiceRights -cne 'FullControl' -and ($granted -band [System.Security.AccessControl.FileSystemRights]::FullControl) -eq [System.Security.AccessControl.FileSystemRights]::FullControl) { return $false }
        $seen[$sid] = $true
    }
    foreach ($sid in $expected.Keys) { if (-not $seen.ContainsKey($sid)) { return $false } }
    return $true
}

function Test-SeaiaRestrictedAcl {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$ServiceIdentity,
          [Parameter(Mandatory = $true)][ValidateSet('ReadAndExecute', 'Modify', 'FullControl')][string]$ServiceRights)
    if (-not [System.IO.Directory]::Exists($Path)) { return $false }
    return Test-SeaiaAclRuleSet -Acl (Get-SeaiaAclRules -Path $Path) -ServiceSid (Resolve-SeaiaSid $ServiceIdentity) -ServiceRights $ServiceRights
}

# ------------------------------------------------------------------------------------------ package + files

function Get-SeaiaPackageFileList {
    param([Parameter(Mandatory = $true)][string]$PackageRoot)
    $files = New-Object System.Collections.Generic.List[string]
    foreach ($directory in $script:SeaiaPackageDirectories) {
        $full = [System.IO.Path]::Combine($PackageRoot, $directory)
        if (-not [System.IO.Directory]::Exists($full)) { continue }
        foreach ($file in [System.IO.Directory]::GetFiles($full, '*.ps1')) {
            $files.Add($directory + '\' + [System.IO.Path]::GetFileName($file))
        }
    }
    foreach ($relative in $script:SeaiaPackageFiles) {
        if ([System.IO.File]::Exists([System.IO.Path]::Combine($PackageRoot, $relative))) { $files.Add($relative) }
    }
    return ,$files.ToArray()
}

function Assert-SeaiaPackage {
    param([Parameter(Mandatory = $true)][string]$PackageRoot)
    if ([string]::IsNullOrWhiteSpace($PackageRoot) -or -not [System.IO.Directory]::Exists($PackageRoot)) { throw 'runner_missing' }
    foreach ($required in @($script:SeaiaRunnerRelativePath, 'contract\event-contract-v1.json', 'config\collector.example.json')) {
        if (-not [System.IO.File]::Exists([System.IO.Path]::Combine($PackageRoot, $required))) { throw 'runner_missing' }
    }
    if (Test-SeaiaPackageBlocked -PackageRoot $PackageRoot) { throw 'package_blocked' }
}

function Test-SeaiaPackageBlocked {
    param([Parameter(Mandatory = $true)][string]$PackageRoot)
    foreach ($relative in (Get-SeaiaPackageFileList -PackageRoot $PackageRoot)) {
        $path = [System.IO.Path]::Combine($PackageRoot, $relative)
        if ($null -ne (Get-Item -LiteralPath $path -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue)) { return $true }
    }
    return $false
}

function Get-SeaiaFileHashText {
    param([Parameter(Mandatory = $true)][string]$Path)
    $algorithm = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($Path)
    try { return [BitConverter]::ToString($algorithm.ComputeHash($stream)) }
    finally { $stream.Dispose(); $algorithm.Dispose() }
}

# Copies only the allowlisted files; unchanged files are left alone (idempotent). Returns the number copied.
function Copy-SeaiaPackage {
    param([Parameter(Mandatory = $true)][string]$PackageRoot, [Parameter(Mandatory = $true)][string]$Destination)
    $copied = 0
    foreach ($relative in (Get-SeaiaPackageFileList -PackageRoot $PackageRoot)) {
        $source = [System.IO.Path]::Combine($PackageRoot, $relative)
        $target = [System.IO.Path]::Combine($Destination, $relative)
        $folder = [System.IO.Path]::GetDirectoryName($target)
        if (-not [System.IO.Directory]::Exists($folder)) { [void][System.IO.Directory]::CreateDirectory($folder) }
        if ([System.IO.File]::Exists($target) -and (Get-SeaiaFileHashText $source) -ceq (Get-SeaiaFileHashText $target)) { continue }
        [System.IO.File]::Copy($source, $target, $true)
        $copied += 1
    }
    return $copied
}

# ------------------------------------------------------------------------------------------ configuration

function Write-SeaiaCollectorConfig {
    param([Parameter(Mandatory = $true)]$Layout, [Parameter(Mandatory = $true)][string]$PackageRoot,
          [Parameter(Mandatory = $true)][string]$ServerUrl, [bool]$CollectScriptText = $false,
          [AllowNull()][string]$ServerCertSha256 = $null, [bool]$AllowLoopbackHttp = $false)
    $exampleText = [System.IO.File]::ReadAllText([System.IO.Path]::Combine($PackageRoot, 'config\collector.example.json'), (New-Object System.Text.UTF8Encoding($false)))
    $example = ConvertFrom-Json -InputObject $exampleText
    $document = [ordered]@{}
    foreach ($property in $example.PSObject.Properties) { $document[$property.Name] = $property.Value }
    $document['server_url'] = $ServerUrl
    $document['collect_script_text'] = $CollectScriptText
    if ($AllowLoopbackHttp) { $document['allow_loopback_http'] = $true }
    if (-not [string]::IsNullOrEmpty($ServerCertSha256)) { $document['server_cert_sha256'] = $ServerCertSha256 }
    $candidate = $Layout.ConfigFile + '.candidate'
    Write-SeaiaAtomicUtf8File -Path $candidate -Text ((ConvertTo-Json -InputObject $document -Depth 4) + "`n")
    try {
        [void](Read-SeaiaCollectorConfig -Path $candidate)
        [System.IO.File]::Move($candidate, $Layout.ConfigFile)
    }
    catch {
        if ([System.IO.File]::Exists($candidate)) { [System.IO.File]::Delete($candidate) }
        throw 'config_invalid'
    }
}

# ------------------------------------------------------------------------------------------ scheduled task

function Get-SeaiaTaskDefinition {
    param([Parameter(Mandatory = $true)]$Layout, [Parameter(Mandatory = $true)][string]$AccountName)
    # The machine execution policy is respected, never overridden: no -ExecutionPolicy switch is passed.
    $powershell = [System.IO.Path]::Combine($env:SystemRoot, 'System32\WindowsPowerShell\v1.0\powershell.exe')
    $runner = [System.IO.Path]::Combine($Layout.Program, $script:SeaiaRunnerRelativePath)
    return [pscustomobject]@{
        TaskName = $script:SeaiaTaskName; TaskPath = $script:SeaiaTaskPath
        Execute = $powershell
        Arguments = '-NoProfile -NonInteractive -File "' + $runner + '"'
        UserId = $env:COMPUTERNAME + '\' + $AccountName
        MultipleInstances = 'IgnoreNew'; RestartCount = 3; RestartIntervalMinutes = 1
        ExecutionTimeLimit = 'PT0S'; StartWhenAvailable = $true; Trigger = 'AtStartup'
    }
}

function Register-SeaiaCollectorTask {
    param([Parameter(Mandatory = $true)]$Definition, [Parameter(Mandatory = $true)][System.Security.SecureString]$Secret)
    $action = New-ScheduledTaskAction -Execute $Definition.Execute -Argument $Definition.Arguments
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -RestartCount $Definition.RestartCount `
        -RestartInterval (New-TimeSpan -Minutes $Definition.RestartIntervalMinutes) -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $plain = ConvertFrom-SeaiaSecureString $Secret
    try {
        [void](Register-ScheduledTask -TaskName $Definition.TaskName -TaskPath $Definition.TaskPath -Action $action -Trigger $trigger `
            -Settings $settings -User $Definition.UserId -Password $plain -RunLevel Limited -Force)
    }
    finally { $plain = $null }
}

function Unregister-SeaiaCollectorTask {
    Unregister-ScheduledTask -TaskName $script:SeaiaTaskName -TaskPath $script:SeaiaTaskPath -Confirm:$false -ErrorAction Stop
}

function Get-SeaiaTaskInfo {
    $task = Get-ScheduledTask -TaskName $script:SeaiaTaskName -TaskPath $script:SeaiaTaskPath -ErrorAction SilentlyContinue
    if ($null -eq $task) { return [pscustomobject]@{ Exists = $false } }
    $bootTrigger = $false
    foreach ($trigger in @($task.Triggers)) { if ([string]$trigger.CimClass.CimClassName -ceq 'MSFT_TaskBootTrigger') { $bootTrigger = $true } }
    $action = @($task.Actions)[0]
    return [pscustomobject]@{
        Exists = $true; State = [string]$task.State; MultipleInstances = [string]$task.Settings.MultipleInstances
        RestartCount = [int]$task.Settings.RestartCount; ExecutionTimeLimit = [string]$task.Settings.ExecutionTimeLimit
        StartWhenAvailable = [bool]$task.Settings.StartWhenAvailable; HasBootTrigger = $bootTrigger
        UserId = [string]$task.Principal.UserId; Execute = [string]$action.Execute; Arguments = [string]$action.Arguments
    }
}

function Invoke-SeaiaTaskStart { Start-ScheduledTask -TaskName $script:SeaiaTaskName -TaskPath $script:SeaiaTaskPath -ErrorAction Stop }
function Invoke-SeaiaTaskStop { Stop-ScheduledTask -TaskName $script:SeaiaTaskName -TaskPath $script:SeaiaTaskPath -ErrorAction Stop }

function Test-SeaiaTaskPrincipalMatchesExpected {
    param([Parameter(Mandatory = $true)][string]$Actual, [Parameter(Mandatory = $true)][string]$Expected)
    if ($Actual -ceq $Expected) { return $true }
    try {
        $actualSid = (New-Object System.Security.Principal.NTAccount($Actual)).Translate([System.Security.Principal.SecurityIdentifier]).Value
        $expectedSid = (New-Object System.Security.Principal.NTAccount($Expected)).Translate([System.Security.Principal.SecurityIdentifier]).Value
        return ($actualSid -ceq $expectedSid)
    }
    catch { return $false }
}

function Test-SeaiaTaskSettings {
    param([Parameter(Mandatory = $true)]$Task, [AllowNull()]$Definition = $null)
    if (-not $Task.Exists) { return $false }
    if ($Task.MultipleInstances -cne 'IgnoreNew' -or $Task.RestartCount -lt 1 -or -not $Task.StartWhenAvailable -or -not $Task.HasBootTrigger) { return $false }
    if ($Task.ExecutionTimeLimit -cne 'PT0S' -and -not [string]::IsNullOrEmpty($Task.ExecutionTimeLimit)) { return $false }
    if ($null -ne $Definition -and (-not (Test-SeaiaTaskPrincipalMatchesExpected -Actual $Task.UserId -Expected $Definition.UserId) -or
        $Task.Execute -cne $Definition.Execute -or $Task.Arguments -cne $Definition.Arguments)) { return $false }
    return $true
}

# ------------------------------------------------------------------------------------------ lock + stop

# Independent of the scheduler: the collector's exclusive-open lock file is the authority on "running".
function Test-SeaiaLockHeld {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not [System.IO.File]::Exists($Path)) { return $false }
    try {
        $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        $stream.Dispose()
        return $false
    }
    catch [System.IO.IOException] { return $true }
}

function Wait-SeaiaLockRelease {
    param([Parameter(Mandatory = $true)][string]$LockPath, [int]$TimeoutSeconds = 30, [scriptblock]$SleepAction = { param($Milliseconds) Start-Sleep -Milliseconds $Milliseconds })
    if ($TimeoutSeconds -lt 1 -or $TimeoutSeconds -gt $script:SeaiaMaxStopTimeoutSeconds) { throw 'invalid_argument' }
    $waited = 0
    while (Test-SeaiaLockHeld -Path $LockPath) {
        if ($waited -ge ($TimeoutSeconds * 1000)) { return $false }
        & $SleepAction 500
        $waited += 500
    }
    return $true
}

function Invoke-SeaiaCollectorStart {
    param($Layout = $null)
    Assert-SeaiaAdministrator
    $task = Get-SeaiaTaskInfo
    if (-not $task.Exists) { throw 'task_missing' }
    Invoke-SeaiaPhase 'task_start_failed' { Invoke-SeaiaTaskStart }
    Write-SeaiaLifecycleLine 'START requested'
    return 0
}

function Invoke-SeaiaCollectorStop {
    param($Layout = $null, [int]$TimeoutSeconds = 30, [scriptblock]$SleepAction = { param($Milliseconds) Start-Sleep -Milliseconds $Milliseconds })
    Assert-SeaiaAdministrator
    if ($null -eq $Layout) { $Layout = Get-SeaiaLayout }
    $task = Get-SeaiaTaskInfo
    if ($task.Exists -and $task.State -ceq 'Running') { Invoke-SeaiaPhase 'task_start_failed' { Invoke-SeaiaTaskStop } }
    if (-not (Wait-SeaiaLockRelease -LockPath $Layout.LockFile -TimeoutSeconds $TimeoutSeconds -SleepAction $SleepAction)) { throw 'lock_timeout' }
    Write-SeaiaLifecycleLine 'STOP complete'
    return 0
}

# ------------------------------------------------------------------------------------------ health

function Add-SeaiaHealthResult {
    param([System.Collections.Generic.List[object]]$Results, [string]$Code, [string]$Status)
    $Results.Add([pscustomobject]@{ Code = $Code; Status = $Status })
}

function Test-SeaiaTlsDryRun {
    param([Parameter(Mandatory = $true)][uri]$ServerUri, [AllowNull()][string]$ExpectedSha256, [bool]$AllowLabFallback = $false, [int]$TimeoutMilliseconds = 5000)
    if ($ServerUri.Scheme -cne 'https') { return 'tls_not_https' }
    $client = New-Object System.Net.Sockets.TcpClient
    $stream = $null
    try {
        $pending = $client.BeginConnect($ServerUri.Host, $ServerUri.Port, $null, $null)
        if (-not $pending.AsyncWaitHandle.WaitOne($TimeoutMilliseconds)) { return 'tls_unreachable' }
        $client.EndConnect($pending)
        $callback = [System.Net.Security.RemoteCertificateValidationCallback](New-SeaiaStrictCertificateCallback $ExpectedSha256 $AllowLabFallback)
        $stream = New-Object System.Net.Security.SslStream($client.GetStream(), $false, $callback)
        $stream.AuthenticateAsClient($ServerUri.Host, $null, [System.Security.Authentication.SslProtocols]::Tls12, $true)
        return 'tls_ok'
    }
    catch [System.Net.Sockets.SocketException] { return 'tls_unreachable' }
    catch { return 'tls_failed' }
    finally {
        if ($null -ne $stream) { $stream.Dispose() }
        $client.Close()
    }
}

# Returns the list of {Code, Status}; Status is ok | degraded | unhealthy. Only fixed codes and counts leave here.
function Get-SeaiaHealthReport {
    param([Parameter(Mandatory = $true)]$Layout)
    $results = New-Object System.Collections.Generic.List[object]
    $account = $script:SeaiaAccountName

    $volumeOk = $true
    try { Assert-SeaiaLayoutVolumes -Layout $Layout } catch { $volumeOk = $false }
    if ($volumeOk) { Add-SeaiaHealthResult $results 'volume_local_ntfs' 'ok' } else { Add-SeaiaHealthResult $results 'volume_invalid' 'unhealthy' }

    $missing = 0
    foreach ($directory in (@($Layout.Program, $Layout.DataRoot, $Layout.Config, $Layout.Data, $Layout.Logs) + @($Layout.DataDirs))) {
        if (-not [System.IO.Directory]::Exists($directory)) { $missing += 1 }
    }
    if ($missing -eq 0) { Add-SeaiaHealthResult $results 'directories_present' 'ok' } else { Add-SeaiaHealthResult $results ('directories_missing_' + $missing) 'unhealthy' }

    $info = Get-SeaiaServiceAccountInfo -Name $account
    if (-not $info.Exists -or -not $info.Managed -or -not $info.Enabled) { Add-SeaiaHealthResult $results 'account_invalid' 'unhealthy' }
    elseif ($info.Members['S-1-5-32-544'] -or $info.Members['S-1-5-32-545'] -or $info.Members['S-1-5-32-555']) { Add-SeaiaHealthResult $results 'account_overprivileged' 'unhealthy' }
    elseif (-not $info.Members['S-1-5-32-573']) { Add-SeaiaHealthResult $results 'account_not_event_log_reader' 'unhealthy' }
    else { Add-SeaiaHealthResult $results 'account_ok' 'ok' }

    $aclOk = $true
    try {
        foreach ($path in (@($Layout.Data) + @($Layout.DataDirs))) { if (-not (Test-SeaiaRestrictedAcl -Path $path -ServiceIdentity $account -ServiceRights 'FullControl')) { $aclOk = $false } }
        if (-not (Test-SeaiaRestrictedAcl -Path $Layout.Program -ServiceIdentity $account -ServiceRights 'ReadAndExecute')) { $aclOk = $false }
        if (-not (Test-SeaiaRestrictedAcl -Path $Layout.Config -ServiceIdentity $account -ServiceRights 'ReadAndExecute')) { $aclOk = $false }
        if (-not (Test-SeaiaRestrictedAcl -Path $Layout.Logs -ServiceIdentity $account -ServiceRights 'Modify')) { $aclOk = $false }
    }
    catch { $aclOk = $false }
    if ($aclOk) { Add-SeaiaHealthResult $results 'acl_ok' 'ok' } else { Add-SeaiaHealthResult $results 'acl_invalid' 'unhealthy' }

    $config = $null
    try { $config = Read-SeaiaCollectorConfig -Path $Layout.ConfigFile; Add-SeaiaHealthResult $results 'config_ok' 'ok' }
    catch {
        $code = [string]$_.Exception.Message
        if (-not [regex]::IsMatch($code, '^config_[a-z_]{1,48}$')) { $code = 'config_invalid' }
        Add-SeaiaHealthResult $results $code 'unhealthy'
    }

    $tokenOk = $false
    if ([System.IO.File]::Exists($Layout.TokenFile)) { try { [void](Read-SeaiaProtectedToken -Path $Layout.TokenFile); $tokenOk = $true } catch { } }
    if ($tokenOk) { Add-SeaiaHealthResult $results 'token_present' 'ok' } else { Add-SeaiaHealthResult $results 'token_missing' 'unhealthy' }

    try {
        [void](Read-SeaiaCheckpoint -Path $Layout.Checkpoint)
        if ([System.IO.File]::Exists($Layout.Checkpoint)) { Add-SeaiaHealthResult $results 'checkpoint_ok' 'ok' }
        else { Add-SeaiaHealthResult $results 'checkpoint_first_run' 'ok' }
    }
    catch {
        if ([string]$_.Exception.Message -ceq 'checkpoint_version_unsupported') { Add-SeaiaHealthResult $results 'checkpoint_version_unsupported' 'unhealthy' }
        else { Add-SeaiaHealthResult $results 'checkpoint_corrupt' 'unhealthy' }
    }

    $usage = Get-SeaiaQueueUsage -QueuePath $Layout.Queue
    $quarantine = Get-SeaiaQueueUsage -QueuePath $Layout.Quarantine
    $queueStatus = 'ok'; $queueCode = 'queue_ok'
    if ($usage.Count -ge $script:SeaiaQueueMaxFiles -or $usage.Bytes -ge $script:SeaiaQueueMaxBytes) { $queueStatus = 'degraded'; $queueCode = 'queue_full' }
    elseif ($usage.Count -ge ($script:SeaiaQueueMaxFiles * 0.8) -or $usage.Bytes -ge ($script:SeaiaQueueMaxBytes * 0.8)) { $queueStatus = 'degraded'; $queueCode = 'queue_high' }
    Add-SeaiaHealthResult $results $queueCode $queueStatus
    if ($quarantine.Count -gt 0) { Add-SeaiaHealthResult $results 'quarantine_present' 'degraded' } else { Add-SeaiaHealthResult $results 'quarantine_empty' 'ok' }

    $task = Get-SeaiaTaskInfo
    $definition = Get-SeaiaTaskDefinition -Layout $Layout -AccountName $account
    if (-not $task.Exists) { Add-SeaiaHealthResult $results 'task_missing' 'unhealthy' }
    elseif (-not (Test-SeaiaTaskSettings -Task $task -Definition $definition)) { Add-SeaiaHealthResult $results 'task_settings_invalid' 'unhealthy' }
    elseif ($task.State -cne 'Running') { Add-SeaiaHealthResult $results 'task_not_running' 'degraded' }
    else { Add-SeaiaHealthResult $results 'task_running' 'ok' }

    $held = Test-SeaiaLockHeld -Path $Layout.LockFile
    if ($task.Exists -and $task.State -ceq 'Running' -and -not $held) { Add-SeaiaHealthResult $results 'lock_free_while_running' 'degraded' }
    elseif ($task.Exists -and $task.State -cne 'Running' -and $held) { Add-SeaiaHealthResult $results 'lock_held_while_stopped' 'degraded' }
    elseif ($held) { Add-SeaiaHealthResult $results 'lock_held' 'ok' }
    else { Add-SeaiaHealthResult $results 'lock_free' 'ok' }

    if ($null -ne $config) {
        $serviceSid = $null
        try { $serviceSid = Resolve-SeaiaSid $account } catch { }
        foreach ($channel in @($config.channels)) {
            $name = Get-SeaiaSourceName ([string]$channel)
            $state = 'unavailable'
            if ($null -ne $serviceSid) { try { $state = [string](Get-SeaiaChannelAccess -Channel ([string]$channel) -ServiceSid $serviceSid) } catch { $state = 'unavailable' } }
            if ($state -notin @('readable', 'denied', 'unavailable')) { $state = 'unavailable' }
            if ($state -ceq 'readable') { Add-SeaiaHealthResult $results ('source_' + $name + '_readable') 'ok' }
            else { Add-SeaiaHealthResult $results ('source_' + $name + '_' + $state) 'degraded' }
        }
        $tls = 'tls_failed'
        try { $tls = [string](Test-SeaiaTlsDryRun -ServerUri $config.validated_server_uri -ExpectedSha256 $config.validated_server_cert_sha256 -AllowLabFallback $config.validated_lab_certificate_fallback) }
        catch { $tls = 'tls_failed' }
        if ($tls -notin @('tls_ok', 'tls_failed', 'tls_unreachable', 'tls_not_https')) { $tls = 'tls_failed' }
        if ($tls -ceq 'tls_ok') { Add-SeaiaHealthResult $results 'tls_ok' 'ok' } else { Add-SeaiaHealthResult $results $tls 'degraded' }
    }
    return ,$results.ToArray()
}

function Get-SeaiaHealthExitCode {
    param([Parameter(Mandatory = $true)][object[]]$Results)
    if (@($Results | Where-Object { $_.Status -ceq 'unhealthy' }).Count -gt 0) { return 2 }
    if (@($Results | Where-Object { $_.Status -ceq 'degraded' }).Count -gt 0) { return 1 }
    return 0
}

function Invoke-SeaiaHealth {
    param($Layout = $null)
    Assert-SeaiaAdministrator
    if ($null -eq $Layout) { $Layout = Get-SeaiaLayout }
    $results = Get-SeaiaHealthReport -Layout $Layout
    foreach ($result in $results) { Write-SeaiaLifecycleLine ('HEALTH ' + $result.Code + ' ' + $result.Status) }
    $queue = Get-SeaiaQueueUsage -QueuePath $Layout.Queue
    $quarantine = Get-SeaiaQueueUsage -QueuePath $Layout.Quarantine
    Write-SeaiaLifecycleLine ('COUNTS queue_files=' + $queue.Count + ' queue_bytes=' + $queue.Bytes + ' quarantine_files=' + $quarantine.Count)
    $code = Get-SeaiaHealthExitCode -Results $results
    $label = 'healthy'; if ($code -eq 1) { $label = 'degraded' } elseif ($code -eq 2) { $label = 'unhealthy' }
    Write-SeaiaLifecycleLine ('SUMMARY ' + $label)
    return $code
}

# ------------------------------------------------------------------------------------------ install

function Undo-SeaiaInstall {
    param([Parameter(Mandatory = $true)]$Layout, [Parameter(Mandatory = $true)][hashtable]$Created)
    # Only what THIS run created, in reverse order. Every failure is swallowed so rollback always continues.
    if ($Created.Task) { try { Unregister-SeaiaCollectorTask } catch { } }
    if ($Created.Token) { try { Remove-SeaiaOwnedPath -Layout $Layout -Path $Layout.TokenFile } catch { } }
    if ($Created.Config) { try { Remove-SeaiaOwnedPath -Layout $Layout -Path $Layout.ConfigFile } catch { } }
    if ($Created.Membership -and -not $Created.Account) { try { Remove-SeaiaEventLogReader -Name $script:SeaiaAccountName } catch { } }
    if ($Created.BatchRight -and -not $Created.Account) { try { [void](Remove-SeaiaBatchLogonRight -Name $script:SeaiaAccountName) } catch { } }
    for ($i = $Created.Dirs.Count - 1; $i -ge 0; $i -= 1) {
        $directory = $Created.Dirs[$i]
        try {
            if ([System.IO.Directory]::Exists($directory) -and (Test-SeaiaOwnedPath -Layout $Layout -Path $directory)) {
                Assert-SeaiaNoReparsePoints -Path $directory
                [System.IO.Directory]::Delete($directory, $true)
            }
        }
        catch { }
    }
    if ($Created.Account) {
        try { [void](Remove-SeaiaBatchLogonRight -Name $script:SeaiaAccountName) } catch { }
        try { Remove-SeaiaServiceAccount -Name $script:SeaiaAccountName } catch { }
    }
    try { Remove-SeaiaEmptyBase -Layout $Layout } catch { }
}

function New-SeaiaDirectoryTracked {
    param([string]$Path, [System.Collections.Generic.List[string]]$Created)
    if (-not [System.IO.Directory]::Exists($Path)) {
        [void][System.IO.Directory]::CreateDirectory($Path)
        $Created.Add($Path)
    }
}

function Invoke-SeaiaInstall {
    param([Parameter(Mandatory = $true)][string]$PackageRoot, [Parameter(Mandatory = $true)][string]$ServerUrl,
          [bool]$CollectScriptText = $false, [AllowNull()][string]$ServerCertSha256 = $null, [bool]$AllowLoopbackHttp = $false,
          [AllowNull()][System.Security.SecureString]$EnrollmentCode = $null, $Layout = $null)
    Assert-SeaiaAdministrator
    if ($null -eq $Layout) { $Layout = Get-SeaiaLayout }
    $account = $script:SeaiaAccountName
    $created = @{ Account = $false; Membership = $false; BatchRight = $false; Dirs = (New-Object System.Collections.Generic.List[string]); Config = $false; Task = $false; Token = $false }

    # Everything that can be refused is refused BEFORE anything is created.
    Assert-SeaiaLayoutVolumes -Layout $Layout
    Assert-SeaiaPackage -PackageRoot $PackageRoot
    Invoke-SeaiaPhase 'config_invalid' { [void](Resolve-SeaiaServerUri -ServerUrl $ServerUrl -AllowLoopbackHttp $AllowLoopbackHttp) }

    $state = @{ Secret = $null }
    try {
        $info = Get-SeaiaServiceAccountInfo -Name $account
        if ($info.Exists -and -not $info.Managed) { throw 'account_failed' }
        $existingTask = Get-SeaiaTaskInfo
        $definition = Get-SeaiaTaskDefinition -Layout $Layout -AccountName $account

        Invoke-SeaiaPhase 'account_failed' {
            if (-not $info.Exists) {
                $state.Secret = New-SeaiaRandomSecret
                New-SeaiaServiceAccount -Name $account -Secret $state.Secret
                $created.Account = $true
            }
            if (-not $info.Exists -or -not $info.Members['S-1-5-32-573']) {
                Add-SeaiaEventLogReader -Name $account
                $created.Membership = $true
            }
            $created.BatchRight = [bool](Grant-SeaiaBatchLogonRight -Name $account)
        }

        Invoke-SeaiaPhase 'acl_failed' {
            foreach ($path in @($Layout.ProgramBase, $Layout.Program, $Layout.DataBase, $Layout.DataRoot, $Layout.Config, $Layout.Data) + @($Layout.DataDirs) + @($Layout.Logs)) {
                New-SeaiaDirectoryTracked -Path $path -Created $created.Dirs
            }
            Set-SeaiaRestrictedAcl -Path $Layout.Program -ServiceIdentity $account -ServiceRights 'ReadAndExecute'
            Set-SeaiaRestrictedAcl -Path $Layout.Config -ServiceIdentity $account -ServiceRights 'ReadAndExecute'
            Set-SeaiaRestrictedAcl -Path $Layout.Logs -ServiceIdentity $account -ServiceRights 'Modify'
            Set-SeaiaCollectorAcl -Path $Layout.Data -ServiceIdentity $account
            foreach ($path in $Layout.DataDirs) { Set-SeaiaCollectorAcl -Path $path -ServiceIdentity $account }
        }

        Invoke-SeaiaPhase 'copy_failed' { [void](Copy-SeaiaPackage -PackageRoot $PackageRoot -Destination $Layout.Program) }

        Invoke-SeaiaPhase 'config_invalid' {
            if ([System.IO.File]::Exists($Layout.ConfigFile)) { [void](Read-SeaiaCollectorConfig -Path $Layout.ConfigFile) }
            else {
                Write-SeaiaCollectorConfig -Layout $Layout -PackageRoot $PackageRoot -ServerUrl $ServerUrl -CollectScriptText $CollectScriptText `
                    -ServerCertSha256 $ServerCertSha256 -AllowLoopbackHttp $AllowLoopbackHttp
                $created.Config = $true
            }
        }

        # Channel access is checked, never changed. A channel the account cannot read is reported, not "fixed".
        $serviceSid = Resolve-SeaiaSid $account
        $config = Read-SeaiaCollectorConfig -Path $Layout.ConfigFile
        foreach ($channel in @($config.channels)) {
            $channelState = Get-SeaiaChannelAccess -Channel ([string]$channel) -ServiceSid $serviceSid
            Write-SeaiaLifecycleLine ('CHANNEL ' + (Get-SeaiaSourceName ([string]$channel)) + ' ' + $channelState)
        }

        Invoke-SeaiaPhase 'task_failed' {
            if (-not (Test-SeaiaTaskSettings -Task $existingTask -Definition $definition)) {
                if ($null -eq $state.Secret) {
                    $state.Secret = New-SeaiaRandomSecret
                    Reset-SeaiaServiceAccountSecret -Name $account -Secret $state.Secret
                }
                Register-SeaiaCollectorTask -Definition $definition -Secret $state.Secret
                $created.Task = (-not $existingTask.Exists)
            }
        }

        if ($null -ne $EnrollmentCode -and -not [System.IO.File]::Exists($Layout.TokenFile)) {
            Invoke-SeaiaPhase 'enroll_failed' {
                Invoke-SeaiaCollectorEnrollment -Layout $Layout -Config $config -Code $EnrollmentCode
                $created.Token = $true
            }
        }
        Write-SeaiaLifecycleLine 'INSTALL ok'
        return 0
    }
    catch {
        Undo-SeaiaInstall -Layout $Layout -Created $created
        throw
    }
    finally {
        if ($null -ne $state.Secret) { $state.Secret.Dispose() }
        $state.Secret = $null
    }
}

# ------------------------------------------------------------------------------------------ enrollment

# The enrollment code arrives as a SecureString and the token is saved through the existing protected-token
# functions (DPAPI LocalMachine scope: the admin who enrolls is not the service account, so CurrentUser would
# make the token unreadable to the service; the strict data ACL is the compensating control). Neither the
# code nor the token is ever printed, logged or returned.
function Invoke-SeaiaCollectorEnrollment {
    param([Parameter(Mandatory = $true)]$Layout, [Parameter(Mandatory = $true)]$Config, [Parameter(Mandatory = $true)][System.Security.SecureString]$Code)
    $plain = ConvertFrom-SeaiaSecureString $Code
    $client = $null
    try {
        $handler = New-SeaiaHttpHandler -UseSystemProxy $Config.validated_use_system_proxy -ExpectedSha256 $Config.validated_server_cert_sha256 `
            -AllowPinnedUntrustedLabCertificate $Config.validated_lab_certificate_fallback
        $client = New-Object System.Net.Http.HttpClient -ArgumentList (,$handler)
        $client.Timeout = [TimeSpan]::FromSeconds(30)
        [void](Invoke-SeaiaEnrollment -Client $client -ServerUri $Config.validated_server_uri -EnrollmentCode $plain `
            -CollectorVersion '1.0.0' -TokenPath $Layout.TokenFile -Scope LocalMachine)
    }
    finally {
        $plain = $null
        if ($null -ne $client) { $client.Dispose() }
    }
}

function Invoke-SeaiaRegister {
    param([Parameter(Mandatory = $true)][System.Security.SecureString]$Code, $Layout = $null)
    Assert-SeaiaAdministrator
    if ($null -eq $Layout) { $Layout = Get-SeaiaLayout }
    if (-not [System.IO.File]::Exists($Layout.ConfigFile)) { throw 'not_installed' }
    if ([System.IO.File]::Exists($Layout.TokenFile)) { Write-SeaiaLifecycleLine 'REGISTER already_enrolled'; return 0 }
    $config = Invoke-SeaiaPhase 'config_invalid' { Read-SeaiaCollectorConfig -Path $Layout.ConfigFile }
    Invoke-SeaiaPhase 'enroll_failed' { Invoke-SeaiaCollectorEnrollment -Layout $Layout -Config $config -Code $Code }
    Write-SeaiaLifecycleLine 'REGISTER ok'
    return 0
}

# ------------------------------------------------------------------------------------------ upgrade, restore, uninstall

function Assert-SeaiaCheckpointSupported {
    param([Parameter(Mandatory = $true)]$Layout)
    try { [void](Read-SeaiaCheckpoint -Path $Layout.Checkpoint) }
    catch {
        if ([string]$_.Exception.Message -ceq 'checkpoint_version_unsupported') { throw 'checkpoint_version_unsupported' }
        throw 'checkpoint_corrupt'
    }
}

function Switch-SeaiaProgramDirectories {
    param([Parameter(Mandatory = $true)]$Layout, [Parameter(Mandatory = $true)][string]$Incoming)
    # Directory renames on one NTFS volume: the program folder is either the old or the new version, never half.
    foreach ($path in @($Layout.Failed)) { if ([System.IO.Directory]::Exists($path)) { Remove-SeaiaOwnedPath -Layout $Layout -Path $path } }
    [System.IO.Directory]::Move($Layout.Program, $Layout.Failed)
    try { [System.IO.Directory]::Move($Incoming, $Layout.Program) }
    catch { [System.IO.Directory]::Move($Layout.Failed, $Layout.Program); throw 'copy_failed' }
}

function Invoke-SeaiaVerifiedStart {
    param([Parameter(Mandatory = $true)]$Layout, [scriptblock]$SleepAction = { param($Milliseconds) Start-Sleep -Milliseconds $Milliseconds })
    try { Invoke-SeaiaTaskStart } catch { return 2 }
    & $SleepAction 3000
    return (Get-SeaiaHealthExitCode -Results (Get-SeaiaHealthReport -Layout $Layout))
}

function Invoke-SeaiaUpgrade {
    param([Parameter(Mandatory = $true)][string]$PackageRoot, $Layout = $null,
          [int]$TimeoutSeconds = 30, [scriptblock]$SleepAction = { param($Milliseconds) Start-Sleep -Milliseconds $Milliseconds })
    Assert-SeaiaAdministrator
    if ($null -eq $Layout) { $Layout = Get-SeaiaLayout }
    if (-not [System.IO.Directory]::Exists($Layout.Program) -or -not [System.IO.File]::Exists($Layout.ConfigFile)) { throw 'not_installed' }
    Assert-SeaiaPackage -PackageRoot $PackageRoot
    Assert-SeaiaCheckpointSupported -Layout $Layout           # fail closed BEFORE anything is stopped or changed

    [void](Invoke-SeaiaCollectorStop -Layout $Layout -TimeoutSeconds $TimeoutSeconds -SleepAction $SleepAction)
    if ([System.IO.Directory]::Exists($Layout.Staging)) { Remove-SeaiaOwnedPath -Layout $Layout -Path $Layout.Staging }
    [void][System.IO.Directory]::CreateDirectory($Layout.Staging)
    try {
        Set-SeaiaRestrictedAcl -Path $Layout.Staging -ServiceIdentity $script:SeaiaAccountName -ServiceRights 'ReadAndExecute'
        [void](Copy-SeaiaPackage -PackageRoot $PackageRoot -Destination $Layout.Staging)
        # keep the running version as Collector.previous, then swap the new one in
        if ([System.IO.Directory]::Exists($Layout.Previous)) { Remove-SeaiaOwnedPath -Layout $Layout -Path $Layout.Previous }
        Switch-SeaiaProgramDirectories -Layout $Layout -Incoming $Layout.Staging
        [System.IO.Directory]::Move($Layout.Failed, $Layout.Previous)
    }
    catch {
        if ([System.IO.Directory]::Exists($Layout.Staging)) { try { Remove-SeaiaOwnedPath -Layout $Layout -Path $Layout.Staging } catch { } }
        [void](Invoke-SeaiaVerifiedStart -Layout $Layout -SleepAction $SleepAction)
        throw 'copy_failed'
    }

    $status = Invoke-SeaiaVerifiedStart -Layout $Layout -SleepAction $SleepAction
    if ($status -lt 2) { Write-SeaiaLifecycleLine ('UPGRADE ok health=' + $status); return 0 }

    # Verification failed: stop, put the previous program back, restart. Config and data were never touched.
    Write-SeaiaLifecycleLine 'UPGRADE verification_failed'
    try { [void](Invoke-SeaiaCollectorStop -Layout $Layout -TimeoutSeconds $TimeoutSeconds -SleepAction $SleepAction) } catch { }
    [System.IO.Directory]::Move($Layout.Program, $Layout.Failed)
    [System.IO.Directory]::Move($Layout.Previous, $Layout.Program)
    Remove-SeaiaOwnedPath -Layout $Layout -Path $Layout.Failed
    [void](Invoke-SeaiaVerifiedStart -Layout $Layout -SleepAction $SleepAction)
    Write-SeaiaLifecycleLine 'UPGRADE rolled_back'
    throw 'upgrade_rolled_back'
}

function Invoke-SeaiaRestore {
    param($Layout = $null, [int]$TimeoutSeconds = 30, [scriptblock]$SleepAction = { param($Milliseconds) Start-Sleep -Milliseconds $Milliseconds })
    Assert-SeaiaAdministrator
    if ($null -eq $Layout) { $Layout = Get-SeaiaLayout }
    if (-not [System.IO.Directory]::Exists($Layout.Program)) { throw 'not_installed' }
    if (-not [System.IO.Directory]::Exists($Layout.Previous)) { throw 'no_previous_version' }
    Assert-SeaiaCheckpointSupported -Layout $Layout
    [void](Invoke-SeaiaCollectorStop -Layout $Layout -TimeoutSeconds $TimeoutSeconds -SleepAction $SleepAction)
    if ([System.IO.Directory]::Exists($Layout.Failed)) { Remove-SeaiaOwnedPath -Layout $Layout -Path $Layout.Failed }
    [System.IO.Directory]::Move($Layout.Program, $Layout.Failed)
    [System.IO.Directory]::Move($Layout.Previous, $Layout.Program)
    Remove-SeaiaOwnedPath -Layout $Layout -Path $Layout.Failed
    $status = Invoke-SeaiaVerifiedStart -Layout $Layout -SleepAction $SleepAction
    Write-SeaiaLifecycleLine ('RESTORE done health=' + $status)
    if ($status -ge 2) { return 2 }
    return 0
}

function Invoke-SeaiaUninstall {
    param([bool]$KeepData = $false, $Layout = $null, [int]$TimeoutSeconds = 30,
          [scriptblock]$SleepAction = { param($Milliseconds) Start-Sleep -Milliseconds $Milliseconds })
    Assert-SeaiaAdministrator
    if ($null -eq $Layout) { $Layout = Get-SeaiaLayout }
    # Data is never removed until the task is stopped and the collector's lock is released.
    $task = Get-SeaiaTaskInfo
    if ($task.Exists -and $task.State -ceq 'Running') { Invoke-SeaiaPhase 'task_failed' { Invoke-SeaiaTaskStop } }
    if (-not (Wait-SeaiaLockRelease -LockPath $Layout.LockFile -TimeoutSeconds $TimeoutSeconds -SleepAction $SleepAction)) { throw 'lock_timeout' }
    if ($task.Exists) { Invoke-SeaiaPhase 'task_failed' { Unregister-SeaiaCollectorTask } }

    foreach ($path in @($Layout.Program, $Layout.Previous, $Layout.Staging, $Layout.Failed)) { Remove-SeaiaOwnedPath -Layout $Layout -Path $path }
    if (-not $KeepData) { Remove-SeaiaOwnedPath -Layout $Layout -Path $Layout.DataRoot }
    Invoke-SeaiaPhase 'account_failed' {
        $accountInfo = Get-SeaiaServiceAccountInfo -Name $script:SeaiaAccountName
        if ($accountInfo.Exists -and $accountInfo.Managed) { [void](Remove-SeaiaBatchLogonRight -Name $script:SeaiaAccountName) }
        Remove-SeaiaServiceAccount -Name $script:SeaiaAccountName
    }
    Remove-SeaiaEmptyBase -Layout $Layout
    if ($KeepData) { Write-SeaiaLifecycleLine 'UNINSTALL ok data_kept' } else { Write-SeaiaLifecycleLine 'UNINSTALL ok' }
    return 0
}
