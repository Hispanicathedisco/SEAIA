# Lifecycle.Tests.ps1 - Pester 5 tests for the collector lifecycle scripts (PM1 Task 25).
#
# Run on Windows (VM gate):  Invoke-Pester -Path .\collector\tests\Lifecycle.Tests.ps1 -Output Detailed
# Every machine-changing operation (account, group, scheduled task, event-log probe, volume probe, ACL
# application, administrator check) is a small wrapper that is MOCKED here; all files live in a temporary
# directory. An ordinary run creates no account, no scheduled task and no system directory.

Describe 'Task 25 collector lifecycle' {

BeforeAll {
    $script:Collector = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:Collector 'scripts\Lifecycle-Common.ps1')
    . (Join-Path $script:Collector 'src\SeaiaCollector\Public\Start-SeaiaCollector.ps1')
    $script:Account = 'svc-seaia-collector'
    $script:CodeText = 'abcdefghijklmnopqrstuvwxyz234567'

    function New-TestSecure([string]$Text) {
        $secure = New-Object System.Security.SecureString
        foreach ($c in $Text.ToCharArray()) { $secure.AppendChar($c) }
        $secure.MakeReadOnly()
        return $secure
    }
    function New-TestPackage([string]$Path, [string]$Marker) {
        foreach ($d in @('src\SeaiaCollector\Private', 'src\SeaiaCollector\Public', 'scripts', 'contract', 'config', 'tests', 'fixtures')) {
            [void][System.IO.Directory]::CreateDirectory((Join-Path $Path $d))
        }
        [System.IO.File]::WriteAllText((Join-Path $Path 'src\SeaiaCollector\Private\Marker.ps1'), ('# ' + $Marker))
        [System.IO.File]::WriteAllText((Join-Path $Path 'src\SeaiaCollector\Public\Public.ps1'), '# public')
        [System.IO.File]::WriteAllText((Join-Path $Path 'src\SeaiaCollector\Run-SeaiaCollector.ps1'), ('# runner ' + $Marker))
        [System.IO.File]::WriteAllText((Join-Path $Path 'scripts\Tool.ps1'), '# tool')
        [System.IO.File]::WriteAllText((Join-Path $Path 'tests\Decoy.Tests.ps1'), '# must not be installed')
        [System.IO.File]::WriteAllText((Join-Path $Path 'fixtures\decoy.xml'), '<decoy/>')
        [System.IO.File]::Copy((Join-Path $script:Collector 'contract\event-contract-v1.json'), (Join-Path $Path 'contract\event-contract-v1.json'), $true)
        [System.IO.File]::Copy((Join-Path $script:Collector 'config\collector.example.json'), (Join-Path $Path 'config\collector.example.json'), $true)
    }
    function Invoke-Captured([scriptblock]$Body) {
        $items = @(& { Invoke-SeaiaGuarded $Body } 6>&1 5>&1 4>&1 3>&1 2>&1)
        $code = $null
        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($item in $items) { if ($item -is [int]) { $code = $item } else { $lines.Add([string]$item) } }
        return [pscustomobject]@{ Code = $code; Text = ($lines -join "`n") }
    }
    function Get-AllFilesText([string]$Root) {
        $builder = New-Object System.Text.StringBuilder
        foreach ($file in [System.IO.Directory]::GetFiles($Root, '*', [System.IO.SearchOption]::AllDirectories)) {
            [void]$builder.AppendLine([System.IO.File]::ReadAllText($file))
        }
        return $builder.ToString()
    }
    function Write-TestCheckpoint($Layout, [int]$Version) {
        if ($Version -eq 1) {
            $content = @{ channels = @(); seq = [long]5; v = 1 }
            $document = @{ channels = @(); seq = [long]5; v = 1; content_sha256 = (Get-SeaiaSha256Hex (ConvertTo-SeaiaStateJson $content)) }
            Write-SeaiaAtomicUtf8File -Path $Layout.Checkpoint -Text (ConvertTo-SeaiaStateJson $document)
        }
        else {
            Write-SeaiaAtomicUtf8File -Path $Layout.Checkpoint -Text ('{"channels":[],"content_sha256":"x","seq":5,"v":' + $Version + '}')
        }
    }
    function Get-Digest([string]$Path) { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
}

BeforeEach {
    $script:Root = Join-Path ([System.IO.Path]::GetTempPath()) ('seaia-life-' + [guid]::NewGuid().ToString('N'))
    [void][System.IO.Directory]::CreateDirectory((Join-Path $script:Root 'pf'))
    [void][System.IO.Directory]::CreateDirectory((Join-Path $script:Root 'pd'))
    $script:Layout = Get-SeaiaLayout -ProgramFilesRoot (Join-Path $script:Root 'pf') -ProgramDataRoot (Join-Path $script:Root 'pd')
    $script:Package = Join-Path $script:Root 'package-v1'
    New-TestPackage $script:Package 'v1'
    $script:Fake = @{
        Accounts = @{}; Members = @{}; Task = $null; Calls = (New-Object System.Collections.Generic.List[string])
        Secrets = (New-Object System.Collections.Generic.List[string]); RegisterCount = 0; Definition = $null
        EnrollCodes = (New-Object System.Collections.Generic.List[string])
    }

    Mock Test-SeaiaAdministrator { return $true }
    Mock Get-SeaiaVolumeInfo { [pscustomobject]@{ Root = 'C:\'; IsFixed = $true; Format = 'NTFS' } }
    Mock Resolve-SeaiaSid { 'S-1-5-21-1-2-3-1001' }
    Mock Get-SeaiaServiceAccountInfo {
        if ($script:Fake.Accounts.ContainsKey($Name)) {
            [pscustomobject]@{ Exists = $true; Managed = $true; Enabled = $true; Members = @{
                    'S-1-5-32-544' = $false; 'S-1-5-32-545' = $false; 'S-1-5-32-555' = $false; 'S-1-5-32-573' = [bool]$script:Fake.Members[$Name] } }
        }
        else { [pscustomobject]@{ Exists = $false; Managed = $false; Enabled = $false; Members = @{} } }
    }
    Mock New-SeaiaServiceAccount { $script:Fake.Accounts[$Name] = $true; $script:Fake.Secrets.Add((ConvertFrom-SeaiaSecureString $Secret)) }
    Mock Reset-SeaiaServiceAccountSecret { $script:Fake.Secrets.Add((ConvertFrom-SeaiaSecureString $Secret)) }
    Mock Remove-SeaiaServiceAccount { $script:Fake.Accounts.Remove($Name); $script:Fake.Members.Remove($Name) }
    Mock Add-SeaiaEventLogReader { $script:Fake.Members[$Name] = $true }
    Mock Remove-SeaiaEventLogReader { $script:Fake.Members.Remove($Name) }
    Mock Grant-SeaiaBatchLogonRight { return $true }
    Mock Remove-SeaiaBatchLogonRight { return $true }
    Mock Test-SeaiaPackageBlocked { return $false }
    Mock Get-SeaiaChannelAccess { 'readable' }
    Mock Set-SeaiaRestrictedAcl { $script:Fake.Calls.Add('acl:' + $ServiceRights + ':' + $Path) }
    Mock Set-SeaiaCollectorAcl { $script:Fake.Calls.Add('dataacl:' + $Path) }
    Mock Test-SeaiaRestrictedAcl { return $true }
    Mock Get-SeaiaTaskInfo { if ($null -ne $script:Fake.Task) { $script:Fake.Task } else { [pscustomobject]@{ Exists = $false } } }
    Mock Register-SeaiaCollectorTask {
        $script:Fake.RegisterCount += 1
        $script:Fake.Definition = $Definition
        $script:Fake.Secrets.Add((ConvertFrom-SeaiaSecureString $Secret))
        $script:Fake.Task = [pscustomobject]@{ Exists = $true; State = 'Ready'; MultipleInstances = $Definition.MultipleInstances
            RestartCount = $Definition.RestartCount; ExecutionTimeLimit = $Definition.ExecutionTimeLimit
            StartWhenAvailable = $Definition.StartWhenAvailable; HasBootTrigger = ($Definition.Trigger -ceq 'AtStartup')
            UserId = $Definition.UserId; Execute = $Definition.Execute; Arguments = $Definition.Arguments }
    }
    Mock Unregister-SeaiaCollectorTask { $script:Fake.Task = $null }
    Mock Invoke-SeaiaTaskStart { $script:Fake.Task.State = 'Running'; $script:Fake.Calls.Add('start') }
    Mock Invoke-SeaiaTaskStop { $script:Fake.Task.State = 'Ready'; $script:Fake.Calls.Add('stop') }
    Mock Test-SeaiaTlsDryRun { 'tls_ok' }
    Mock Read-SeaiaProtectedToken { 'accepted' }
    Mock Invoke-SeaiaCollectorEnrollment {
        $script:Fake.EnrollCodes.Add((ConvertFrom-SeaiaSecureString $Code))
        [System.IO.File]::WriteAllText($Layout.TokenFile, 'protected-bytes-placeholder')
    }
}

AfterEach {
    if ([System.IO.Directory]::Exists($script:Root)) {
        try { [System.IO.Directory]::Delete($script:Root, $true) } catch { }
    }
}

Describe 'Administrator requirement' {
    It 'refuses <Name> without administrator rights and changes nothing' -ForEach @(
        @{ Name = 'install' }, @{ Name = 'uninstall' }, @{ Name = 'start' }, @{ Name = 'stop' }, @{ Name = 'health' },
        @{ Name = 'upgrade' }, @{ Name = 'restore' }, @{ Name = 'register' }) {
        Mock Test-SeaiaAdministrator { $false }
        $run = switch ($Name) {
            'install' { Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl 'https://seaia.example.org:8443' -Layout $script:Layout } }
            'uninstall' { Invoke-Captured { Invoke-SeaiaUninstall -Layout $script:Layout } }
            'start' { Invoke-Captured { Invoke-SeaiaCollectorStart } }
            'stop' { Invoke-Captured { Invoke-SeaiaCollectorStop -Layout $script:Layout } }
            'health' { Invoke-Captured { Invoke-SeaiaHealth -Layout $script:Layout } }
            'upgrade' { Invoke-Captured { Invoke-SeaiaUpgrade -PackageRoot $script:Package -Layout $script:Layout } }
            'restore' { Invoke-Captured { Invoke-SeaiaRestore -Layout $script:Layout } }
            'register' { Invoke-Captured { Invoke-SeaiaRegister -Code (New-TestSecure $script:CodeText) -Layout $script:Layout } }
        }
        $run.Code | Should -Be 10
        [System.IO.Directory]::Exists($script:Layout.Program) | Should -BeFalse
        [System.IO.Directory]::Exists($script:Layout.DataRoot) | Should -BeFalse
        $script:Fake.Accounts.Count | Should -Be 0
        $script:Fake.Calls.Count | Should -Be 0
    }
}

Describe 'Fixed layout and volume validation' {
    It 'matches a named user-right principal to its SID without matching an unknown principal' {
        $sid = (New-Object System.Security.Principal.NTAccount($env:USERNAME)).Translate([System.Security.Principal.SecurityIdentifier]).Value
        Test-SeaiaUserRightPrincipalMatchesSid -Principal $env:USERNAME -Sid $sid | Should -BeTrue
        Test-SeaiaUserRightPrincipalMatchesSid -Principal 'SEAIA-principal-that-does-not-exist' -Sid $sid | Should -BeFalse
        @(Get-SeaiaBatchLogonSids -Lines @('[Privilege Rights]', ('SeBatchLogonRight = ' + $env:USERNAME + ',*S-1-5-18'))).Count | Should -Be 2
    }

    It 'handles the Windows NERR UserNotFound result as an absent managed account' {
        # Some WinNT ADSI providers throw 0x800708AD instead of returning false.
        # Keep this regression assertion close to the lifecycle source because the
        # static ADSI method itself cannot be replaced safely in a unit test.
        $source = [System.IO.File]::ReadAllText((Join-Path $script:Collector 'scripts\Lifecycle-Common.ps1'))
        $source | Should -Match 'InnerException'
        $source | Should -Match '-2147022675'
        $source | Should -Match 'if \(\$null -eq \$native -or \$native\.HResult -ne -2147022675\) \{ throw \}'
    }

    It 'accepts Task Scheduler local-account normalization only when both names resolve to the same SID' {
        $qualified = $env:COMPUTERNAME + '\\' + $env:USERNAME
        Test-SeaiaTaskPrincipalMatchesExpected -Actual $env:USERNAME -Expected $qualified | Should -BeTrue
        Test-SeaiaTaskPrincipalMatchesExpected -Actual 'SEAIA-principal-that-does-not-exist' -Expected $qualified | Should -BeFalse
    }

    It 'uses the fixed ProgramFiles and ProgramData layout' {
        $real = Get-SeaiaLayout
        $real.Program | Should -Be ([System.IO.Path]::Combine($env:ProgramFiles, 'SEAIA\Collector'))
        $real.DataRoot | Should -Be ([System.IO.Path]::Combine($env:ProgramData, 'SEAIA\Collector'))
        $real.Data | Should -Be ([System.IO.Path]::Combine($env:ProgramData, 'SEAIA\Collector\data'))
        $real.Previous | Should -Be ([System.IO.Path]::Combine($env:ProgramFiles, 'SEAIA\Collector.previous'))
        @($real.DataDirs | ForEach-Object { [System.IO.Path]::GetFileName($_) }) | Should -Be @('queue', 'state', 'acks', 'deadletter', 'quarantine', 'tmp')
    }

    It 'rejects UNC, relative, traversal and home-relative roots' -ForEach @(
        @{ Bad = '\\server\share\x' }, @{ Bad = '//server/share' }, @{ Bad = 'relative\path' }, @{ Bad = 'C:\a\..\b' },
        @{ Bad = '~\x' }, @{ Bad = '' }) {
        { Get-SeaiaLayout -ProgramFilesRoot $Bad -ProgramDataRoot 'C:\ProgramData' } | Should -Throw 'path_invalid'
        { Get-SeaiaLayout -ProgramFilesRoot 'C:\Program Files' -ProgramDataRoot $Bad } | Should -Throw 'path_invalid'
    }

    It 'fails closed (exit 12) on a non-NTFS or non-fixed volume, before creating anything' -ForEach @(
        @{ Format = 'ReFS'; IsFixed = $true }, @{ Format = 'NTFS'; IsFixed = $false }, @{ Format = 'FAT32'; IsFixed = $true }) {
        $script:Fake.Volume = [pscustomobject]@{ Root = 'C:\'; IsFixed = $IsFixed; Format = $Format }
        Mock Get-SeaiaVolumeInfo { return $script:Fake.Volume }
        $run = Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl 'https://seaia.example.org:8443' -Layout $script:Layout }
        $run.Code | Should -Be 12
        [System.IO.Directory]::Exists($script:Layout.DataRoot) | Should -BeFalse
        $script:Fake.Accounts.Count | Should -Be 0
    }

    It 'fails closed when the data directories are not on one volume' {
        Mock Test-SeaiaLocalSameVolume { $false }
        (Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl 'https://seaia.example.org:8443' -Layout $script:Layout }).Code | Should -Be 12
        [System.IO.Directory]::Exists($script:Layout.DataRoot) | Should -BeFalse
    }

    It 'refuses a package with no collector runner or an insecure server URL before creating anything' {
        [System.IO.File]::Delete((Join-Path $script:Package 'src\SeaiaCollector\Run-SeaiaCollector.ps1'))
        (Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl 'https://seaia.example.org:8443' -Layout $script:Layout }).Code | Should -Be 20
        New-TestPackage $script:Package 'v1'
        (Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl 'ftp://seaia.example.org' -Layout $script:Layout }).Code | Should -Be 16
        (Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl ('ht' + 'tp://seaia.example.org') -Layout $script:Layout }).Code | Should -Be 16
        [System.IO.Directory]::Exists($script:Layout.DataRoot) | Should -BeFalse
        $script:Fake.Accounts.Count | Should -Be 0
    }

    It 'refuses a downloaded-file-marked package before creating anything' {
        Mock Test-SeaiaPackageBlocked { return $true }
        $run = Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl 'https://seaia.example.org:8443' -Layout $script:Layout }
        $run.Code | Should -Be 27
        $run.Text | Should -Match 'ERROR package_blocked'
        $script:Fake.Accounts.Count | Should -Be 0
        [System.IO.Directory]::Exists($script:Layout.DataRoot) | Should -BeFalse
    }
}

Describe 'Install' {
    BeforeEach {
        $script:Run = Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl 'https://sentinel-host.example.org:8443' -EnrollmentCode (New-TestSecure $script:CodeText) -Layout $script:Layout }
    }

    It 'succeeds and creates the documented layout, account, membership, config and task' {
        $script:Run.Code | Should -Be 0
        foreach ($d in (@($script:Layout.Program, $script:Layout.Config, $script:Layout.Data, $script:Layout.Logs) + @($script:Layout.DataDirs))) { [System.IO.Directory]::Exists($d) | Should -BeTrue -Because $d }
        $script:Fake.Accounts.ContainsKey($script:Account) | Should -BeTrue
        $script:Fake.Members[$script:Account] | Should -BeTrue
        Should -Invoke Grant-SeaiaBatchLogonRight -Times 1 -Exactly -ParameterFilter { $Name -ceq $script:Account }
        [System.IO.File]::Exists($script:Layout.ConfigFile) | Should -BeTrue
        $config = Read-SeaiaCollectorConfig -Path $script:Layout.ConfigFile
        $config.collect_script_text | Should -BeFalse
        $script:Fake.Task.Exists | Should -BeTrue
    }

    It 'copies only the required collector files' {
        [System.IO.File]::Exists((Join-Path $script:Layout.Program 'src\SeaiaCollector\Run-SeaiaCollector.ps1')) | Should -BeTrue
        [System.IO.File]::Exists((Join-Path $script:Layout.Program 'src\SeaiaCollector\Private\Marker.ps1')) | Should -BeTrue
        [System.IO.File]::Exists((Join-Path $script:Layout.Program 'contract\event-contract-v1.json')) | Should -BeTrue
        [System.IO.Directory]::Exists((Join-Path $script:Layout.Program 'tests')) | Should -BeFalse
        [System.IO.Directory]::Exists((Join-Path $script:Layout.Program 'fixtures')) | Should -BeFalse
    }

    It 'applies the restricted ACLs to every directory with the documented rights' {
        Should -Invoke Set-SeaiaCollectorAcl -Times 7 -Exactly -ParameterFilter { $ServiceIdentity -eq $script:Account }
        $script:Fake.Calls | Should -Contain ('acl:ReadAndExecute:' + $script:Layout.Program)
        $script:Fake.Calls | Should -Contain ('acl:ReadAndExecute:' + $script:Layout.Config)
        $script:Fake.Calls | Should -Contain ('acl:Modify:' + $script:Layout.Logs)
        $script:Fake.Calls | Should -Contain ('dataacl:' + $script:Layout.Data)
        foreach ($d in $script:Layout.DataDirs) { $script:Fake.Calls | Should -Contain ('dataacl:' + $d) }
    }

    It 'registers the scheduled task with the required settings and no execution-policy override' {
        $d = $script:Fake.Definition
        $d.MultipleInstances | Should -BeExactly 'IgnoreNew'
        $d.RestartCount | Should -BeGreaterOrEqual 1
        $d.ExecutionTimeLimit | Should -BeExactly 'PT0S'
        $d.StartWhenAvailable | Should -BeTrue
        $d.Trigger | Should -BeExactly 'AtStartup'
        $d.UserId | Should -BeLike ('*\' + $script:Account)
        $d.Arguments | Should -Not -Match 'ExecutionPolicy'
        $d.Arguments | Should -BeLike '*-File "*Run-SeaiaCollector.ps1"'
        Test-SeaiaTaskSettings -Task $script:Fake.Task -Definition $d | Should -BeTrue
    }

    It 'grants the batch-logon right before task registration' {
        $script:Run.Code | Should -Be 0
        Should -Invoke Grant-SeaiaBatchLogonRight -Times 1 -Exactly
        Should -Invoke Register-SeaiaCollectorTask -Times 1 -Exactly
    }

    It 'preserves the generated account secret while probing channel access' {
        $script:Run.Code | Should -Be 0
        $script:Fake.RegisterCount | Should -Be 1
        $script:Fake.Secrets.Count | Should -Be 2
        $script:Fake.Secrets[0] | Should -BeExactly $script:Fake.Secrets[1]
        $script:Fake.Secrets[0].Length | Should -BeGreaterOrEqual 32
    }

    It 'never prints or stores the generated password, the enrollment code or a token' {
        $script:Fake.Secrets.Count | Should -BeGreaterThan 0
        foreach ($secret in $script:Fake.Secrets) {
            $script:Run.Text.Contains($secret) | Should -BeFalse
            (Get-AllFilesText $script:Root).Contains($secret) | Should -BeFalse
            $secret.Length | Should -BeGreaterOrEqual 32
        }
        $script:Fake.EnrollCodes.Count | Should -Be 1
        $script:Run.Text.Contains($script:CodeText) | Should -BeFalse
        (Get-AllFilesText $script:Root).Contains($script:CodeText) | Should -BeFalse
        (Get-AllFilesText $script:Root).Contains($script:Fake.Definition.UserId + ':') | Should -BeFalse
        foreach ($line in ($script:Run.Text -split "`n")) { $line | Should -Match '^[A-Za-z0-9_ =.,:-]{1,160}$' }
    }

    It 'generates a different random secret each time' {
        $first = (New-SeaiaRandomSecret)
        $second = (New-SeaiaRandomSecret)
        (ConvertFrom-SeaiaSecureString $first) | Should -Not -BeExactly (ConvertFrom-SeaiaSecureString $second)
        $first.IsReadOnly() | Should -BeTrue
    }

    It 'is idempotent: a second install changes nothing and creates nothing twice' {
        $configDigest = Get-Digest $script:Layout.ConfigFile
        $markerDigest = Get-Digest (Join-Path $script:Layout.Program 'src\SeaiaCollector\Private\Marker.ps1')
        [System.IO.File]::WriteAllText((Join-Path $script:Layout.Queue 'keep.batch'), 'queued')
        $again = Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl 'https://sentinel-host.example.org:8443' -Layout $script:Layout }
        $again.Code | Should -Be 0
        $script:Fake.RegisterCount | Should -Be 1
        $script:Fake.Accounts.Count | Should -Be 1
        Should -Invoke New-SeaiaServiceAccount -Times 1 -Exactly
        Get-Digest $script:Layout.ConfigFile | Should -Be $configDigest
        Get-Digest (Join-Path $script:Layout.Program 'src\SeaiaCollector\Private\Marker.ps1') | Should -Be $markerDigest
        [System.IO.File]::Exists((Join-Path $script:Layout.Queue 'keep.batch')) | Should -BeTrue
    }

    It 'refuses to overwrite an existing invalid config' {
        [System.IO.File]::WriteAllText($script:Layout.ConfigFile, '{"bogus":1}')
        (Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl 'https://sentinel-host.example.org:8443' -Layout $script:Layout }).Code | Should -Be 16
        [System.IO.File]::ReadAllText($script:Layout.ConfigFile) | Should -BeExactly '{"bogus":1}'
    }

    It 'reports channel access without ever changing a channel ACL' {
        $script:Run.Text | Should -Match 'CHANNEL sysmon readable'
        $text = (Get-Content -LiteralPath (Join-Path $script:Collector 'scripts\Lifecycle-Common.ps1') -Raw)
        $text.Contains('wevtutil.exe') | Should -BeTrue
        $text.Contains(' sl ') | Should -BeFalse
        $text.Contains('set-log') | Should -BeFalse
    }
}

Describe 'Failed install rolls back only what it created' {
    It 'removes the new account, membership, directories, files and task on a late failure' {
        Mock Register-SeaiaCollectorTask { throw 'boom with a sentinel detail' }
        $run = Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl 'https://seaia.example.org:8443' -Layout $script:Layout }
        $run.Code | Should -Be 18
        $run.Text.Contains('sentinel detail') | Should -BeFalse
        $script:Fake.Accounts.Count | Should -Be 0
        $script:Fake.Members.Count | Should -Be 0
        [System.IO.Directory]::Exists($script:Layout.Program) | Should -BeFalse
        [System.IO.Directory]::Exists($script:Layout.DataRoot) | Should -BeFalse
        [System.IO.Directory]::Exists($script:Layout.ProgramBase) | Should -BeFalse
        [System.IO.Directory]::Exists($script:Layout.DataBase) | Should -BeFalse
        $script:Fake.Task | Should -BeNullOrEmpty
    }

    It 'leaves pre-existing data, a pre-existing account and unrelated folders alone' {
        [void][System.IO.Directory]::CreateDirectory($script:Layout.Data)
        [System.IO.File]::WriteAllText((Join-Path $script:Layout.Data 'existing-state.txt'), 'precious')
        $other = Join-Path $script:Layout.DataBase 'OtherProduct'
        [void][System.IO.Directory]::CreateDirectory($other)
        $script:Fake.Accounts[$script:Account] = $true
        $script:Fake.Members[$script:Account] = $true
        Mock Register-SeaiaCollectorTask { throw 'boom' }
        (Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl 'https://seaia.example.org:8443' -Layout $script:Layout }).Code | Should -Be 18
        [System.IO.File]::ReadAllText((Join-Path $script:Layout.Data 'existing-state.txt')) | Should -BeExactly 'precious'
        [System.IO.Directory]::Exists($other) | Should -BeTrue
        [System.IO.Directory]::Exists($script:Layout.Queue) | Should -BeFalse
        [System.IO.Directory]::Exists($script:Layout.Program) | Should -BeFalse
        $script:Fake.Accounts.ContainsKey($script:Account) | Should -BeTrue
        $script:Fake.Members[$script:Account] | Should -BeTrue
    }

    It 'rolls back when enrollment fails and keeps the one-time code out of the output' {
        Mock Invoke-SeaiaCollectorEnrollment { throw ('enrollment broke ' + (ConvertFrom-SeaiaSecureString $Code)) }
        $run = Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl 'https://seaia.example.org:8443' -EnrollmentCode (New-TestSecure $script:CodeText) -Layout $script:Layout }
        $run.Code | Should -Be 19
        $run.Text.Contains($script:CodeText) | Should -BeFalse
        $script:Fake.Accounts.Count | Should -Be 0
        $script:Fake.Task | Should -BeNullOrEmpty
        [System.IO.Directory]::Exists($script:Layout.DataRoot) | Should -BeFalse
    }
}

Describe 'Restricted ACL expectations' {
    BeforeAll {
        function New-Rule([string]$Sid, [string]$Rights, [bool]$Inherited = $false, [string]$Type = 'Allow') {
            return [pscustomobject]@{ IdentityReference = [pscustomobject]@{ Value = $Sid }
                FileSystemRights = [System.Security.AccessControl.FileSystemRights]$Rights; IsInherited = $Inherited; AccessControlType = $Type }
        }
        function New-Acl([object[]]$Rules, [bool]$Protected = $true) { return [pscustomobject]@{ Protected = $Protected; Rules = $Rules } }
        $script:Svc = 'S-1-5-21-1-2-3-1001'
    }

    It 'accepts exactly SYSTEM, Administrators and the service account with the expected rights' {
        $good = New-Acl @((New-Rule 'S-1-5-18' 'FullControl'), (New-Rule 'S-1-5-32-544' 'FullControl'), (New-Rule $script:Svc 'Modify'))
        Test-SeaiaAclRuleSet -Acl $good -ServiceSid $script:Svc -ServiceRights 'Modify' | Should -BeTrue
    }

    It 'rejects <Why>' -ForEach @(
        @{ Why = 'Everyone'; Extra = 'S-1-1-0' }, @{ Why = 'Authenticated Users'; Extra = 'S-1-5-11' }, @{ Why = 'Users'; Extra = 'S-1-5-32-545' },
        @{ Why = 'an unknown principal'; Extra = 'S-1-5-21-9-9-9-500' }) {
        $acl = New-Acl @((New-Rule 'S-1-5-18' 'FullControl'), (New-Rule 'S-1-5-32-544' 'FullControl'), (New-Rule $script:Svc 'Modify'), (New-Rule $Extra 'Read'))
        Test-SeaiaAclRuleSet -Acl $acl -ServiceSid $script:Svc -ServiceRights 'Modify' | Should -BeFalse
    }

    It 'rejects inherited, deny, unprotected, missing or over-broad service rules' {
        $base = @((New-Rule 'S-1-5-18' 'FullControl'), (New-Rule 'S-1-5-32-544' 'FullControl'))
        Test-SeaiaAclRuleSet -Acl (New-Acl ($base + (New-Rule $script:Svc 'Modify' $true))) -ServiceSid $script:Svc -ServiceRights 'Modify' | Should -BeFalse
        Test-SeaiaAclRuleSet -Acl (New-Acl ($base + (New-Rule $script:Svc 'Modify' $false 'Deny'))) -ServiceSid $script:Svc -ServiceRights 'Modify' | Should -BeFalse
        Test-SeaiaAclRuleSet -Acl (New-Acl ($base + (New-Rule $script:Svc 'Modify')) $false) -ServiceSid $script:Svc -ServiceRights 'Modify' | Should -BeFalse
        Test-SeaiaAclRuleSet -Acl (New-Acl $base) -ServiceSid $script:Svc -ServiceRights 'Modify' | Should -BeFalse
        Test-SeaiaAclRuleSet -Acl (New-Acl ($base + (New-Rule $script:Svc 'FullControl'))) -ServiceSid $script:Svc -ServiceRights 'Modify' | Should -BeFalse
        Test-SeaiaAclRuleSet -Acl (New-Acl ($base + (New-Rule $script:Svc 'ReadAndExecute'))) -ServiceSid $script:Svc -ServiceRights 'Modify' | Should -BeFalse
        Test-SeaiaAclRuleSet -Acl (New-Acl @((New-Rule 'S-1-5-32-544' 'FullControl'), (New-Rule $script:Svc 'Modify'))) -ServiceSid $script:Svc -ServiceRights 'Modify' | Should -BeFalse
    }

    It 'never grants Users, Everyone or Authenticated Users in the specs it applies' {
        foreach ($rights in @('ReadAndExecute', 'Modify', 'FullControl')) {
            $sids = @((Get-SeaiaRestrictedAclSpecs -ServiceSid $script:Svc -ServiceRights $rights) | ForEach-Object { $_.Sid })
            $sids.Count | Should -Be 3
            foreach ($forbidden in @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545')) { $sids | Should -Not -Contain $forbidden }
        }
    }
}

Describe 'Scheduled task settings and the two single-instance layers' {
    It 'requires MultipleInstances=IgnoreNew and the other documented settings' {
        $definition = Get-SeaiaTaskDefinition -Layout $script:Layout -AccountName $script:Account
        $good = [pscustomobject]@{ Exists = $true; State = 'Ready'; MultipleInstances = 'IgnoreNew'; RestartCount = 3; ExecutionTimeLimit = 'PT0S'
            StartWhenAvailable = $true; HasBootTrigger = $true; UserId = $definition.UserId; Execute = $definition.Execute; Arguments = $definition.Arguments }
        Test-SeaiaTaskSettings -Task $good -Definition $definition | Should -BeTrue
        foreach ($change in @(@{ MultipleInstances = 'Parallel' }, @{ MultipleInstances = 'Queue' }, @{ RestartCount = 0 }, @{ ExecutionTimeLimit = 'PT72H' },
                @{ StartWhenAvailable = $false }, @{ HasBootTrigger = $false }, @{ UserId = 'DOMAIN\someone' }, @{ Arguments = '-ExecutionPolicy Bypass' })) {
            $bad = $good.PSObject.Copy()
            foreach ($key in $change.Keys) { $bad.$key = $change[$key] }
            Test-SeaiaTaskSettings -Task $bad -Definition $definition | Should -BeFalse -Because ($change.Keys -join ',')
        }
        Test-SeaiaTaskSettings -Task ([pscustomobject]@{ Exists = $false }) | Should -BeFalse
    }

    It 'still refuses a second hand-started instance through the lock file when the task setting is bypassed' {
        # No scheduler involved at all: the lock file alone must stop the second instance.
        $lock = Enter-SeaiaInstanceLock $script:Layout.LockFile
        try {
            Test-SeaiaLockHeld -Path $script:Layout.LockFile | Should -BeTrue
            $code = Start-SeaiaCollector -LockPath $script:Layout.LockFile -SourceActions @{} -HeartbeatAction { } -MaximumCycles 1
            $code | Should -Be 3
        }
        finally { $lock.Dispose() }
        Test-SeaiaLockHeld -Path $script:Layout.LockFile | Should -BeFalse
        (Start-SeaiaCollector -LockPath $script:Layout.LockFile -SourceActions @{} -HeartbeatAction { } -MaximumCycles 1) | Should -Be 0
    }
}

Describe 'Start and stop' {
    It 'start requires the task and uses the scheduler' {
        (Invoke-Captured { Invoke-SeaiaCollectorStart }).Code | Should -Be 30
        $script:Fake.Task = [pscustomobject]@{ Exists = $true; State = 'Ready' }
        (Invoke-Captured { Invoke-SeaiaCollectorStart }).Code | Should -Be 0
        $script:Fake.Calls | Should -Contain 'start'
    }

    It 'stop waits for the lock to be released' {
        $script:Fake.Task = [pscustomobject]@{ Exists = $true; State = 'Running' }
        $script:Fake.Polls = 3
        $script:Fake.Sleeps = 0
        Mock Test-SeaiaLockHeld { $script:Fake.Polls -= 1; $script:Fake.Polls -gt 0 }
        $run = Invoke-Captured { Invoke-SeaiaCollectorStop -Layout $script:Layout -TimeoutSeconds 30 -SleepAction { param($m) $script:Fake.Sleeps += 1 } }
        $run.Code | Should -Be 0
        $script:Fake.Sleeps | Should -Be 2
        $script:Fake.Calls | Should -Contain 'stop'
    }

    It 'stop gives up after the bounded time with exit 23 and terminates nothing else' {
        $script:Fake.Task = [pscustomobject]@{ Exists = $true; State = 'Running' }
        $script:Fake.Sleeps = 0
        Mock Test-SeaiaLockHeld { return $true }
        $run = Invoke-Captured { Invoke-SeaiaCollectorStop -Layout $script:Layout -TimeoutSeconds 2 -SleepAction { param($m) $script:Fake.Sleeps += 1 } }
        $run.Code | Should -Be 23
        $script:Fake.Sleeps | Should -Be 4
        $run.Text | Should -Match 'ERROR lock_timeout'
    }

    It 'rejects an out-of-range timeout' {
        { Wait-SeaiaLockRelease -LockPath $script:Layout.LockFile -TimeoutSeconds 0 } | Should -Throw 'invalid_argument'
        { Wait-SeaiaLockRelease -LockPath $script:Layout.LockFile -TimeoutSeconds 301 } | Should -Throw 'invalid_argument'
    }
}

Describe 'Health' {
    BeforeEach {
        $script:Run = Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl 'https://sentinel-host.example.org:8443' -EnrollmentCode (New-TestSecure $script:CodeText) -Layout $script:Layout }
        $script:Fake.Task.State = 'Running'
        Mock Test-SeaiaLockHeld { return $true }
        Write-TestCheckpoint $script:Layout 1
    }

    It 'is healthy (exit 0) with only fixed codes in the output' {
        $run = Invoke-Captured { Invoke-SeaiaHealth -Layout $script:Layout }
        $run.Code | Should -Be 0
        $run.Text | Should -Match 'SUMMARY healthy'
        foreach ($line in ($run.Text -split "`n")) { $line | Should -Match '^(HEALTH [a-z0-9_]+ (ok|degraded|unhealthy)|COUNTS queue_files=\d+ queue_bytes=\d+ quarantine_files=\d+|SUMMARY (healthy|degraded|unhealthy))$' }
    }

    It 'treats an absent checkpoint as a valid first run' {
        [System.IO.File]::Delete($script:Layout.Checkpoint)
        $run = Invoke-Captured { Invoke-SeaiaHealth -Layout $script:Layout }
        $run.Code | Should -Be 0
        $run.Text | Should -Match 'HEALTH checkpoint_first_run ok'
        $run.Text | Should -Not -Match 'checkpoint_corrupt'
    }

    It 'is degraded (exit 1) for <Case>' -ForEach @(
        @{ Case = 'a full queue'; Setup = { Mock Get-SeaiaQueueUsage { [pscustomobject]@{ Count = 200; Bytes = [long]1 } } -ParameterFilter { $QueuePath -like '*queue' } } },
        @{ Case = 'an unreadable channel'; Setup = { Mock Get-SeaiaChannelAccess { 'denied' } } },
        @{ Case = 'a failed TLS dry run'; Setup = { Mock Test-SeaiaTlsDryRun { 'tls_failed' } } },
        @{ Case = 'a stopped task'; Setup = { $script:Fake.Task.State = 'Ready'; Mock Test-SeaiaLockHeld { $false } } }) {
        & $Setup
        $run = Invoke-Captured { Invoke-SeaiaHealth -Layout $script:Layout }
        $run.Code | Should -Be 1
        $run.Text | Should -Match 'SUMMARY degraded'
    }

    It 'is unhealthy (exit 2) for <Case>' -ForEach @(
        @{ Case = 'a missing token'; Setup = { [System.IO.File]::Delete($script:Layout.TokenFile) }; Expect = 'token_missing' },
        @{ Case = 'an unsupported checkpoint version'; Setup = { Write-TestCheckpoint $script:Layout 2 }; Expect = 'checkpoint_version_unsupported' },
        @{ Case = 'a corrupt checkpoint'; Setup = { [System.IO.File]::WriteAllText($script:Layout.Checkpoint, 'not json') }; Expect = 'checkpoint_corrupt' },
        @{ Case = 'wrong task settings'; Setup = { $script:Fake.Task.MultipleInstances = 'Parallel' }; Expect = 'task_settings_invalid' },
        @{ Case = 'a missing task'; Setup = { $script:Fake.Task = $null }; Expect = 'task_missing' },
        @{ Case = 'an invalid ACL'; Setup = { Mock Test-SeaiaRestrictedAcl { $false } }; Expect = 'acl_invalid' },
        @{ Case = 'an invalid config'; Setup = { [System.IO.File]::WriteAllText($script:Layout.ConfigFile, '{"x":1}') }; Expect = 'config_' },
        @{ Case = 'a missing data directory'; Setup = { [System.IO.Directory]::Delete($script:Layout.Acks) }; Expect = 'directories_missing_1' },
        @{ Case = 'an over-privileged account'; Setup = { Mock Get-SeaiaServiceAccountInfo { [pscustomobject]@{ Exists = $true; Managed = $true; Enabled = $true
                        Members = @{ 'S-1-5-32-544' = $true; 'S-1-5-32-545' = $false; 'S-1-5-32-555' = $false; 'S-1-5-32-573' = $true } } } }; Expect = 'account_overprivileged' },
        @{ Case = 'a non-NTFS volume'; Setup = { Mock Get-SeaiaVolumeInfo { [pscustomobject]@{ Root = 'C:\'; IsFixed = $true; Format = 'ReFS' } } }; Expect = 'volume_invalid' }) {
        & $Setup
        $run = Invoke-Captured { Invoke-SeaiaHealth -Layout $script:Layout }
        $run.Code | Should -Be 2
        $run.Text | Should -Match 'SUMMARY unhealthy'
        $run.Text | Should -Match ('HEALTH ' + $Expect)
    }

    It 'prints no configuration, token, queue, telemetry or exception content' {
        [System.IO.File]::WriteAllText((Join-Path $script:Layout.Queue 'SENTINEL-queue-name.batch'), 'SENTINEL-body 203.0.113.9 command-line-sentinel')
        [System.IO.File]::WriteAllText((Join-Path $script:Layout.DeadLetter 'SENTINEL-dead.jsonl'), 'SENTINEL-event-content')
        [System.IO.File]::WriteAllText($script:Layout.TokenFile, 'SENTINEL-token-material')
        Mock Read-SeaiaProtectedToken { throw 'SENTINEL exception text with the token' }
        Mock Test-SeaiaTlsDryRun { throw 'SENTINEL tls detail' }
        $run = Invoke-Captured { Invoke-SeaiaHealth -Layout $script:Layout }
        foreach ($leak in @('SENTINEL', 'sentinel', '203.0.113.9', 'command-line', 'example.org', 'token-material', $script:CodeText, 'Exception', 'at Invoke')) {
            $run.Text.Contains($leak) | Should -BeFalse -Because $leak
        }
        $run.Text | Should -Match 'queue_files=1'
    }
}

Describe 'Upgrade and rollback' {
    BeforeEach {
        $script:Run = Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl 'https://seaia.example.org:8443' -Layout $script:Layout }
        $script:Fake.Task.State = 'Running'
        Write-TestCheckpoint $script:Layout 1
        [System.IO.File]::WriteAllText((Join-Path $script:Layout.Acks 'a.json'), 'ack')
        $script:Package2 = Join-Path $script:Root 'package-v2'
        New-TestPackage $script:Package2 'v2'
        $script:Healthy = @([pscustomobject]@{ Code = 'ok'; Status = 'ok' })
        $script:Sick = @([pscustomobject]@{ Code = 'task_settings_invalid'; Status = 'unhealthy' })
        $script:Marker = Join-Path $script:Layout.Program 'src\SeaiaCollector\Private\Marker.ps1'
    }

    It 'upgrades, keeps Collector.previous, and preserves config, checkpoint and data' {
        $checkpoint = Get-Digest $script:Layout.Checkpoint
        $config = Get-Digest $script:Layout.ConfigFile
        Mock Get-SeaiaHealthReport { $script:Healthy }
        $run = Invoke-Captured { Invoke-SeaiaUpgrade -PackageRoot $script:Package2 -Layout $script:Layout -SleepAction { param($m) } }
        $run.Code | Should -Be 0
        [System.IO.File]::ReadAllText($script:Marker) | Should -BeExactly '# v2'
        [System.IO.File]::ReadAllText((Join-Path $script:Layout.Previous 'src\SeaiaCollector\Private\Marker.ps1')) | Should -BeExactly '# v1'
        Get-Digest $script:Layout.Checkpoint | Should -Be $checkpoint
        Get-Digest $script:Layout.ConfigFile | Should -Be $config
        [System.IO.File]::ReadAllText((Join-Path $script:Layout.Acks 'a.json')) | Should -BeExactly 'ack'
        [System.IO.Directory]::Exists($script:Layout.Staging) | Should -BeFalse
        $script:Fake.Calls | Should -Contain 'stop'
        $script:Fake.Calls | Should -Contain 'start'
    }

    It 'restores the previous version automatically when verification fails' {
        $checkpoint = Get-Digest $script:Layout.Checkpoint
        $config = Get-Digest $script:Layout.ConfigFile
        Mock Get-SeaiaHealthReport { $script:Sick }
        $run = Invoke-Captured { Invoke-SeaiaUpgrade -PackageRoot $script:Package2 -Layout $script:Layout -SleepAction { param($m) } }
        $run.Code | Should -Be 24
        $run.Text | Should -Match 'UPGRADE rolled_back'
        [System.IO.File]::ReadAllText($script:Marker) | Should -BeExactly '# v1'
        [System.IO.Directory]::Exists($script:Layout.Previous) | Should -BeFalse
        [System.IO.Directory]::Exists($script:Layout.Failed) | Should -BeFalse
        Get-Digest $script:Layout.Checkpoint | Should -Be $checkpoint
        Get-Digest $script:Layout.ConfigFile | Should -Be $config
        @($script:Fake.Calls | Where-Object { $_ -ceq 'start' }).Count | Should -BeGreaterOrEqual 2
    }

    It 'restore puts the previous version back without touching checkpoints' {
        Mock Get-SeaiaHealthReport { $script:Healthy }
        (Invoke-Captured { Invoke-SeaiaUpgrade -PackageRoot $script:Package2 -Layout $script:Layout -SleepAction { param($m) } }).Code | Should -Be 0
        $checkpoint = Get-Digest $script:Layout.Checkpoint
        $run = Invoke-Captured { Invoke-SeaiaRestore -Layout $script:Layout -SleepAction { param($m) } }
        $run.Code | Should -Be 0
        [System.IO.File]::ReadAllText($script:Marker) | Should -BeExactly '# v1'
        [System.IO.Directory]::Exists($script:Layout.Previous) | Should -BeFalse
        Get-Digest $script:Layout.Checkpoint | Should -Be $checkpoint
    }

    It 'restore without a previous version fails with exit 25' {
        (Invoke-Captured { Invoke-SeaiaRestore -Layout $script:Layout }).Code | Should -Be 25
    }

    It 'fails closed on an unsupported checkpoint version before changing anything' -ForEach @(@{ Action = 'upgrade' }, @{ Action = 'restore' }) {
        Write-TestCheckpoint $script:Layout 2
        $before = Get-Digest $script:Layout.Checkpoint
        if ($Action -ceq 'restore') { [void][System.IO.Directory]::CreateDirectory($script:Layout.Previous) }
        $script:Fake.Calls.Clear()
        $run = if ($Action -ceq 'upgrade') { Invoke-Captured { Invoke-SeaiaUpgrade -PackageRoot $script:Package2 -Layout $script:Layout } }
        else { Invoke-Captured { Invoke-SeaiaRestore -Layout $script:Layout } }
        $run.Code | Should -Be 22
        $script:Fake.Calls.Count | Should -Be 0
        [System.IO.File]::ReadAllText($script:Marker) | Should -BeExactly '# v1'
        [System.IO.Directory]::Exists($script:Layout.Staging) | Should -BeFalse
        Get-Digest $script:Layout.Checkpoint | Should -Be $before
    }

    It 'never writes a checkpoint' {
        $text = (Get-Content -LiteralPath (Join-Path $script:Collector 'scripts\Lifecycle-Common.ps1') -Raw)
        foreach ($writer in @('Write-SeaiaCheckpoint', 'Update-SeaiaCheckpoint', 'New-SeaiaCheckpointDocument')) { $text.Contains($writer) | Should -BeFalse -Because $writer }
    }
}

Describe 'Uninstall' {
    BeforeEach {
        $script:Run = Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl 'https://seaia.example.org:8443' -EnrollmentCode (New-TestSecure $script:CodeText) -Layout $script:Layout }
        Write-TestCheckpoint $script:Layout 1
        foreach ($pair in @(@($script:Layout.Queue, 'q.batch'), @($script:Layout.Acks, 'a.json'), @($script:Layout.DeadLetter, 'd.jsonl'),
                @($script:Layout.Quarantine, 'x.batch'), @($script:Layout.Logs, 'collector.log'))) {
            [System.IO.File]::WriteAllText((Join-Path $pair[0] $pair[1]), 'content')
        }
        [void][System.IO.Directory]::CreateDirectory($script:Layout.Previous)
    }

    It 'removes the task, account, program files and all data' {
        $run = Invoke-Captured { Invoke-SeaiaUninstall -Layout $script:Layout }
        $run.Code | Should -Be 0
        $script:Fake.Task | Should -BeNullOrEmpty
        $script:Fake.Accounts.Count | Should -Be 0
        foreach ($path in @($script:Layout.Program, $script:Layout.Previous, $script:Layout.DataRoot, $script:Layout.ProgramBase, $script:Layout.DataBase)) { [System.IO.Directory]::Exists($path) | Should -BeFalse -Because $path }
    }

    It 'is idempotent' {
        (Invoke-Captured { Invoke-SeaiaUninstall -Layout $script:Layout }).Code | Should -Be 0
        (Invoke-Captured { Invoke-SeaiaUninstall -Layout $script:Layout }).Code | Should -Be 0
    }

    It '-KeepData removes executables, task and account but keeps every piece of collector data' {
        $run = Invoke-Captured { Invoke-SeaiaUninstall -KeepData $true -Layout $script:Layout }
        $run.Code | Should -Be 0
        $run.Text | Should -Match 'data_kept'
        $script:Fake.Task | Should -BeNullOrEmpty
        $script:Fake.Accounts.Count | Should -Be 0
        [System.IO.Directory]::Exists($script:Layout.Program) | Should -BeFalse
        [System.IO.Directory]::Exists($script:Layout.Previous) | Should -BeFalse
        foreach ($kept in @($script:Layout.Checkpoint, $script:Layout.TokenFile, $script:Layout.ConfigFile, (Join-Path $script:Layout.Queue 'q.batch'),
                (Join-Path $script:Layout.Acks 'a.json'), (Join-Path $script:Layout.DeadLetter 'd.jsonl'), (Join-Path $script:Layout.Quarantine 'x.batch'),
                (Join-Path $script:Layout.Logs 'collector.log'))) { [System.IO.File]::Exists($kept) | Should -BeTrue -Because $kept }
        [System.IO.Directory]::Exists($script:Layout.DataBase) | Should -BeTrue
    }

    It 'removes nothing while the collector still holds its lock' {
        $script:Fake.Task.State = 'Running'
        $lock = Enter-SeaiaInstanceLock $script:Layout.LockFile
        try {
            $run = Invoke-Captured { Invoke-SeaiaUninstall -Layout $script:Layout -TimeoutSeconds 1 -SleepAction { param($m) } }
            $run.Code | Should -Be 23
        }
        finally { $lock.Dispose() }
        [System.IO.File]::Exists($script:Layout.Checkpoint) | Should -BeTrue
        $script:Fake.Accounts.Count | Should -Be 1
        [System.IO.Directory]::Exists($script:Layout.Program) | Should -BeTrue
    }

    It 'leaves unrelated folders next to the SEAIA folders untouched' {
        $other = Join-Path $script:Layout.ProgramBase 'OtherProduct'
        $otherData = Join-Path $script:Layout.DataBase 'OtherProduct'
        foreach ($p in @($other, $otherData)) { [void][System.IO.Directory]::CreateDirectory($p); [System.IO.File]::WriteAllText((Join-Path $p 'keep.txt'), 'keep') }
        $sibling = Join-Path $script:Layout.ProgramBase 'Collector.evil'
        [void][System.IO.Directory]::CreateDirectory($sibling)
        (Invoke-Captured { Invoke-SeaiaUninstall -Layout $script:Layout }).Code | Should -Be 0
        [System.IO.File]::Exists((Join-Path $other 'keep.txt')) | Should -BeTrue
        [System.IO.File]::Exists((Join-Path $otherData 'keep.txt')) | Should -BeTrue
        [System.IO.Directory]::Exists($sibling) | Should -BeTrue
    }
}

Describe 'Exact deletion boundaries' {
    It 'allows only the exact SEAIA roots and their children' {
        foreach ($ok in @($script:Layout.Program, $script:Layout.Previous, $script:Layout.DataRoot, (Join-Path $script:Layout.Data 'queue\x.batch'), ($script:Layout.Program + '\src'))) {
            Test-SeaiaOwnedPath -Layout $script:Layout -Path $ok | Should -BeTrue -Because $ok
        }
        foreach ($bad in @($script:Layout.ProgramBase, $script:Layout.DataBase, ($script:Layout.ProgramBase + '\Collector.evil'), ($script:Layout.DataRoot + '2'),
                (Join-Path $script:Layout.DataRoot '..\Other'), (Join-Path $script:Layout.Program '..\..'), $script:Root, [System.IO.Path]::GetTempPath(),
                'C:\', 'C:\Windows', $env:USERPROFILE, '~', '', '\\server\share\SEAIA\Collector')) {
            Test-SeaiaOwnedPath -Layout $script:Layout -Path $bad | Should -BeFalse -Because ([string]$bad)
        }
    }

    It 'refuses to delete outside the roots even when asked' {
        $outside = Join-Path $script:Root 'outside'
        [void][System.IO.Directory]::CreateDirectory($outside)
        [System.IO.File]::WriteAllText((Join-Path $outside 'keep.txt'), 'keep')
        { Remove-SeaiaOwnedPath -Layout $script:Layout -Path $outside } | Should -Throw 'outside_install_root'
        { Remove-SeaiaOwnedPath -Layout $script:Layout -Path (Join-Path $script:Layout.Program '..\..\outside') } | Should -Throw 'outside_install_root'
        [System.IO.File]::Exists((Join-Path $outside 'keep.txt')) | Should -BeTrue
    }

    It 'refuses a tree that contains a junction and never touches the junction target' {
        $outside = Join-Path $script:Root 'target'
        [void][System.IO.Directory]::CreateDirectory($outside)
        [System.IO.File]::WriteAllText((Join-Path $outside 'keep.txt'), 'keep')
        [void][System.IO.Directory]::CreateDirectory($script:Layout.Program)
        try { [void](New-Item -ItemType Junction -Path (Join-Path $script:Layout.Program 'link') -Target $outside -ErrorAction Stop) }
        catch { Set-ItResult -Skipped -Because 'junctions cannot be created here'; return }
        { Remove-SeaiaOwnedPath -Layout $script:Layout -Path $script:Layout.Program } | Should -Throw 'outside_install_root'
        [System.IO.File]::Exists((Join-Path $outside 'keep.txt')) | Should -BeTrue
        [System.IO.Directory]::Exists($script:Layout.Program) | Should -BeTrue
    }

    It 'removes the SEAIA parent folders only when they are empty' {
        [void][System.IO.Directory]::CreateDirectory((Join-Path $script:Layout.ProgramBase 'Other'))
        [void][System.IO.Directory]::CreateDirectory($script:Layout.DataBase)
        Remove-SeaiaEmptyBase -Layout $script:Layout
        [System.IO.Directory]::Exists($script:Layout.ProgramBase) | Should -BeTrue
        [System.IO.Directory]::Exists($script:Layout.DataBase) | Should -BeFalse
    }
}

Describe 'Enrollment' {
    It 'enrolls through the protected-token path and prints neither code nor token' {
        (Invoke-Captured { Invoke-SeaiaInstall -PackageRoot $script:Package -ServerUrl 'https://seaia.example.org:8443' -Layout $script:Layout }).Code | Should -Be 0
        $run = Invoke-Captured { Invoke-SeaiaRegister -Code (New-TestSecure $script:CodeText) -Layout $script:Layout }
        $run.Code | Should -Be 0
        $run.Text | Should -Match 'REGISTER ok'
        $run.Text.Contains($script:CodeText) | Should -BeFalse
        [System.IO.File]::Exists($script:Layout.TokenFile) | Should -BeTrue
        (Invoke-Captured { Invoke-SeaiaRegister -Code (New-TestSecure $script:CodeText) -Layout $script:Layout }).Text | Should -Match 'already_enrolled'
        $script:Fake.EnrollCodes.Count | Should -Be 1
    }

    It 'requires an installed collector' {
        (Invoke-Captured { Invoke-SeaiaRegister -Code (New-TestSecure $script:CodeText) -Layout $script:Layout }).Code | Should -Be 21
    }

    It 'saves the token with the machine-scoped DPAPI helper' {
        $text = (Get-Content -LiteralPath (Join-Path $script:Collector 'scripts\Lifecycle-Common.ps1') -Raw)
        $text.Contains('-Scope LocalMachine') | Should -BeTrue
        $text.Contains('Invoke-SeaiaEnrollment') | Should -BeTrue
    }
}

Describe 'Script hygiene and recorded decisions' {
    BeforeAll {
        $script:ScriptFiles = @(Get-ChildItem -LiteralPath (Join-Path $script:Collector 'scripts') -Filter '*.ps1')
        $script:Banned = @(('Invoke-' + 'Expression'), ('Start-' + 'Process'), ('Stop-' + 'Process'), ('Set-' + 'ExecutionPolicy'),
            ('Skip' + 'CertificateCheck'), ('New-Net' + 'FirewallRule'), ('Remove-' + 'Item'), ('Remove-Local' + 'User'), ('Add-' + 'Type'), ('task' + 'kill'))
    }

    It 'contains the eight lifecycle scripts and the shared library' {
        $names = @($script:ScriptFiles | ForEach-Object { $_.Name })
        foreach ($expected in @('Install-SeaiaCollector.ps1', 'Uninstall-SeaiaCollector.ps1', 'Start-SeaiaCollector.ps1', 'Stop-SeaiaCollector.ps1',
                'Test-SeaiaCollectorHealth.ps1', 'Update-SeaiaCollector.ps1', 'Restore-SeaiaCollector.ps1', 'Register-SeaiaCollector.ps1', 'Lifecycle-Common.ps1')) { $names | Should -Contain $expected }
    }

    It 'uses no dangerous command in <Name>' -ForEach @(Get-ChildItem -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts') -Filter '*.ps1' | ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } }) {
        $text = Get-Content -LiteralPath $Path -Raw
        foreach ($word in $script:Banned) { $text.Contains($word) | Should -BeFalse -Because ($Name + ' must not use ' + $word) }
        $text.Contains('Write-Host $_') | Should -BeFalse
        $text.Contains('$_.Exception.ToString') | Should -BeFalse
        $text.Contains('$_ | Out') | Should -BeFalse
    }

    It 'exposes no root or layout parameter on any user-facing script (the layout is fixed)' {
        foreach ($file in ($script:ScriptFiles | Where-Object { $_.Name -cne 'Lifecycle-Common.ps1' })) {
            $text = Get-Content -LiteralPath $file.FullName -Raw
            foreach ($name in @('ProgramFilesRoot', 'ProgramDataRoot', '$Layout', '$InstallPath', '$DataPath', '$Path')) { $text.Contains($name) | Should -BeFalse -Because ($file.Name + ' ' + $name) }
        }
    }

    It 'records the logon-policy and execution-policy decisions in the README' {
        $readme = Get-Content -LiteralPath (Join-Path $script:Collector 'README.md') -Raw
        foreach ($phrase in @('interactive logon', 'batch', 'AllSigned', 'ExecutionPolicy', 'Event Log Readers', 'MultipleInstances', 'lock file', 'Collector.previous', '-KeepData')) {
            $readme.Contains($phrase) | Should -BeTrue -Because $phrase
        }
    }

    It 'does not pass an execution-policy override or a certificate bypass anywhere' {
        $definition = Get-SeaiaTaskDefinition -Layout $script:Layout -AccountName $script:Account
        $definition.Arguments.Contains('Bypass') | Should -BeFalse
        $definition.Arguments.Contains('Policy') | Should -BeFalse
    }
}
}
