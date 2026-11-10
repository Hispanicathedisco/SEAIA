# Convert-SecurityEvent.ps1 - allowlisted Security-log mappings (design 4.4, PM1 Task 20).

# Returns $true when the event number is supported (the fields are then added to Target).
function Add-SeaiaSecurityFields {
    param([hashtable]$Target, $Facts)

    switch ($Facts.EventId) {
        { $_ -ceq '4624' -or $_ -ceq '4625' } {
            $Target['event_type'] = 'authentication'
            if ($Facts.EventId -ceq '4624') { $Target['auth_result'] = 'success' } else { $Target['auth_result'] = 'failure' }
            Add-SeaiaInteger -Target $Target -Name 'logon_type' -Value (Get-SeaiaDatum $Facts 'LogonType')
            Add-SeaiaText -Target $Target -Name 'src_ip' -Value (Get-SeaiaDatum $Facts 'IpAddress') -DashIsAbsent
            Add-SeaiaInteger -Target $Target -Name 'src_port' -Value (Get-SeaiaDatum $Facts 'IpPort')
            Add-SeaiaText -Target $Target -Name 'user' -Value (Join-SeaiaUser (Get-SeaiaDatum $Facts 'TargetDomainName') (Get-SeaiaDatum $Facts 'TargetUserName'))
            if ($Facts.EventId -ceq '4625') {
                Add-SeaiaText -Target $Target -Name 'auth_status' -Value (Get-SeaiaDatum $Facts 'Status')
            }
            return $true
        }
        '4648' {
            $Target['event_type'] = 'authentication'
            $Target['auth_result'] = 'unknown'
            # The account that supplied explicit credentials (the subject), not the account it used.
            Add-SeaiaText -Target $Target -Name 'user' -Value (Join-SeaiaUser (Get-SeaiaDatum $Facts 'SubjectDomainName') (Get-SeaiaDatum $Facts 'SubjectUserName'))
            return $true
        }
        '4688' {
            $Target['event_type'] = 'process'
            Add-SeaiaPathAndName -Target $Target -PathName 'image_path' -NameName 'process' -Value (Get-SeaiaDatum $Facts 'NewProcessName')
            Add-SeaiaInteger -Target $Target -Name 'pid' -Value (Get-SeaiaDatum $Facts 'NewProcessId') -Hex
            Add-SeaiaPathAndName -Target $Target -PathName 'parent_image_path' -NameName 'parent_process' -Value (Get-SeaiaDatum $Facts 'ParentProcessName')
            Add-SeaiaText -Target $Target -Name 'command_line' -Value (Get-SeaiaDatum $Facts 'CommandLine')
            Add-SeaiaText -Target $Target -Name 'user' -Value (Join-SeaiaUser (Get-SeaiaDatum $Facts 'SubjectDomainName') (Get-SeaiaDatum $Facts 'SubjectUserName'))
            return $true
        }
        '1102' {
            $Target['event_type'] = 'log_cleared'
            $Target['detail_code'] = 'security_log_cleared'
            Add-SeaiaText -Target $Target -Name 'user' -Value (Join-SeaiaUser (Get-SeaiaDatum $Facts 'SubjectDomainName') (Get-SeaiaDatum $Facts 'SubjectUserName'))
            return $true
        }
        default { return $false }
    }
}
