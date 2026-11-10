# Convert-SysmonEvent.ps1 - allowlisted Sysmon mappings (design 4.4, PM1 Task 20).
#
# Only the event numbers listed in the switch are converted; every other number is "unsupported" (the caller
# ignores it). Only the EventData names read below are used; any other name is never looked at.

function Add-SeaiaProcessIdentity {
    param([hashtable]$Target, $Facts, [string]$Image, [string]$ProcessGuid, [string]$ProcessId)
    Add-SeaiaPathAndName -Target $Target -PathName 'image_path' -NameName 'process' -Value (Get-SeaiaDatum $Facts $Image)
    Add-SeaiaInteger -Target $Target -Name 'pid' -Value (Get-SeaiaDatum $Facts $ProcessId)
    Add-SeaiaGuid -Target $Target -Name 'process_guid' -Value (Get-SeaiaDatum $Facts $ProcessGuid)
}

function Add-SeaiaTargetIdentity {
    param([hashtable]$Target, $Facts)
    Add-SeaiaInteger -Target $Target -Name 'target_pid' -Value (Get-SeaiaDatum $Facts 'TargetProcessId')
    Add-SeaiaGuid -Target $Target -Name 'target_process_guid' -Value (Get-SeaiaDatum $Facts 'TargetProcessGuid')
    Add-SeaiaText -Target $Target -Name 'target_image_path' -Value (Get-SeaiaDatum $Facts 'TargetImage')
}

# Returns $true when the event number is supported (the fields are then added to Target).
function Add-SeaiaSysmonFields {
    param([hashtable]$Target, $Facts)

    switch ($Facts.EventId) {
        '1' {
            $Target['event_type'] = 'process'
            Add-SeaiaProcessIdentity -Target $Target -Facts $Facts -Image 'Image' -ProcessGuid 'ProcessGuid' -ProcessId 'ProcessId'
            Add-SeaiaInteger -Target $Target -Name 'parent_pid' -Value (Get-SeaiaDatum $Facts 'ParentProcessId')
            Add-SeaiaPathAndName -Target $Target -PathName 'parent_image_path' -NameName 'parent_process' -Value (Get-SeaiaDatum $Facts 'ParentImage')
            Add-SeaiaGuid -Target $Target -Name 'parent_process_guid' -Value (Get-SeaiaDatum $Facts 'ParentProcessGuid')
            Add-SeaiaText -Target $Target -Name 'command_line' -Value (Get-SeaiaDatum $Facts 'CommandLine') -AllowEmpty
            Add-SeaiaText -Target $Target -Name 'user' -Value (Get-SeaiaDatum $Facts 'User')
            $hashes = Get-SeaiaDatum $Facts 'Hashes'
            Add-SeaiaHash -Target $Target -Name 'sha256' -Value (Get-SeaiaHashPart $hashes 'SHA256') -Length 64
            Add-SeaiaHash -Target $Target -Name 'md5' -Value (Get-SeaiaHashPart $hashes 'MD5') -Length 32
            Add-SeaiaHash -Target $Target -Name 'imphash' -Value (Get-SeaiaHashPart $hashes 'IMPHASH') -Length 32
            return $true
        }
        '3' {
            $Target['event_type'] = 'network'
            Add-SeaiaProcessIdentity -Target $Target -Facts $Facts -Image 'Image' -ProcessGuid 'ProcessGuid' -ProcessId 'ProcessId'
            Add-SeaiaText -Target $Target -Name 'user' -Value (Get-SeaiaDatum $Facts 'User')
            # The protocol is passed through unchanged: an unknown value must reach the server and be refused.
            Add-SeaiaText -Target $Target -Name 'protocol' -Value (Get-SeaiaDatum $Facts 'Protocol')
            $initiated = Get-SeaiaDatum $Facts 'Initiated'
            if ($initiated -ieq 'false') {
                # Inbound: the remote peer is src_*, the local port is dest_port, and dest_ip stays empty.
                $Target['direction'] = 'inbound'
                Add-SeaiaText -Target $Target -Name 'src_ip' -Value (Get-SeaiaDatum $Facts 'SourceIp') -DashIsAbsent
                Add-SeaiaInteger -Target $Target -Name 'src_port' -Value (Get-SeaiaDatum $Facts 'SourcePort')
                Add-SeaiaInteger -Target $Target -Name 'dest_port' -Value (Get-SeaiaDatum $Facts 'DestinationPort')
            }
            else {
                if ($initiated -ieq 'true') { $Target['direction'] = 'outbound' } else { $Target['direction'] = 'unknown' }
                Add-SeaiaText -Target $Target -Name 'src_ip' -Value (Get-SeaiaDatum $Facts 'SourceIp') -DashIsAbsent
                Add-SeaiaInteger -Target $Target -Name 'src_port' -Value (Get-SeaiaDatum $Facts 'SourcePort')
                Add-SeaiaText -Target $Target -Name 'dest_ip' -Value (Get-SeaiaDatum $Facts 'DestinationIp') -DashIsAbsent
                Add-SeaiaInteger -Target $Target -Name 'dest_port' -Value (Get-SeaiaDatum $Facts 'DestinationPort')
            }
            return $true
        }
        '4' {
            $Target['event_type'] = 'sysmon_state'
            $state = Get-SeaiaDatum $Facts 'State'
            if ($state -ieq 'Started') { $Target['detail_code'] = 'service_started' }
            elseif ($state -ieq 'Stopped') { $Target['detail_code'] = 'service_stopped' }
            return $true
        }
        '8' {
            $Target['event_type'] = 'remote_thread'
            Add-SeaiaProcessIdentity -Target $Target -Facts $Facts -Image 'SourceImage' -ProcessGuid 'SourceProcessGuid' -ProcessId 'SourceProcessId'
            Add-SeaiaTargetIdentity -Target $Target -Facts $Facts
            return $true
        }
        '10' {
            $Target['event_type'] = 'process_access'
            Add-SeaiaProcessIdentity -Target $Target -Facts $Facts -Image 'SourceImage' -ProcessGuid 'SourceProcessGuid' -ProcessId 'SourceProcessId'
            Add-SeaiaTargetIdentity -Target $Target -Facts $Facts
            Add-SeaiaText -Target $Target -Name 'granted_access' -Value (Get-SeaiaDatum $Facts 'GrantedAccess')
            return $true
        }
        '11' {
            $Target['event_type'] = 'file'
            Add-SeaiaProcessIdentity -Target $Target -Facts $Facts -Image 'Image' -ProcessGuid 'ProcessGuid' -ProcessId 'ProcessId'
            Add-SeaiaText -Target $Target -Name 'file_path' -Value (Get-SeaiaDatum $Facts 'TargetFilename')
            $Target['file_action'] = 'create'
            Add-SeaiaText -Target $Target -Name 'user' -Value (Get-SeaiaDatum $Facts 'User')
            return $true
        }
        { $_ -ceq '12' -or $_ -ceq '13' -or $_ -ceq '14' } {
            $Target['event_type'] = 'registry'
            Add-SeaiaProcessIdentity -Target $Target -Facts $Facts -Image 'Image' -ProcessGuid 'ProcessGuid' -ProcessId 'ProcessId'
            Add-SeaiaText -Target $Target -Name 'registry_key' -Value (Get-SeaiaDatum $Facts 'TargetObject')
            if ($Facts.EventId -ceq '13') {
                Add-SeaiaText -Target $Target -Name 'registry_value' -Value (Get-SeaiaDatum $Facts 'Details') -AllowEmpty
            }
            $kind = Get-SeaiaDatum $Facts 'EventType'
            if ($kind -ieq 'CreateKey') { $Target['registry_action'] = 'create_key' }
            elseif ($kind -ieq 'SetValue') { $Target['registry_action'] = 'set_value' }
            elseif ($kind -ieq 'DeleteKey') { $Target['registry_action'] = 'delete_key' }
            elseif ($kind -ieq 'DeleteValue') { $Target['registry_action'] = 'delete_value' }
            elseif ($kind -ieq 'RenameKey' -or $kind -ieq 'RenameValue') { $Target['registry_action'] = 'rename' }
            else { $Target['registry_action'] = 'unknown' }
            Add-SeaiaText -Target $Target -Name 'user' -Value (Get-SeaiaDatum $Facts 'User')
            return $true
        }
        '16' {
            $Target['event_type'] = 'sysmon_state'
            $Target['detail_code'] = 'config_changed'
            $configHash = Get-SeaiaHashPart (Get-SeaiaDatum $Facts 'ConfigurationFileHash') 'SHA256'
            Add-SeaiaHash -Target $Target -Name 'sha256' -Value $configHash -Length 64
            return $true
        }
        '22' {
            $Target['event_type'] = 'dns'
            Add-SeaiaProcessIdentity -Target $Target -Facts $Facts -Image 'Image' -ProcessGuid 'ProcessGuid' -ProcessId 'ProcessId'
            Add-SeaiaText -Target $Target -Name 'dns_query' -Value (Get-SeaiaDatum $Facts 'QueryName')
            Add-SeaiaText -Target $Target -Name 'dns_result' -Value (Get-SeaiaDatum $Facts 'QueryResults')
            Add-SeaiaInteger -Target $Target -Name 'dns_status' -Value (Get-SeaiaDatum $Facts 'QueryStatus')
            Add-SeaiaText -Target $Target -Name 'user' -Value (Get-SeaiaDatum $Facts 'User')
            return $true
        }
        '25' {
            $Target['event_type'] = 'process_tamper'
            Add-SeaiaProcessIdentity -Target $Target -Facts $Facts -Image 'Image' -ProcessGuid 'ProcessGuid' -ProcessId 'ProcessId'
            Add-SeaiaText -Target $Target -Name 'detail_code' -Value (Get-SeaiaDatum $Facts 'Type')
            Add-SeaiaText -Target $Target -Name 'user' -Value (Get-SeaiaDatum $Facts 'User')
            return $true
        }
        '255' {
            $Target['event_type'] = 'sysmon_state'
            $Target['detail_code'] = 'error'
            return $true
        }
        default { return $false }
    }
}
