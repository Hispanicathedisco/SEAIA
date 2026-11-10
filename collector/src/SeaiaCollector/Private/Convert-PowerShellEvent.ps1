# Convert-PowerShellEvent.ps1 - PowerShell script-block event 4104 (design 4.4, PM1 Task 20).
#
# script_length and script_sha256 always describe the COMPLETE original block. script_text exists only when
# the operator opted in, is at most the contract's script_text bound (code points), and script_text_truncated
# is true exactly when the prefix is shorter than the original.

# Returns $true when the event number is supported (the fields are then added to Target).
function Add-SeaiaPowerShellFields {
    param([hashtable]$Target, $Facts, [switch]$IncludeScriptText)

    if ($Facts.EventId -cne '4104') { return $false }
    $Target['event_type'] = 'powershell'
    Add-SeaiaGuid -Target $Target -Name 'script_block_id' -Value (Get-SeaiaDatum $Facts 'ScriptBlockId')
    Add-SeaiaText -Target $Target -Name 'script_path' -Value (Get-SeaiaDatum $Facts 'Path') -DashIsAbsent

    $original = Get-SeaiaDatum $Facts 'ScriptBlockText'
    if ($null -ne $original) {
        $Target['script_length'] = [long](Get-SeaiaCodePointCount $original)
        $Target['script_sha256'] = Get-SeaiaSha256Hex $original
        if ($IncludeScriptText) {
            $prefix = Get-SeaiaScriptTextPrefix -Text $original -MaxCodePoints $script:SeaiaScriptTextMax
            $Target['script_text'] = $prefix
            $Target['script_text_truncated'] = ($prefix.Length -lt $original.Length)
        }
    }
    return $true
}
