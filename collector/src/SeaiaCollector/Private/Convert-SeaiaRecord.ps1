# Convert-SeaiaRecord.ps1 - one rendered event in, one result out (PM1 Task 20).
#
# Result.Outcome is one of:
#   event     Result.Event / Result.Json hold the normalized event (canonical JSON, contract fields only);
#   rejected  Result.Stage is 'xml' (Code xml_malformed | xml_dtd_forbidden | xml_nul_forbidden) or 'field'
#             (Code source_value_too_large, one hash-only entry per oversized ordinary field in
#             Result.Rejections); NO event exists;
#   ignored   a source/event number outside the design 4.4 allowlist.
# Nothing in a result is a raw telemetry value except the event itself, which carries only contract fields.
# Dot-source Convert-Common, Convert-EventXml, Convert-SysmonEvent, Convert-SecurityEvent and
# Convert-PowerShellEvent first, then call Initialize-SeaiaContract once.

function New-SeaiaBaseEvent {
    param($Facts)
    $target = @{}
    Add-SeaiaTimestamp -Target $target -Name 'ts' -Value $Facts.SystemTime
    Add-SeaiaText -Target $target -Name 'host' -Value $Facts.Computer
    Add-SeaiaInteger -Target $target -Name 'source_event_id' -Value $Facts.EventId
    Add-SeaiaText -Target $target -Name 'channel' -Value $Facts.Channel
    Add-SeaiaText -Target $target -Name 'provider' -Value $Facts.Provider
    Add-SeaiaInteger -Target $target -Name 'source_record_id' -Value $Facts.Record
    return $target
}

function Convert-SeaiaEventRecord {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Xml, [switch]$IncludeScriptText)

    Assert-SeaiaContractLoaded
    try {
        $parsed = Convert-SeaiaXmlToFacts -Xml $Xml
        if (-not $parsed.Ok) { return New-SeaiaRejectedResult -Stage 'xml' -Code $parsed.Code }
        $facts = $parsed.Facts
        $target = New-SeaiaBaseEvent -Facts $facts

        $supported = $false
        switch -CaseSensitive ($facts.Channel) {
            'Microsoft-Windows-Sysmon/Operational' { $supported = Add-SeaiaSysmonFields -Target $target -Facts $facts }
            'Microsoft-Windows-PowerShell/Operational' { $supported = Add-SeaiaPowerShellFields -Target $target -Facts $facts -IncludeScriptText:$IncludeScriptText }
            'Security' { $supported = Add-SeaiaSecurityFields -Target $target -Facts $facts }
            default { $supported = $false }
        }
        if (-not $supported) { return New-SeaiaIgnoredResult }

        # Test-SeaiaOrdinaryBounds returns the list wrapped (",") so an empty or single-item list survives
        # the pipeline; assign it directly (never wrap it in @()).
        $oversized = Test-SeaiaOrdinaryBounds -Target $target
        if ($oversized.Count -gt 0) {
            return New-SeaiaRejectedResult -Stage 'field' -Code 'source_value_too_large' -Rejections $oversized
        }
        return New-SeaiaEventResult -Target $target
    }
    catch {
        # An unexpected converter failure is treated as an unreadable record. The exception text can echo
        # telemetry, so it is dropped here and never logged or returned.
        return New-SeaiaRejectedResult -Stage 'xml' -Code 'xml_malformed'
    }
}

# Converts many records. One bad or oversized record never stops the next one.
function Convert-SeaiaEventBatch {
    [CmdletBinding()]
    param([string[]]$Xml, [switch]$IncludeScriptText)
    $results = New-Object System.Collections.Generic.List[object]
    foreach ($item in $Xml) {
        $results.Add((Convert-SeaiaEventRecord -Xml $item -IncludeScriptText:$IncludeScriptText))
    }
    return ,$results.ToArray()
}
