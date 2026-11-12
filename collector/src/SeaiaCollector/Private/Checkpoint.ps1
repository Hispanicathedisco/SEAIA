# Checkpoint.ps1 - crash-safe collector cursors (PM1 Task 21).
#
# A server response is never accepted here.  Cursor positions come only from a locally verified
# queue header.  Missing state means a first run; malformed, modified, or unsupported state fails closed.

function ConvertTo-SeaiaStateJson {
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { if ($Value) { return 'true' } else { return 'false' } }
    if ($Value -is [byte] -or $Value -is [int16] -or $Value -is [int] -or $Value -is [long]) {
        return $Value.ToString([System.Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Value -is [string]) { return ConvertTo-SeaiaJsonString $Value }
    if ($Value -is [System.Collections.IDictionary]) {
        $names = [string[]]@($Value.Keys)
        [System.Array]::Sort($names, [System.StringComparer]::Ordinal)
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($name in $names) {
            $parts.Add((ConvertTo-SeaiaJsonString $name) + ':' + (ConvertTo-SeaiaStateJson $Value[$name]))
        }
        return '{' + ($parts -join ',') + '}'
    }
    if ($Value -is [System.Management.Automation.PSCustomObject]) {
        $map = @{}
        foreach ($property in $Value.PSObject.Properties) { $map[$property.Name] = $property.Value }
        return ConvertTo-SeaiaStateJson $map
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = New-Object System.Collections.Generic.List[string]
        foreach ($item in $Value) { $items.Add((ConvertTo-SeaiaStateJson $item)) }
        return '[' + ($items -join ',') + ']'
    }
    throw 'Unsupported state value type.'
}

function Write-SeaiaAtomicUtf8File {
    param([Parameter(Mandatory = $true)][string]$Path,
          [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $directory = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($Path))
    if (-not [System.IO.Directory]::Exists($directory)) { [void][System.IO.Directory]::CreateDirectory($directory) }
    $unique = [guid]::NewGuid().ToString('N')
    $temporary = [System.IO.Path]::Combine($directory, ([System.IO.Path]::GetFileName($Path) + '.tmp-' + $unique))
    $backup = [System.IO.Path]::Combine($directory, ([System.IO.Path]::GetFileName($Path) + '.bak-' + $unique))
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($Text)
    $stream = New-Object System.IO.FileStream($temporary, [System.IO.FileMode]::CreateNew,
        [System.IO.FileAccess]::Write, [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::WriteThrough)
    try {
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    }
    finally { $stream.Dispose() }
    $completed = $false
    try {
        if ([System.IO.File]::Exists($Path)) { [System.IO.File]::Replace($temporary, $Path, $backup, $true) }
        else { [System.IO.File]::Move($temporary, $Path) }
        $completed = $true
    }
    finally {
        if ([System.IO.File]::Exists($temporary)) { [System.IO.File]::Delete($temporary) }
        if ($completed -and [System.IO.File]::Exists($backup)) { [System.IO.File]::Delete($backup) }
    }
}

function Sort-SeaiaCheckpointChannels {
    param([object[]]$Channels = @())
    # Windows PowerShell 5.1 does not reliably resolve hashtable keys through
    # Sort-Object -Property.  Sort explicitly so persisted hashes are identical
    # for hashtables and ConvertFrom-Json PSCustomObjects on every supported host.
    $ordered = New-Object System.Collections.Generic.List[object]
    foreach ($entry in @($Channels)) {
        $name = if ($entry -is [System.Collections.IDictionary]) {
            [string]$entry['channel']
        }
        else { [string]$entry.channel }
        $index = 0
        while ($index -lt $ordered.Count) {
            $other = $ordered[$index]
            $otherName = if ($other -is [System.Collections.IDictionary]) {
                [string]$other['channel']
            }
            else { [string]$other.channel }
            if ([System.StringComparer]::Ordinal.Compare($name, $otherName) -lt 0) { break }
            $index += 1
        }
        $ordered.Insert($index, $entry)
    }
    return $ordered.ToArray()
}

function New-SeaiaCheckpointDocument {
    param([long]$Sequence = 0, [object[]]$Channels = @())
    $orderedChannels = @(Sort-SeaiaCheckpointChannels -Channels $Channels)
    $content = @{ channels = $orderedChannels; seq = [long]$Sequence; v = 1 }
    return @{ channels = $orderedChannels; content_sha256 = (Get-SeaiaSha256Hex (ConvertTo-SeaiaStateJson $content)); seq = [long]$Sequence; v = 1 }
}

function Test-SeaiaChannelName {
    param([string]$Channel)
    return $Channel -ceq 'Microsoft-Windows-Sysmon/Operational' -or
        $Channel -ceq 'Microsoft-Windows-PowerShell/Operational' -or $Channel -ceq 'Security'
}

function Read-SeaiaCheckpoint {
    param([Parameter(Mandatory = $true)][string]$Path)
    if (-not [System.IO.File]::Exists($Path)) { return New-SeaiaCheckpointDocument }
    try {
        $text = [System.IO.File]::ReadAllText($Path, (New-Object System.Text.UTF8Encoding($false, $true)))
        $document = ConvertFrom-Json -InputObject $text
    }
    catch { throw 'checkpoint_corrupt' }
    $keys = @($document.PSObject.Properties.Name | Sort-Object)
    if (($keys -join ',') -cne 'channels,content_sha256,seq,v') { throw 'checkpoint_corrupt' }
    if ($document.v -isnot [int] -or $document.v -ne 1) { throw 'checkpoint_version_unsupported' }
    if ($document.seq -isnot [int] -and $document.seq -isnot [long]) { throw 'checkpoint_corrupt' }
    if ([long]$document.seq -lt 0) { throw 'checkpoint_corrupt' }
    $channels = @($document.channels)
    $seen = @{}
    $normalized = New-Object System.Collections.Generic.List[object]
    foreach ($entry in $channels) {
        $entryKeys = @($entry.PSObject.Properties.Name | Sort-Object)
        if (($entryKeys -join ',') -cne 'channel,last_record_id') { throw 'checkpoint_corrupt' }
        if (-not (Test-SeaiaChannelName ([string]$entry.channel))) { throw 'checkpoint_corrupt' }
        if ($entry.last_record_id -isnot [int] -and $entry.last_record_id -isnot [long]) { throw 'checkpoint_corrupt' }
        if ([long]$entry.last_record_id -lt 0 -or $seen.ContainsKey([string]$entry.channel)) { throw 'checkpoint_corrupt' }
        $seen[[string]$entry.channel] = $true
        $normalized.Add(@{ channel = [string]$entry.channel; last_record_id = [long]$entry.last_record_id })
    }
    $content = @{ channels = @(Sort-SeaiaCheckpointChannels -Channels $normalized.ToArray()); seq = [long]$document.seq; v = 1 }
    $expected = Get-SeaiaSha256Hex (ConvertTo-SeaiaStateJson $content)
    if ([string]$document.content_sha256 -cne $expected) { throw 'checkpoint_corrupt' }
    return New-SeaiaCheckpointDocument -Sequence ([long]$document.seq) -Channels $content.channels
}

function Write-SeaiaCheckpoint {
    param([Parameter(Mandatory = $true)][string]$Path,
          [Parameter(Mandatory = $true)]$Document)
    Write-SeaiaAtomicUtf8File -Path $Path -Text (ConvertTo-SeaiaStateJson $Document)
}

function Update-SeaiaCheckpointFromVerifiedRanges {
    param([Parameter(Mandatory = $true)][string]$Path,
          [Parameter(Mandatory = $true)][object[]]$VerifiedRanges,
          [Parameter(Mandatory = $true)][long]$BatchSequence)
    if ($BatchSequence -lt 1) { throw 'checkpoint_range_invalid' }
    $current = Read-SeaiaCheckpoint -Path $Path
    $positions = @{}
    foreach ($entry in @($current.channels)) { $positions[[string]$entry.channel] = [long]$entry.last_record_id }
    foreach ($range in $VerifiedRanges) {
        if (-not (Test-SeaiaChannelName ([string]$range.channel))) { throw 'checkpoint_range_invalid' }
        if (($range.first -isnot [int] -and $range.first -isnot [long]) -or
            ($range.last -isnot [int] -and $range.last -isnot [long])) { throw 'checkpoint_range_invalid' }
        $first = [long]$range.first; $last = [long]$range.last
        if ($first -lt 0 -or $last -lt $first) { throw 'checkpoint_range_invalid' }
        $old = 0
        if ($positions.ContainsKey([string]$range.channel)) { $old = $positions[[string]$range.channel] }
        if ($last -gt $old) { $positions[[string]$range.channel] = $last }
    }
    $channels = New-Object System.Collections.Generic.List[object]
    foreach ($name in $positions.Keys) { $channels.Add(@{ channel = $name; last_record_id = [long]$positions[$name] }) }
    $sequence = [Math]::Max([long]$current.seq, $BatchSequence)
    $next = New-SeaiaCheckpointDocument -Sequence $sequence -Channels $channels.ToArray()
    if ((ConvertTo-SeaiaStateJson $next) -cne (ConvertTo-SeaiaStateJson $current)) {
        Write-SeaiaCheckpoint -Path $Path -Document $next
    }
    return $next
}

function Get-SeaiaCheckpointPosition {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Channel)
    $document = Read-SeaiaCheckpoint -Path $Path
    foreach ($entry in @($document.channels)) { if ($entry.channel -ceq $Channel) { return [long]$entry.last_record_id } }
    return [long]0
}

function Test-SeaiaRangeNeedsRead {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Channel,
          [Parameter(Mandatory = $true)][long]$Last)
    return (Get-SeaiaCheckpointPosition -Path $Path -Channel $Channel) -lt $Last
}
