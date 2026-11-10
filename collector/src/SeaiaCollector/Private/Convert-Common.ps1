# Convert-Common.ps1 - shared, pure helpers for the SEAIA event converters (PM1 Task 20).
#
# Telemetry is DATA. Nothing here executes, evaluates, interpolates into code, logs, or returns a raw
# hostile value. Normalization either produces the contract form or passes the value through UNCHANGED so
# the server (the single authority, Task 3/10) can reject it with its own closed code.
#
# Bounds are read from collector/contract/event-contract-v1.json (generated from the server schema); this
# file keeps no second set of limits. Ordinary evidence is never shortened (SI-16).

$script:SeaiaBoundFields = @()
$script:SeaiaScriptTextMax = 0

function Initialize-SeaiaContract {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path)
    $text = [System.IO.File]::ReadAllText($Path, (New-Object System.Text.UTF8Encoding($false)))
    $document = ConvertFrom-Json -InputObject $text
    $bound = New-Object System.Collections.Generic.List[object]
    $scriptMax = 0
    foreach ($field in $document.fields) {
        $maxProperty = $field.PSObject.Properties['max_chars']
        if ($null -eq $maxProperty) { continue }
        if ($field.name -ceq 'script_text') {
            $scriptMax = [int]$maxProperty.Value
            continue
        }
        $minProperty = $field.PSObject.Properties['min_chars']
        $minimum = 0
        if ($null -ne $minProperty) { $minimum = [int]$minProperty.Value }
        $bound.Add([pscustomobject]@{ Name = [string]$field.name; Max = [int]$maxProperty.Value; Min = $minimum })
    }
    $script:SeaiaBoundFields = $bound.ToArray()
    $script:SeaiaScriptTextMax = $scriptMax
}

function Get-SeaiaContractSummary {
    return [pscustomobject]@{
        BoundFields   = @($script:SeaiaBoundFields | ForEach-Object { $_.Name })
        ScriptTextMax = $script:SeaiaScriptTextMax
    }
}

function Clear-SeaiaContract {
    $script:SeaiaBoundFields = @()
    $script:SeaiaScriptTextMax = 0
}

function Assert-SeaiaContractLoaded {
    if ($script:SeaiaBoundFields.Count -eq 0 -or $script:SeaiaScriptTextMax -le 0) {
        throw 'The event contract has not been loaded; call Initialize-SeaiaContract first.'
    }
}

# ---------------------------------------------------------------- text measures

function Get-SeaiaCodePointCount {
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return 0 }
    $count = $Text.Length
    foreach ($unit in $Text.ToCharArray()) {
        if ([char]::IsLowSurrogate($unit)) { $count -= 1 }
    }
    return $count
}

function Get-SeaiaSha256Hex {
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes([string]$Text)
    $algorithm = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $algorithm.ComputeHash($bytes) } finally { $algorithm.Dispose() }
    $builder = New-Object System.Text.StringBuilder
    foreach ($byte in $hash) { [void]$builder.Append($byte.ToString('x2')) }
    return $builder.ToString()
}

# ---------------------------------------------------------------- canonical JSON

# Matches Python json.dumps(sort_keys=True, separators=(',', ':'), ensure_ascii=False) for the value types
# events use: string, integer, boolean.
function ConvertTo-SeaiaJsonString {
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.Append('"')
    foreach ($unit in ([string]$Value).ToCharArray()) {
        $code = [int]$unit
        if ($code -eq 34) { [void]$builder.Append('\"') }
        elseif ($code -eq 92) { [void]$builder.Append('\\') }
        elseif ($code -eq 10) { [void]$builder.Append('\n') }
        elseif ($code -eq 13) { [void]$builder.Append('\r') }
        elseif ($code -eq 9) { [void]$builder.Append('\t') }
        elseif ($code -eq 8) { [void]$builder.Append('\b') }
        elseif ($code -eq 12) { [void]$builder.Append('\f') }
        elseif ($code -lt 32) { [void]$builder.Append('\u').Append($code.ToString('x4')) }
        else { [void]$builder.Append($unit) }
    }
    [void]$builder.Append('"')
    return $builder.ToString()
}

function ConvertTo-SeaiaCanonicalJson {
    param([Parameter(Mandatory = $true)]$Value)
    $keys = [string[]]@($Value.Keys)
    [System.Array]::Sort($keys, [System.StringComparer]::Ordinal)
    $builder = New-Object System.Text.StringBuilder
    [void]$builder.Append('{')
    $first = $true
    foreach ($key in $keys) {
        if (-not $first) { [void]$builder.Append(',') }
        $first = $false
        [void]$builder.Append((ConvertTo-SeaiaJsonString $key))
        [void]$builder.Append(':')
        $item = $Value[$key]
        if ($item -is [bool]) {
            if ($item) { [void]$builder.Append('true') } else { [void]$builder.Append('false') }
        }
        elseif ($item -is [int] -or $item -is [long]) {
            [void]$builder.Append($item.ToString([System.Globalization.CultureInfo]::InvariantCulture))
        }
        elseif ($item -is [string]) {
            [void]$builder.Append((ConvertTo-SeaiaJsonString $item))
        }
        else {
            throw 'Unsupported value type for canonical JSON.'
        }
    }
    [void]$builder.Append('}')
    return $builder.ToString()
}

# ---------------------------------------------------------------- results (no raw values, ever)

function New-SeaiaEventResult {
    param([Parameter(Mandatory = $true)][hashtable]$Target)
    return [pscustomobject]@{
        Outcome    = 'event'
        Stage      = ''
        Code       = ''
        Event      = $Target
        Json       = (ConvertTo-SeaiaCanonicalJson $Target)
        Rejections = @()
    }
}

function New-SeaiaRejectedResult {
    param([string]$Stage, [string]$Code, [object[]]$Rejections = @())
    return [pscustomobject]@{
        Outcome    = 'rejected'
        Stage      = $Stage
        Code       = $Code
        Event      = $null
        Json       = ''
        Rejections = @($Rejections)
    }
}

function New-SeaiaIgnoredResult {
    return [pscustomobject]@{ Outcome = 'ignored'; Stage = ''; Code = ''; Event = $null; Json = ''; Rejections = @() }
}

# The hash-only record for an oversized ordinary value: code, field, lengths, SHA-256. Never the value.
function New-SeaiaOversizeRejection {
    param([Parameter(Mandatory = $true)][string]$Field, [Parameter(Mandatory = $true)][string]$Value)
    $chars = Get-SeaiaCodePointCount $Value
    $bytes = [System.Text.Encoding]::UTF8.GetByteCount($Value)
    $hash = Get-SeaiaSha256Hex $Value
    $record = @{
        code         = 'source_value_too_large'
        field        = $Field
        original_bytes = [long]$bytes
        original_chars = [long]$chars
        value_sha256 = $hash
    }
    return [pscustomobject]@{
        Code          = 'source_value_too_large'
        Field         = $Field
        OriginalChars = $chars
        OriginalBytes = $bytes
        ValueSha256   = $hash
        Json          = (ConvertTo-SeaiaCanonicalJson $record)
    }
}

# Every ordinary text field of the finished event is checked against the contract bound (code points).
function Test-SeaiaOrdinaryBounds {
    param([Parameter(Mandatory = $true)][hashtable]$Target)
    Assert-SeaiaContractLoaded
    $found = New-Object System.Collections.Generic.List[object]
    foreach ($bound in $script:SeaiaBoundFields) {
        if (-not $Target.ContainsKey($bound.Name)) { continue }
        $value = $Target[$bound.Name]
        if ($value -isnot [string]) { continue }
        if ((Get-SeaiaCodePointCount $value) -gt $bound.Max) {
            $found.Add((New-SeaiaOversizeRejection -Field $bound.Name -Value $value))
        }
    }
    return ,$found.ToArray()
}

# ---------------------------------------------------------------- normalizers (pass through when unsure)

function Get-SeaiaBasename {
    param([string]$Path)
    return [regex]::Match($Path, '[^\\/]*$').Value
}

function ConvertTo-SeaiaGuidText {
    param([string]$Value)
    $match = [regex]::Match($Value, '^\{?([0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12})\}?$')
    if ($match.Success) { return $match.Groups[1].Value.ToLowerInvariant() }
    return $Value
}

function ConvertTo-SeaiaHexText {
    param([string]$Value, [int]$Length)
    if ([regex]::IsMatch($Value, '^[0-9A-Fa-f]{' + $Length + '}$')) { return $Value.ToLowerInvariant() }
    return $Value
}

# A plain decimal integer becomes a number; anything else stays the original string (the server then
# refuses it as invalid_type). Hex (0x...) is converted only where the source defines hex (Security 4688).
function ConvertTo-SeaiaNumber {
    param([string]$Value, [switch]$Hex)
    if ($Hex) {
        $match = [regex]::Match($Value, '^0[xX]([0-9A-Fa-f]{1,15})$')
        if ($match.Success) { return [Convert]::ToInt64($match.Groups[1].Value, 16) }
        return $Value
    }
    if ([regex]::IsMatch($Value, '^[0-9]{1,18}$')) { return [long]::Parse($Value, [System.Globalization.CultureInfo]::InvariantCulture) }
    return $Value
}

function Get-SeaiaHashPart {
    param([AllowNull()][string]$Hashes, [string]$Algorithm)
    if ([string]::IsNullOrEmpty($Hashes)) { return $null }
    $match = [regex]::Match($Hashes, '(?:^|,)' + [regex]::Escape($Algorithm) + '=([^,]*)', 'IgnoreCase')
    if ($match.Success) { return $match.Groups[1].Value }
    return $null
}

# ---------------------------------------------------------------- event builders (absent stays absent)

function Add-SeaiaText {
    param([hashtable]$Target, [string]$Name, $Value, [switch]$AllowEmpty, [switch]$DashIsAbsent)
    if ($null -eq $Value) { return }
    $text = [string]$Value
    if ($text.Length -eq 0 -and -not $AllowEmpty) { return }
    if ($DashIsAbsent -and $text -ceq '-') { return }
    $Target[$Name] = $text
}

function Add-SeaiaInteger {
    param([hashtable]$Target, [string]$Name, $Value, [switch]$Hex)
    if ($null -eq $Value) { return }
    $text = [string]$Value
    if ($text.Length -eq 0 -or $text -ceq '-') { return }
    $Target[$Name] = ConvertTo-SeaiaNumber -Value $text -Hex:$Hex
}

function Add-SeaiaGuid {
    param([hashtable]$Target, [string]$Name, $Value)
    if ($null -eq $Value -or ([string]$Value).Length -eq 0) { return }
    $Target[$Name] = ConvertTo-SeaiaGuidText -Value ([string]$Value)
}

function Add-SeaiaHash {
    param([hashtable]$Target, [string]$Name, $Value, [int]$Length)
    if ($null -eq $Value -or ([string]$Value).Length -eq 0) { return }
    $Target[$Name] = ConvertTo-SeaiaHexText -Value ([string]$Value) -Length $Length
}

# An image path becomes <path field> verbatim plus the last path segment as the process name.
function Add-SeaiaPathAndName {
    param([hashtable]$Target, [string]$PathName, [string]$NameName, $Value)
    if ($null -eq $Value) { return }
    $text = [string]$Value
    if ($text.Length -eq 0 -or $text -ceq '-') { return }
    $Target[$PathName] = $text
    $base = Get-SeaiaBasename $text
    if ($base.Length -gt 0) { $Target[$NameName] = $base }
}

# SystemTime has 7 fractional digits; the contract keeps at most 6 (microseconds). The shape is checked,
# the calendar is not: an impossible date is passed through and the server answers invalid_timestamp.
function Add-SeaiaTimestamp {
    param([hashtable]$Target, [string]$Name, $Value)
    if ($null -eq $Value -or ([string]$Value).Length -eq 0) { return }
    $text = [string]$Value
    $match = [regex]::Match($text, '^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,6})[0-9]*)?Z$')
    if (-not $match.Success) {
        $Target[$Name] = $text
        return
    }
    if ($match.Groups[2].Success) {
        $Target[$Name] = $match.Groups[1].Value + '.' + $match.Groups[2].Value + 'Z'
    }
    else {
        $Target[$Name] = $match.Groups[1].Value + 'Z'
    }
}

function Join-SeaiaUser {
    param($Domain, $Name)
    if ($null -eq $Name) { return $null }
    $account = [string]$Name
    if ($account.Length -eq 0 -or $account -ceq '-') { return $null }
    if ($null -ne $Domain) {
        $prefix = [string]$Domain
        if ($prefix.Length -gt 0 -and $prefix -cne '-') { return [string]::Concat($prefix, '\', $account) }
    }
    return $account
}

function Get-SeaiaDatum {
    param($Facts, [string]$Name)
    $value = $null
    if ($Facts.Data.TryGetValue($Name, [ref]$value)) { return $value }
    return $null
}

# The ONLY place a script block may be cut. The result is a prefix of at most MaxCodePoints code points,
# never splitting a surrogate pair. script_length / script_sha256 always describe the complete original.
function Get-SeaiaScriptTextPrefix {
    param([string]$Text, [int]$MaxCodePoints)
    $units = 0
    $points = 0
    $length = $Text.Length
    while ($units -lt $length -and $points -lt $MaxCodePoints) {
        if ([char]::IsHighSurrogate($Text[$units]) -and ($units + 1) -lt $length -and [char]::IsLowSurrogate($Text[$units + 1])) {
            $units += 2
        }
        else {
            $units += 1
        }
        $points += 1
    }
    if ($units -ge $length) { return $Text }
    return $Text.Substring(0, $units)
}
