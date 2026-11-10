# Queue.ps1 - bounded, integrity-checked local telemetry queue (PM1 Task 22).
# The SHA-256 header hash detects corruption only. It is not authentication and does not protect
# against the collector account, SYSTEM, or a local administrator.

$script:SeaiaQueueMaxFiles = 200
$script:SeaiaQueueMaxBytes = 64MB
$script:SeaiaQueueMaxAge = [TimeSpan]::FromDays(7)
$script:SeaiaHeaderMaxBytes = 4096
$script:SeaiaQuarantineMaxFiles = 50
$script:SeaiaQuarantineMaxBytes = 20MB

function Test-SeaiaLocalSameVolume {
    param([Parameter(Mandatory = $true)][string]$FirstPath,
          [Parameter(Mandatory = $true)][string]$SecondPath)
    if ($FirstPath.StartsWith('\\') -or $SecondPath.StartsWith('\\')) { return $false }
    $firstRoot = [System.IO.Path]::GetPathRoot([System.IO.Path]::GetFullPath($FirstPath))
    $secondRoot = [System.IO.Path]::GetPathRoot([System.IO.Path]::GetFullPath($SecondPath))
    if ([string]::IsNullOrWhiteSpace($firstRoot) -or [string]::IsNullOrWhiteSpace($secondRoot)) { return $false }
    return [string]::Equals($firstRoot.TrimEnd('\'), $secondRoot.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-SeaiaFileSha256Hex {
    param([Parameter(Mandatory = $true)][byte[]]$Bytes)
    $algorithm = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $algorithm.ComputeHash($Bytes) } finally { $algorithm.Dispose() }
    $builder = New-Object System.Text.StringBuilder
    foreach ($byte in $hash) { [void]$builder.Append($byte.ToString('x2')) }
    return $builder.ToString()
}

function Assert-SeaiaVerifiedRanges {
    param([Parameter(Mandatory = $true)][object[]]$Ranges)
    if ($Ranges.Count -lt 1 -or $Ranges.Count -gt 16) { throw 'queue_ranges_invalid' }
    foreach ($range in $Ranges) {
        $keys = @($range.PSObject.Properties.Name | Sort-Object) -join ','
        if ($range -is [System.Collections.IDictionary]) { $keys = @($range.Keys | Sort-Object) -join ',' }
        if ($keys -cne 'channel,first,last' -or -not (Test-SeaiaChannelName ([string]$range.channel))) { throw 'queue_ranges_invalid' }
        if ($range.first -isnot [int] -and $range.first -isnot [long]) { throw 'queue_ranges_invalid' }
        if ($range.last -isnot [int] -and $range.last -isnot [long]) { throw 'queue_ranges_invalid' }
        if ([long]$range.first -lt 0 -or [long]$range.last -lt [long]$range.first) { throw 'queue_ranges_invalid' }
    }
}

function New-SeaiaQueueHeader {
    param([Parameter(Mandatory = $true)][string]$BatchId,
          [Parameter(Mandatory = $true)][byte[]]$BodyBytes,
          [Parameter(Mandatory = $true)][object[]]$Ranges,
          [Parameter(Mandatory = $true)][string]$Created)
    if (-not [regex]::IsMatch($BatchId, '^[a-z0-9][a-z0-9-]{15,63}$')) { throw 'queue_batch_id_invalid' }
    $createdValue = [datetimeoffset]::MinValue
    if (-not [datetimeoffset]::TryParse($Created, [System.Globalization.CultureInfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$createdValue)) { throw 'queue_created_invalid' }
    if ($BodyBytes.Length -gt $script:SeaiaQueueMaxBytes) { throw 'queue_body_too_large' }
    Assert-SeaiaVerifiedRanges -Ranges $Ranges
    $rangeDocuments = New-Object System.Collections.Generic.List[object]
    foreach ($range in $Ranges) {
        $rangeDocuments.Add(@{ channel = [string]$range.channel; first = [long]$range.first; last = [long]$range.last })
    }
    $content = @{ batch_id = $BatchId; body_bytes = [long]$BodyBytes.Length;
        body_sha256 = (Get-SeaiaFileSha256Hex $BodyBytes); created = $Created; ranges = $rangeDocuments.ToArray(); v = 1 }
    $header = @{ batch_id = $content.batch_id; body_bytes = $content.body_bytes; body_sha256 = $content.body_sha256;
        created = $content.created; header_sha256 = (Get-SeaiaSha256Hex (ConvertTo-SeaiaStateJson $content));
        ranges = $content.ranges; v = 1 }
    $json = ConvertTo-SeaiaStateJson $header
    if ([System.Text.Encoding]::UTF8.GetByteCount($json) -gt $script:SeaiaHeaderMaxBytes) { throw 'queue_header_too_large' }
    return [pscustomobject]@{ Document = $header; Json = $json }
}

function Get-SeaiaQueueUsage {
    param([Parameter(Mandatory = $true)][string]$QueuePath)
    if (-not [System.IO.Directory]::Exists($QueuePath)) { return [pscustomobject]@{ Count = 0; Bytes = [long]0 } }
    $files = @([System.IO.Directory]::GetFiles($QueuePath, '*.batch'))
    $bytes = [long]0
    foreach ($file in $files) { $bytes += ([System.IO.FileInfo]$file).Length }
    return [pscustomobject]@{ Count = $files.Count; Bytes = $bytes }
}

function Test-SeaiaQueueCapacity {
    param([Parameter(Mandatory = $true)][string]$QueuePath,
          [Parameter(Mandatory = $true)][long]$IncomingBytes)
    if ($IncomingBytes -lt 0) { throw 'queue_size_invalid' }
    $usage = Get-SeaiaQueueUsage -QueuePath $QueuePath
    return ($usage.Count + 1 -le $script:SeaiaQueueMaxFiles) -and
        ($usage.Bytes + $IncomingBytes -le $script:SeaiaQueueMaxBytes)
}

function Write-SeaiaQueueFile {
    param([Parameter(Mandatory = $true)][string]$QueuePath,
          [Parameter(Mandatory = $true)][string]$TemporaryPath,
          [Parameter(Mandatory = $true)][long]$BatchSequence,
          [Parameter(Mandatory = $true)][string]$BatchId,
          [Parameter(Mandatory = $true)][byte[]]$BodyBytes,
          [Parameter(Mandatory = $true)][object[]]$Ranges,
          [Parameter(Mandatory = $true)][string]$Created)
    if ($BatchSequence -lt 1) { throw 'queue_sequence_invalid' }
    if (-not (Test-SeaiaLocalSameVolume -FirstPath $QueuePath -SecondPath $TemporaryPath)) { throw 'queue_volume_invalid' }
    $header = New-SeaiaQueueHeader -BatchId $BatchId -BodyBytes $BodyBytes -Ranges $Ranges -Created $Created
    $headerBytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($header.Json + "`n")
    $total = [long]$headerBytes.Length + [long]$BodyBytes.Length
    if (-not (Test-SeaiaQueueCapacity -QueuePath $QueuePath -IncomingBytes $total)) { throw 'queue_full' }
    [void][System.IO.Directory]::CreateDirectory($QueuePath)
    [void][System.IO.Directory]::CreateDirectory($TemporaryPath)
    $name = $BatchSequence.ToString([System.Globalization.CultureInfo]::InvariantCulture) + '-' + $BatchId + '.batch'
    $destination = [System.IO.Path]::Combine($QueuePath, $name)
    if ([System.IO.File]::Exists($destination)) { throw 'queue_file_exists' }
    $temporary = [System.IO.Path]::Combine($TemporaryPath, ($name + '.tmp-' + [guid]::NewGuid().ToString('N')))
    $stream = New-Object System.IO.FileStream($temporary, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write,
        [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::WriteThrough)
    try {
        $stream.Write($headerBytes, 0, $headerBytes.Length)
        $stream.Write($BodyBytes, 0, $BodyBytes.Length)
        $stream.Flush($true)
    }
    finally { $stream.Dispose() }
    try { [System.IO.File]::Move($temporary, $destination) }
    finally { if ([System.IO.File]::Exists($temporary)) { [System.IO.File]::Delete($temporary) } }
    return $destination
}

function Read-SeaiaQueueFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    $file = [System.IO.FileInfo]$Path
    if (-not $file.Exists) { throw 'queue_missing' }
    $stream = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::Read)
    try {
        $headerBuffer = New-Object byte[] ($script:SeaiaHeaderMaxBytes + 2)
        $read = $stream.Read($headerBuffer, 0, $headerBuffer.Length)
        $newline = -1
        for ($position = 0; $position -lt $read; $position += 1) {
            if ($headerBuffer[$position] -eq 10) { $newline = $position; break }
        }
        if ($newline -lt 0 -or $newline -gt $script:SeaiaHeaderMaxBytes) { throw 'queue_header_invalid' }
        $headerBytes = New-Object byte[] $newline
        [System.Array]::Copy($headerBuffer, 0, $headerBytes, 0, $newline)
        try { $headerText = (New-Object System.Text.UTF8Encoding($false, $true)).GetString($headerBytes); $header = ConvertFrom-Json $headerText }
        catch { throw 'queue_header_invalid' }
        $keys = @($header.PSObject.Properties.Name | Sort-Object) -join ','
        if ($keys -cne 'batch_id,body_bytes,body_sha256,created,header_sha256,ranges,v' -or $header.v -ne 1) { throw 'queue_header_invalid' }
        $createdValue = [datetimeoffset]::MinValue
        if (-not [regex]::IsMatch([string]$header.batch_id, '^[a-z0-9][a-z0-9-]{15,63}$') -or
            -not [datetimeoffset]::TryParse([string]$header.created, [System.Globalization.CultureInfo]::InvariantCulture,
                [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$createdValue)) { throw 'queue_header_invalid' }
        if ($header.body_bytes -isnot [int] -and $header.body_bytes -isnot [long]) { throw 'queue_header_invalid' }
        if ([long]$header.body_bytes -lt 0 -or [long]$header.body_bytes -gt $script:SeaiaQueueMaxBytes -or
            -not [regex]::IsMatch([string]$header.body_sha256, '^[0-9a-f]{64}$') -or
            -not [regex]::IsMatch([string]$header.header_sha256, '^[0-9a-f]{64}$')) { throw 'queue_header_invalid' }
        Assert-SeaiaVerifiedRanges -Ranges @($header.ranges)
        $content = @{ batch_id = [string]$header.batch_id; body_bytes = [long]$header.body_bytes;
            body_sha256 = [string]$header.body_sha256; created = [string]$header.created; ranges = @($header.ranges); v = 1 }
        if ([string]$header.header_sha256 -cne (Get-SeaiaSha256Hex (ConvertTo-SeaiaStateJson $content))) { throw 'queue_header_hash_mismatch' }
        $nameMatch = [regex]::Match($file.Name, '^([1-9][0-9]*)-([a-z0-9][a-z0-9-]{15,63})\.batch$')
        if (-not $nameMatch.Success -or $nameMatch.Groups[2].Value -cne [string]$header.batch_id) { throw 'queue_name_mismatch' }
        $bodyOffset = [long]$newline + 1
        if ($file.Length - $bodyOffset -ne [long]$header.body_bytes) { throw 'queue_body_size_mismatch' }
        $stream.Position = $bodyOffset
        $body = New-Object byte[] ([int]$header.body_bytes)
        $offset = 0
        while ($offset -lt $body.Length) {
            $amount = $stream.Read($body, $offset, $body.Length - $offset)
            if ($amount -le 0) { throw 'queue_body_size_mismatch' }
            $offset += $amount
        }
        if ((Get-SeaiaFileSha256Hex $body) -cne [string]$header.body_sha256) { throw 'queue_body_hash_mismatch' }
        return [pscustomobject]@{ BatchId = [string]$header.batch_id; BatchSequence = [long]$nameMatch.Groups[1].Value;
            BodyBytes = $body; Header = $header; Path = $Path; Ranges = @($header.ranges) }
    }
    finally { $stream.Dispose() }
}

function Read-SeaiaQuarantineCounter {
    param([string]$Path)
    if (-not [System.IO.File]::Exists($Path)) { return [pscustomobject]@{ Quarantined = [long]0; Purged = [long]0 } }
    try { $item = ConvertFrom-Json ([System.IO.File]::ReadAllText($Path)) } catch { throw 'quarantine_counter_corrupt' }
    if ($item.v -ne 1 -or [long]$item.quarantined_files -lt 0 -or [long]$item.quarantine_purged -lt 0) { throw 'quarantine_counter_corrupt' }
    return [pscustomobject]@{ Quarantined = [long]$item.quarantined_files; Purged = [long]$item.quarantine_purged }
}

function Write-SeaiaQuarantineCounter {
    param([string]$Path, [long]$Quarantined, [long]$Purged)
    $document = @{ quarantine_purged = $Purged; quarantined_files = $Quarantined; v = 1 }
    Write-SeaiaAtomicUtf8File -Path $Path -Text (ConvertTo-SeaiaStateJson $document)
}

function Limit-SeaiaQuarantine {
    param([Parameter(Mandatory = $true)][string]$QuarantinePath,
          [Parameter(Mandatory = $true)][string]$CounterPath)
    $counter = Read-SeaiaQuarantineCounter -Path $CounterPath
    $purged = $counter.Purged
    while ($true) {
        $files = @([System.IO.Directory]::GetFiles($QuarantinePath) | ForEach-Object { [System.IO.FileInfo]$_ } | Sort-Object LastWriteTimeUtc, Name)
        $bytes = [long]0
        foreach ($file in $files) { $bytes += $file.Length }
        if ($files.Count -le $script:SeaiaQuarantineMaxFiles -and $bytes -le $script:SeaiaQuarantineMaxBytes) { break }
        [System.IO.File]::Delete($files[0].FullName)
        $purged += 1
    }
    Write-SeaiaQuarantineCounter -Path $CounterPath -Quarantined $counter.Quarantined -Purged $purged
}

function Move-SeaiaQueueToQuarantine {
    param([Parameter(Mandatory = $true)][string]$Path,
          [Parameter(Mandatory = $true)][string]$QuarantinePath,
          [Parameter(Mandatory = $true)][string]$CounterPath,
          [Parameter(Mandatory = $true)][string]$Reason)
    if (-not [regex]::IsMatch($Reason, '^[a-z][a-z0-9_]{0,63}$')) { throw 'quarantine_reason_invalid' }
    if (-not (Test-SeaiaLocalSameVolume -FirstPath $Path -SecondPath $QuarantinePath)) { throw 'queue_volume_invalid' }
    [void][System.IO.Directory]::CreateDirectory($QuarantinePath)
    $name = [System.IO.Path]::GetFileName($Path) + '.' + $Reason + '.' + [guid]::NewGuid().ToString('N')
    $destination = [System.IO.Path]::Combine($QuarantinePath, $name)
    [System.IO.File]::Move($Path, $destination)
    $counter = Read-SeaiaQuarantineCounter -Path $CounterPath
    Write-SeaiaQuarantineCounter -Path $CounterPath -Quarantined ($counter.Quarantined + 1) -Purged $counter.Purged
    Limit-SeaiaQuarantine -QuarantinePath $QuarantinePath -CounterPath $CounterPath
    return $destination
}

function Test-SeaiaQueueFileOrQuarantine {
    param([string]$Path, [string]$QuarantinePath, [string]$CounterPath)
    try { return Read-SeaiaQueueFile -Path $Path }
    catch {
        $code = [string]$_.Exception.Message
        if (-not [regex]::IsMatch($code, '^queue_[a-z_]+$')) { $code = 'queue_corrupt' }
        [void](Move-SeaiaQueueToQuarantine -Path $Path -QuarantinePath $QuarantinePath -CounterPath $CounterPath -Reason $code)
        return [pscustomobject]@{ Error = $code; Path = $Path }
    }
}

function Move-SeaiaExpiredQueueFiles {
    param([string]$QueuePath, [string]$QuarantinePath, [string]$CounterPath,
          [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not [System.IO.Directory]::Exists($QueuePath)) { return 0 }
    $moved = 0
    foreach ($path in [System.IO.Directory]::GetFiles($QueuePath, '*.batch')) {
        if ($NowUtc - ([System.IO.FileInfo]$path).LastWriteTimeUtc -gt $script:SeaiaQueueMaxAge) {
            [void](Move-SeaiaQueueToQuarantine -Path $path -QuarantinePath $QuarantinePath -CounterPath $CounterPath -Reason 'queue_expired')
            $moved += 1
        }
    }
    return $moved
}

function Get-SeaiaQueuedRangeEnd {
    param([string]$QueuePath, [string]$Channel)
    $maximum = [long]0
    if (-not [System.IO.Directory]::Exists($QueuePath)) { return $maximum }
    foreach ($path in [System.IO.Directory]::GetFiles($QueuePath, '*.batch')) {
        $item = Read-SeaiaQueueFile -Path $path
        foreach ($range in @($item.Ranges)) {
            if ([string]$range.channel -ceq $Channel -and [long]$range.last -gt $maximum) { $maximum = [long]$range.last }
        }
    }
    return $maximum
}

function Test-SeaiaWrapRisk {
    param([long]$OldestRecordId, [long]$NewestRecordId, [long]$Cursor)
    if ($NewestRecordId -le $OldestRecordId -or $Cursor -ge $NewestRecordId) { return $false }
    $unread = $NewestRecordId - $Cursor
    $retained = $NewestRecordId - $OldestRecordId
    return ($unread * 5) -ge ($retained * 4)
}
