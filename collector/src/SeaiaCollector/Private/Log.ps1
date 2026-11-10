# Log.ps1 - bounded structured operational log with mandatory redaction (PM1 Task 24).

function Invoke-SeaiaLogRotation {
    param([Parameter(Mandatory = $true)][string]$Path,
          [long]$MaximumBytes = 5242880,
          [int]$KeepFiles = 5,
          [long]$IncomingBytes = 0)
    if ($MaximumBytes -lt 1024 -or $KeepFiles -lt 1 -or $KeepFiles -gt 100) { throw 'log_config_invalid' }
    if (-not [IO.File]::Exists($Path) -or ([IO.FileInfo]$Path).Length + $IncomingBytes -le $MaximumBytes) { return }
    for ($number = $KeepFiles; $number -ge 1; $number -= 1) {
        $destination = $Path + '.' + $number
        $source = if ($number -eq 1) { $Path } else { $Path + '.' + ($number - 1) }
        if ([IO.File]::Exists($destination)) { [IO.File]::Delete($destination) }
        if ([IO.File]::Exists($source)) { [IO.File]::Move($source, $destination) }
    }
}

function Write-SeaiaOperationalLog {
    param([Parameter(Mandatory = $true)][string]$Path,
          [Parameter(Mandatory = $true)][string]$Code,
          [hashtable]$Fields = @{},
          [long]$MaximumBytes = 5242880,
          [int]$KeepFiles = 5,
          [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not [regex]::IsMatch($Code, '^[a-z][a-z0-9_]{0,63}$')) { throw 'log_code_invalid' }
    $record = @{ ts=$NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.ffffffZ'); code=$Code }
    foreach ($name in $Fields.Keys) {
        if (-not [regex]::IsMatch([string]$name, '^(batch_id|channel|count|duration_ms|state|status)$')) { throw 'log_field_invalid' }
        $value = $Fields[$name]
        if ($value -is [int] -or $value -is [long] -or $value -is [bool]) { $record[[string]$name] = $value; continue }
        if ($value -isnot [string] -or -not [regex]::IsMatch($value, '^[A-Za-z0-9._:/+-]{0,128}$')) { throw 'log_value_invalid' }
        $record[[string]$name] = Protect-SeaiaLogText $value
    }
    $line = (ConvertTo-SeaiaStateJson $record) + "`n"
    $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($line)
    $directory = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Path))
    if (-not [IO.Directory]::Exists($directory)) { [void][IO.Directory]::CreateDirectory($directory) }
    Invoke-SeaiaLogRotation $Path $MaximumBytes $KeepFiles $bytes.Length
    $stream = New-Object IO.FileStream($Path, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read, 4096, [IO.FileOptions]::WriteThrough)
    try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
}
