# Config.ps1 - closed, local-only collector configuration (PM1 Task 23).

function Test-SeaiaLoopbackHost {
    param([Parameter(Mandatory = $true)][string]$HostName)
    if ($HostName -ieq 'localhost') { return $true }
    $candidate = $HostName.Trim('[',']')
    $address = $null
    return [Net.IPAddress]::TryParse($candidate, [ref]$address) -and [Net.IPAddress]::IsLoopback($address)
}

function Resolve-SeaiaServerUri {
    param([Parameter(Mandatory = $true)][string]$ServerUrl,
          [bool]$AllowLoopbackHttp = $false)
    $uri = $null
    if (-not [uri]::TryCreate($ServerUrl, [UriKind]::Absolute, [ref]$uri)) { throw 'config_server_url_invalid' }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo) -or -not [string]::IsNullOrEmpty($uri.Query) -or
        -not [string]::IsNullOrEmpty($uri.Fragment)) { throw 'config_server_url_invalid' }
    if ($uri.Scheme -cne 'https' -and -not ($uri.Scheme -ceq 'http' -and $AllowLoopbackHttp -and (Test-SeaiaLoopbackHost $uri.Host))) {
        throw 'config_server_url_insecure'
    }
    if ($uri.AbsolutePath -ne '/') { throw 'config_server_url_invalid' }
    return $uri
}

function Test-SeaiaConfigInteger {
    param($Value, [long]$Minimum, [long]$Maximum)
    return ($Value -is [int] -or $Value -is [long]) -and [long]$Value -ge $Minimum -and [long]$Value -le $Maximum
}

function Read-SeaiaCollectorConfig {
    param([Parameter(Mandatory = $true)][string]$Path)
    try {
        $text = [System.IO.File]::ReadAllText($Path, (New-Object System.Text.UTF8Encoding($false, $true)))
        $config = ConvertFrom-Json -InputObject $text
    }
    catch { throw 'config_invalid_json' }
    $allowed = @('schema_version','server_url','channels','collect_script_text','poll_interval_seconds',
        'heartbeat_interval_seconds','page_max_records','page_max_bytes','batch_max_events','batch_max_bytes',
        'queue_max_files','queue_max_bytes','queue_max_age_days','dead_letter_max_bytes','dead_letter_keep_files',
        'log_max_bytes','log_keep_files','allow_loopback_http','use_system_proxy','server_cert_sha256',
        'allow_pinned_untrusted_lab_certificate')
    foreach ($property in $config.PSObject.Properties) {
        if ([string]$property.Name -notin $allowed) { throw 'config_unknown_field' }
    }
    foreach ($required in @('schema_version','server_url','channels','collect_script_text','poll_interval_seconds',
        'heartbeat_interval_seconds','page_max_records','page_max_bytes','batch_max_events','batch_max_bytes',
        'queue_max_files','queue_max_bytes','queue_max_age_days','dead_letter_max_bytes','dead_letter_keep_files',
        'log_max_bytes','log_keep_files')) {
        if ($null -eq $config.PSObject.Properties[$required]) { throw 'config_missing_field' }
    }
    if ($config.schema_version -isnot [int] -or $config.schema_version -ne 1) { throw 'config_version_unsupported' }
    if ($config.server_url -isnot [string]) { throw 'config_server_url_invalid' }
    $allowLoopback = $false
    if ($null -ne $config.PSObject.Properties['allow_loopback_http']) {
        if ($config.allow_loopback_http -isnot [bool]) { throw 'config_invalid_type' }
        $allowLoopback = $config.allow_loopback_http
    }
    $useProxy = $false
    if ($null -ne $config.PSObject.Properties['use_system_proxy']) {
        if ($config.use_system_proxy -isnot [bool]) { throw 'config_invalid_type' }
        $useProxy = $config.use_system_proxy
    }
    $config | Add-Member -NotePropertyName validated_server_uri -NotePropertyValue (Resolve-SeaiaServerUri $config.server_url $allowLoopback)
    $config | Add-Member -NotePropertyName validated_use_system_proxy -NotePropertyValue $useProxy
    $channels = @($config.channels)
    if ($channels.Count -lt 1 -or $channels.Count -gt 3 -or @($channels | Select-Object -Unique).Count -ne $channels.Count) { throw 'config_channels_invalid' }
    foreach ($channel in $channels) { if ($channel -isnot [string] -or -not (Test-SeaiaChannelName $channel)) { throw 'config_channels_invalid' } }
    if ($config.collect_script_text -isnot [bool]) { throw 'config_invalid_type' }
    $bounds = @{
        poll_interval_seconds=@(1,3600); heartbeat_interval_seconds=@(10,3600); page_max_records=@(1,10000);
        page_max_bytes=@(1024,67108864); batch_max_events=@(1,10000); batch_max_bytes=@(1024,67108864);
        queue_max_files=@(1,100000); queue_max_bytes=@(1024,10737418240); queue_max_age_days=@(1,365);
        dead_letter_max_bytes=@(1024,1073741824); dead_letter_keep_files=@(1,100);
        log_max_bytes=@(1024,1073741824); log_keep_files=@(1,100)
    }
    foreach ($name in $bounds.Keys) {
        if (-not (Test-SeaiaConfigInteger $config.$name $bounds[$name][0] $bounds[$name][1])) { throw 'config_value_out_of_range' }
    }
    if ([long]$config.batch_max_bytes -gt [long]$config.page_max_bytes) { throw 'config_value_out_of_range' }
    $pin = $null
    if ($null -ne $config.PSObject.Properties['server_cert_sha256']) {
        if ($config.server_cert_sha256 -isnot [string] -or -not [regex]::IsMatch($config.server_cert_sha256, '^[0-9A-Fa-f]{64}$')) { throw 'config_certificate_pin_invalid' }
        $pin = $config.server_cert_sha256.ToUpperInvariant()
    }
    $labFallback = $false
    if ($null -ne $config.PSObject.Properties['allow_pinned_untrusted_lab_certificate']) {
        if ($config.allow_pinned_untrusted_lab_certificate -isnot [bool]) { throw 'config_invalid_type' }
        $labFallback = $config.allow_pinned_untrusted_lab_certificate
    }
    if ($labFallback -and $null -eq $pin) { throw 'config_certificate_pin_required' }
    $config | Add-Member -NotePropertyName validated_server_cert_sha256 -NotePropertyValue $pin
    $config | Add-Member -NotePropertyName validated_lab_certificate_fallback -NotePropertyValue $labFallback
    return $config
}
