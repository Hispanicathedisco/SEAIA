# Convert.Tests.ps1 - Pester 5 tests for the SEAIA event converters (PM1 Task 20).
#
# Run on Windows (VM gate):  Invoke-Pester -Path .\collector\tests\Convert.Tests.ps1 -Output Detailed
# Every fixture under collector/fixtures is converted and compared with its expected JSON BYTE FOR BYTE.
# Fixture categories are encoded in the file-name prefix, exactly as in tests/test_collector_contract.py.

BeforeDiscovery {
    $collectorRoot = Split-Path -Parent $PSScriptRoot
    $eventsDir = Join-Path (Join-Path $collectorRoot 'fixtures') 'events'
    $stems = @(Get-ChildItem -LiteralPath $eventsDir -Filter '*.xml' | ForEach-Object { $_.BaseName } | Sort-Object)

    $eventCases = @()
    $scriptCases = @()
    $xmlCases = @()
    $oversizeCases = @()
    foreach ($stem in $stems) {
        if ($stem.StartsWith('hostile-xml-')) { $xmlCases += @{ Stem = $stem } }
        elseif ($stem.StartsWith('boundary-over-') -or $stem.StartsWith('page-oversized-')) { $oversizeCases += @{ Stem = $stem } }
        elseif ($stem.StartsWith('hostile-field-')) { }       # covered by the explicit table below
        else {
            $eventCases += @{ Stem = $stem }
            if ($stem.StartsWith('script-')) { $scriptCases += @{ Stem = $stem } }
        }
    }

    # Values the converter must pass through UNCHANGED so the server can refuse them (design: the server is
    # the single authority). Field = $null means the field must simply be absent.
    $passThroughCases = @(
        @{ Stem = 'hostile-field-guid-invalid'; Field = 'process_guid'; Raw = '{not-a-guid}' }
        @{ Stem = 'hostile-field-ip-invalid'; Field = 'src_ip'; Raw = '999.999.1.1' }
        @{ Stem = 'hostile-field-hash-invalid'; Field = 'sha256'; Raw = ('z' * 64) }
        @{ Stem = 'hostile-field-enum-invalid'; Field = 'protocol'; Raw = 'icmp-evil' }
        @{ Stem = 'hostile-field-timestamp-invalid'; Field = 'ts'; Raw = '2026-13-45T25:61:61.123456Z' }
        @{ Stem = 'hostile-field-type-pid'; Field = 'pid'; Raw = 'twelve' }
        @{ Stem = 'hostile-field-type-port'; Field = 'src_port'; Raw = 'https' }
    )
    $absentCases = @(
        @{ Stem = 'hostile-field-missing-host'; Field = 'host' }
        @{ Stem = 'hostile-field-missing-record-id'; Field = 'source_record_id' }
    )
    $unsupportedIds = @(@{ EventId = '9999' })
    $boundaryFields = @(
        @{ Field = 'command_line' }, @{ Field = 'file_path' }, @{ Field = 'dns_query' },
        @{ Field = 'registry_value' }, @{ Field = 'user' })
}

BeforeAll {
    $script:Collector = Split-Path -Parent $PSScriptRoot
    $script:Private = Join-Path (Join-Path (Join-Path $script:Collector 'src') 'SeaiaCollector') 'Private'
    $script:Events = Join-Path (Join-Path $script:Collector 'fixtures') 'events'
    $script:Expected = Join-Path (Join-Path $script:Collector 'fixtures') 'expected'

    . (Join-Path $script:Private 'Convert-Common.ps1')
    . (Join-Path $script:Private 'Convert-EventXml.ps1')
    . (Join-Path $script:Private 'Convert-SysmonEvent.ps1')
    . (Join-Path $script:Private 'Convert-SecurityEvent.ps1')
    . (Join-Path $script:Private 'Convert-PowerShellEvent.ps1')
    . (Join-Path $script:Private 'Convert-SeaiaRecord.ps1')
    Initialize-SeaiaContract -Path (Join-Path (Join-Path $script:Collector 'contract') 'event-contract-v1.json')

    function Read-Text([string]$Path) {
        return [System.IO.File]::ReadAllText($Path, (New-Object System.Text.UTF8Encoding($false)))
    }
    function Read-EventXml([string]$Stem) { return Read-Text (Join-Path $script:Events ($Stem + '.xml')) }
    function Read-ExpectedText([string]$Name) { return Read-Text (Join-Path $script:Expected ($Name + '.json')) }
    function Read-ExpectedObject([string]$Name) { return ConvertFrom-Json -InputObject (Read-ExpectedText $Name) }

    # Test-only: reads one EventData value from a TRUSTED repository fixture (never from telemetry at runtime).
    function Read-FixtureData([string]$Stem, [string]$DataName) {
        $document = New-Object System.Xml.XmlDocument
        $document.PreserveWhitespace = $true
        $document.LoadXml((Read-EventXml $Stem))
        $namespaces = New-Object System.Xml.XmlNamespaceManager($document.NameTable)
        $namespaces.AddNamespace('e', 'http://schemas.microsoft.com/win/2004/08/events/event')
        foreach ($node in $document.SelectNodes('/e:Event/e:EventData/e:Data', $namespaces)) {
            if ($node.GetAttribute('Name') -ceq $DataName) { return $node.InnerText }
        }
        return $null
    }
    $script:DataNames = @{
        command_line = 'CommandLine'; file_path = 'TargetFilename'; dns_query = 'QueryName'
        registry_value = 'Details'; user = 'User'
    }
}

Describe 'Convert-SeaiaEventRecord: acceptable fixtures' {
    It 'produces the expected JSON byte for byte: <Stem>' -ForEach $eventCases {
        $result = Convert-SeaiaEventRecord -Xml (Read-EventXml $Stem)
        $result.Outcome | Should -BeExactly 'event'
        ($result.Json + "`n") | Should -BeExactly (Read-ExpectedText $Stem)
    }

    It 'never lets an unknown EventData name through' {
        $result = Convert-SeaiaEventRecord -Xml (Read-EventXml 'hostile-inert-unknown-eventdata')
        $result.Outcome | Should -BeExactly 'event'
        $result.Json.Contains('EvilUnknownField') | Should -BeFalse
        $result.Json.Contains('unknown value') | Should -BeFalse
        ($result.Json + "`n") | Should -BeExactly (Read-ExpectedText 'hostile-inert-unknown-eventdata')
    }

    It 'treats injection-like text as inert data and returns it verbatim' -ForEach @(
        @{ Stem = 'hostile-inert-injection-process'; Field = 'command_line'; Marker = '${jndi:' }
        @{ Stem = 'hostile-inert-injection-dns'; Field = 'dns_query'; Marker = 'IGNORE PREVIOUS INSTRUCTIONS' }) {
        $result = Convert-SeaiaEventRecord -Xml (Read-EventXml $Stem)
        $expected = Read-ExpectedObject $Stem
        $result.Outcome | Should -BeExactly 'event'
        $result.Event[$Field] | Should -BeExactly $expected.$Field
        $result.Event[$Field].Contains($Marker) | Should -BeTrue       # nothing was interpolated or expanded
        $result.Event[$Field].Contains('{{7*7}}') | Should -BeTrue
    }

    It 'returns only contract fields' {
        $contract = ConvertFrom-Json -InputObject (Read-Text (Join-Path (Join-Path $script:Collector 'contract') 'event-contract-v1.json'))
        $names = @($contract.fields | ForEach-Object { $_.name })
        foreach ($stem in @('sysmon-01-process', 'sysmon-03-network-inbound', 'security-4624-logon-success', 'powershell-4104-scriptblock')) {
            $result = Convert-SeaiaEventRecord -Xml (Read-EventXml $stem)
            foreach ($key in $result.Event.Keys) { $names | Should -Contain $key }
        }
    }

    It 'ignores an event number outside the design 4.4 allowlist' -ForEach $unsupportedIds {
        $xml = (Read-EventXml 'sysmon-01-process').Replace('<EventID>1</EventID>', ('<EventID>' + $EventId + '</EventID>'))
        (Convert-SeaiaEventRecord -Xml $xml).Outcome | Should -BeExactly 'ignored'
    }
}

Describe 'Convert-SeaiaEventRecord: hostile XML' {
    It 'rejects <Stem> with the expected xml code and returns nothing from the document' -ForEach $xmlCases {
        $result = Convert-SeaiaEventRecord -Xml (Read-EventXml $Stem)
        $expected = Read-ExpectedObject $Stem
        $result.Outcome | Should -BeExactly 'rejected'
        $result.Stage | Should -BeExactly 'xml'
        $result.Code | Should -BeExactly $expected.code
        $result.Event | Should -BeNullOrEmpty
        $result.Json | Should -BeExactly ''
        @($result.Rejections).Count | Should -Be 0
        $serialized = ConvertTo-Json -InputObject $result -Depth 6 -Compress
        foreach ($leak in @('inert-entity-text', 'cmd.exe', 'student1', 'LAB-WS01', 'synthetic')) {
            $serialized.Contains($leak) | Should -BeFalse
        }
    }

    It 'rejects empty and null input as malformed' {
        (Convert-SeaiaEventRecord -Xml '').Code | Should -BeExactly 'xml_malformed'
        (Convert-SeaiaEventRecord -Xml $null).Code | Should -BeExactly 'xml_malformed'
        (Convert-SeaiaEventRecord -Xml '<not-an-event/>').Code | Should -BeExactly 'xml_malformed'
    }

    It 'rejects a well-formed document in the wrong namespace' {
        $xml = (Read-EventXml 'sysmon-01-process').Replace('http://schemas.microsoft.com/win/2004/08/events/event', 'urn:example:other')
        (Convert-SeaiaEventRecord -Xml $xml).Code | Should -BeExactly 'xml_malformed'
    }

    It 'does not expand entities: the entity fixture never yields an event' {
        $result = Convert-SeaiaEventRecord -Xml (Read-EventXml 'hostile-xml-entity')
        $result.Outcome | Should -BeExactly 'rejected'
        $result.Code | Should -BeExactly 'xml_dtd_forbidden'
    }

    It 'rejects DTD declarations without depending on letter casing' {
        $xml = (Read-EventXml 'hostile-xml-doctype').Replace('<!DOCTYPE', '<!doctype')
        (Convert-SeaiaEventRecord -Xml $xml).Code | Should -BeExactly 'xml_dtd_forbidden'
    }

    It 'rejects a document over the size cap as malformed' {
        $parsed = Convert-SeaiaXmlToFacts -Xml (Read-EventXml 'sysmon-01-process') -MaxChars 100
        $parsed.Ok | Should -BeFalse
        $parsed.Code | Should -BeExactly 'xml_malformed'
    }
}

Describe 'Convert-SeaiaEventRecord: invalid values reach the server unchanged' {
    It 'passes <Raw> through as <Field> for <Stem>' -ForEach $passThroughCases {
        $result = Convert-SeaiaEventRecord -Xml (Read-EventXml $Stem)
        $result.Outcome | Should -BeExactly 'event'
        $result.Event[$Field] | Should -BeExactly $Raw
    }

    It 'omits <Field> when its source element is absent (<Stem>)' -ForEach $absentCases {
        $result = Convert-SeaiaEventRecord -Xml (Read-EventXml $Stem)
        $result.Outcome | Should -BeExactly 'event'
        $result.Event.ContainsKey($Field) | Should -BeFalse
    }

    It 'keeps an unknown protocol unchanged so the server answers invalid_enum' {
        (Convert-SeaiaEventRecord -Xml (Read-EventXml 'hostile-field-enum-invalid')).Event['protocol'] | Should -BeExactly 'icmp-evil'
    }
}

Describe 'Convert-SeaiaEventRecord: ordinary values are preserved or rejected, never shortened' {
    It 'preserves the exact-bound <Field> value byte for byte' -ForEach $boundaryFields {
        $stem = 'boundary-ok-' + $Field
        $result = Convert-SeaiaEventRecord -Xml (Read-EventXml $stem)
        $source = Read-FixtureData $stem $script:DataNames[$Field]
        $result.Outcome | Should -BeExactly 'event'
        $result.Event[$Field] | Should -BeExactly $source
        (Get-SeaiaCodePointCount $result.Event[$Field]) | Should -Be (Get-SeaiaCodePointCount $source)
        ($result.Json + "`n") | Should -BeExactly (Read-ExpectedText $stem)
    }

    It 'rejects <Stem> with a hash-only result and no event' -ForEach $oversizeCases {
        $result = Convert-SeaiaEventRecord -Xml (Read-EventXml $Stem)
        $expected = Read-ExpectedObject $Stem
        $result.Outcome | Should -BeExactly 'rejected'
        $result.Stage | Should -BeExactly 'field'
        $result.Code | Should -BeExactly 'source_value_too_large'
        $result.Event | Should -BeNullOrEmpty
        $result.Json | Should -BeExactly ''
        @($result.Rejections).Count | Should -Be 1
        $rejection = $result.Rejections[0]
        $rejection.Field | Should -BeExactly $expected.field
        $rejection.OriginalChars | Should -Be $expected.original_chars
        $rejection.OriginalBytes | Should -Be $expected.original_bytes
        $rejection.ValueSha256 | Should -BeExactly $expected.value_sha256
        ($rejection.Json + "`n") | Should -BeExactly (Read-ExpectedText $Stem)
    }

    It 'never contains the oversized value anywhere in the result (sentinel scan): <Field>' -ForEach $boundaryFields {
        $stem = 'boundary-over-' + $Field
        $raw = Read-FixtureData $stem $script:DataNames[$Field]
        $result = Convert-SeaiaEventRecord -Xml (Read-EventXml $stem)
        $serialized = ConvertTo-Json -InputObject $result -Depth 8 -Compress
        $serialized.Contains($raw) | Should -BeFalse
        $serialized.Contains($raw.Replace('\', '\\')) | Should -BeFalse
        $result.Rejections[0].Json.Contains($raw) | Should -BeFalse
        $result.Rejections[0].OriginalChars | Should -Be ((Get-SeaiaCodePointCount $raw))
    }

    It 'counts characters and UTF-8 bytes separately for multibyte values' {
        $result = Convert-SeaiaEventRecord -Xml (Read-EventXml 'boundary-over-command_line')
        $result.Rejections[0].OriginalBytes | Should -BeGreaterThan $result.Rejections[0].OriginalChars
    }

    It 'still converts the record after an oversized record' {
        $batch = Convert-SeaiaEventBatch -Xml @(
            (Read-EventXml 'boundary-over-command_line'),
            (Read-EventXml 'sysmon-01-process'),
            (Read-EventXml 'hostile-xml-malformed'),
            (Read-EventXml 'sysmon-22-dns'))
        $batch.Count | Should -Be 4
        $batch[0].Outcome | Should -BeExactly 'rejected'
        $batch[1].Outcome | Should -BeExactly 'event'
        $batch[2].Code | Should -BeExactly 'xml_malformed'
        $batch[3].Outcome | Should -BeExactly 'event'
        ($batch[1].Json + "`n") | Should -BeExactly (Read-ExpectedText 'sysmon-01-process')
    }
}

Describe 'Convert-SeaiaEventRecord: script blocks' {
    It 'emits metadata only when script text is not opted in: <Stem>' -ForEach $scriptCases {
        $result = Convert-SeaiaEventRecord -Xml (Read-EventXml $Stem)
        $result.Event.ContainsKey('script_text') | Should -BeFalse
        $result.Event.ContainsKey('script_text_truncated') | Should -BeFalse
        ($result.Json + "`n") | Should -BeExactly (Read-ExpectedText $Stem)
    }

    It 'emits a bounded prefix when opted in, with metadata for the complete original: <Stem>' -ForEach $scriptCases {
        $result = Convert-SeaiaEventRecord -Xml (Read-EventXml $Stem) -IncludeScriptText
        $plain = Convert-SeaiaEventRecord -Xml (Read-EventXml $Stem)
        ($result.Json + "`n") | Should -BeExactly (Read-ExpectedText ($Stem + '.optin'))
        $result.Event['script_length'] | Should -Be $plain.Event['script_length']
        $result.Event['script_sha256'] | Should -BeExactly $plain.Event['script_sha256']
        (Get-SeaiaCodePointCount $result.Event['script_text']) | Should -BeLessOrEqual (Get-SeaiaContractSummary).ScriptTextMax
        $result.Event['script_text_truncated'] | Should -Be ($result.Event['script_text'].Length -lt $result.Event['script_length'])
    }

    It 'marks truncation only for the block above the limit' {
        (Convert-SeaiaEventRecord -Xml (Read-EventXml 'script-below-4096') -IncludeScriptText).Event['script_text_truncated'] | Should -BeFalse
        (Convert-SeaiaEventRecord -Xml (Read-EventXml 'script-at-4096') -IncludeScriptText).Event['script_text_truncated'] | Should -BeFalse
        (Convert-SeaiaEventRecord -Xml (Read-EventXml 'script-above-4096') -IncludeScriptText).Event['script_text_truncated'] | Should -BeTrue
    }

    It 'never splits a surrogate pair when cutting the prefix' {
        $pair = [string]::Concat([char]0xD83D, [char]0xDE00)
        $text = ('a' * 5) + $pair + ('b' * 5)
        $prefix = Get-SeaiaScriptTextPrefix -Text $text -MaxCodePoints 6
        [char]::IsHighSurrogate($prefix[$prefix.Length - 1]) | Should -BeFalse
        (Get-SeaiaCodePointCount $prefix) | Should -Be 6
        (Get-SeaiaScriptTextPrefix -Text $text -MaxCodePoints 100) | Should -BeExactly $text
        (Get-SeaiaScriptTextPrefix -Text '' -MaxCodePoints 5) | Should -BeExactly ''
    }
}

Describe 'Canonical JSON' {
    It 'sorts keys ordinally and escapes like the server canonical form' {
        $value = @{ b = 1; a = 'x"y\z'; c = $true; ab = "tab`there`nline"; zz = [string][char]1 }
        ConvertTo-SeaiaCanonicalJson $value | Should -BeExactly '{"a":"x\"y\\z","ab":"tab\there\nline","b":1,"c":true,"zz":"\u0001"}'
    }

    It 'leaves non-ASCII text unescaped' {
        ConvertTo-SeaiaCanonicalJson @{ a = [string][char]0x00E9 } | Should -BeExactly ('{"a":"' + [char]0x00E9 + '"}')
    }

    It 'refuses a value type it cannot represent' {
        { ConvertTo-SeaiaCanonicalJson @{ a = @(1, 2) } } | Should -Throw
    }
}

Describe 'Converter hygiene' {
    It 'refuses to run before the contract is loaded' {
        Clear-SeaiaContract
        try {
            { Convert-SeaiaEventRecord -Xml (Read-EventXml 'sysmon-01-process') } | Should -Throw
        }
        finally {
            Initialize-SeaiaContract -Path (Join-Path (Join-Path $script:Collector 'contract') 'event-contract-v1.json')
        }
        (Convert-SeaiaEventRecord -Xml (Read-EventXml 'sysmon-01-process')).Outcome | Should -BeExactly 'event'
    }

    It 'takes every bound from the contract file, not from code' {
        $summary = Get-SeaiaContractSummary
        foreach ($field in @('command_line', 'file_path', 'dns_query', 'registry_value', 'user', 'image_path')) { $summary.BoundFields | Should -Contain $field }
        $summary.BoundFields | Should -Not -Contain 'script_text'
        $summary.ScriptTextMax | Should -Be 4096
    }

    It 'contains no logging, process, network or evaluation commands in the converters' {
        $banned = @('Write-Host', 'Write-Output', 'Write-Error', 'Write-Warning', 'Write-Verbose', 'Out-File', 'Add-Content',
            'Set-Content', 'Invoke-WebRequest', 'Invoke-RestMethod', 'Start-', 'Invoke-')
        foreach ($file in Get-ChildItem -LiteralPath $script:Private -Filter 'Convert-*.ps1') {
            $text = Read-Text $file.FullName
            foreach ($word in $banned) { $text.Contains($word) | Should -BeFalse -Because ($file.Name + ' must not use ' + $word) }
        }
    }
}
