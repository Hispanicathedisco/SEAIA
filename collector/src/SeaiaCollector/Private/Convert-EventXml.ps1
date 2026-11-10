# Convert-EventXml.ps1 - hardened parsing of one rendered Windows event (PM1 Task 20).
#
# Policy (decided BEFORE any conversion): an embedded NUL, any DTD or entity declaration, a document over the
# size cap, or anything that is not a well-formed <Event> in the Windows event namespace is rejected with
# exactly one of xml_nul_forbidden / xml_dtd_forbidden / xml_malformed. The XmlReader prohibits DTDs and has
# no resolver, so no entity expansion, file access or network access can occur. Parser messages are never
# returned (they can echo document content).

$script:SeaiaEventNamespace = 'http://schemas.microsoft.com/win/2004/08/events/event'

function New-SeaiaXmlFailure {
    param([string]$Code)
    return [pscustomobject]@{ Ok = $false; Code = $Code; Facts = $null }
}

function Get-SeaiaNodeText {
    param($Document, $Namespaces, [string]$XPath)
    $node = $Document.SelectSingleNode($XPath, $Namespaces)
    if ($null -eq $node) { return $null }
    return $node.InnerText
}

function Get-SeaiaNodeAttribute {
    param($Document, $Namespaces, [string]$XPath, [string]$Attribute)
    $node = $Document.SelectSingleNode($XPath, $Namespaces)
    if ($null -eq $node) { return $null }
    if (-not $node.HasAttribute($Attribute)) { return $null }
    return $node.GetAttribute($Attribute)
}

function Convert-SeaiaXmlToFacts {
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Xml, [int]$MaxChars = 4194304)

    if ([string]::IsNullOrEmpty($Xml) -or $Xml.Length -gt $MaxChars) { return New-SeaiaXmlFailure 'xml_malformed' }
    if ($Xml.IndexOf([char]0) -ge 0) { return New-SeaiaXmlFailure 'xml_nul_forbidden' }
    $ordinalIgnoreCase = [System.StringComparison]::OrdinalIgnoreCase
    if ($Xml.IndexOf('<!DOCTYPE', $ordinalIgnoreCase) -ge 0 -or
        $Xml.IndexOf('<!ENTITY', $ordinalIgnoreCase) -ge 0 -or
        $Xml.IndexOf('<!ELEMENT', $ordinalIgnoreCase) -ge 0 -or
        $Xml.IndexOf('<!ATTLIST', $ordinalIgnoreCase) -ge 0) {
        return New-SeaiaXmlFailure 'xml_dtd_forbidden'
    }

    $document = $null
    $reader = $null
    $text = $null
    try {
        $settings = New-Object System.Xml.XmlReaderSettings
        $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
        $settings.XmlResolver = $null
        $settings.MaxCharactersFromEntities = 0
        $settings.MaxCharactersInDocument = $MaxChars
        $settings.IgnoreComments = $true
        $settings.IgnoreProcessingInstructions = $true
        $text = New-Object System.IO.StringReader($Xml)
        $reader = [System.Xml.XmlReader]::Create($text, $settings)
        $document = New-Object System.Xml.XmlDocument
        $document.XmlResolver = $null
        $document.PreserveWhitespace = $true      # ordinary evidence is kept exactly, including whitespace
        $document.Load($reader)
    }
    catch {
        return New-SeaiaXmlFailure 'xml_malformed'
    }
    finally {
        if ($null -ne $reader) { $reader.Dispose() }
        if ($null -ne $text) { $text.Dispose() }
    }

    $root = $document.DocumentElement
    if ($null -eq $root -or $root.LocalName -cne 'Event' -or $root.NamespaceURI -cne $script:SeaiaEventNamespace) {
        return New-SeaiaXmlFailure 'xml_malformed'
    }

    $namespaces = New-Object System.Xml.XmlNamespaceManager($document.NameTable)
    $namespaces.AddNamespace('e', $script:SeaiaEventNamespace)

    # Only the names the per-source mappings ask for are ever read; unknown Data names are simply never looked at.
    $data = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($node in $document.SelectNodes('/e:Event/e:EventData/e:Data', $namespaces)) {
        $name = $node.GetAttribute('Name')
        if ($name.Length -gt 0 -and -not $data.ContainsKey($name)) { $data[$name] = $node.InnerText }
    }
    # Records such as Security 1102 carry UserData/<Element>/<Field> instead of EventData.
    foreach ($node in $document.SelectNodes('/e:Event/e:UserData/*/*', $namespaces)) {
        if (-not $data.ContainsKey($node.LocalName)) { $data[$node.LocalName] = $node.InnerText }
    }

    $facts = [pscustomobject]@{
        EventId    = (Get-SeaiaNodeText $document $namespaces '/e:Event/e:System/e:EventID')
        Channel    = (Get-SeaiaNodeText $document $namespaces '/e:Event/e:System/e:Channel')
        Computer   = (Get-SeaiaNodeText $document $namespaces '/e:Event/e:System/e:Computer')
        Record     = (Get-SeaiaNodeText $document $namespaces '/e:Event/e:System/e:EventRecordID')
        Provider   = (Get-SeaiaNodeAttribute $document $namespaces '/e:Event/e:System/e:Provider' 'Name')
        SystemTime = (Get-SeaiaNodeAttribute $document $namespaces '/e:Event/e:System/e:TimeCreated' 'SystemTime')
        Data       = $data
    }
    return [pscustomobject]@{ Ok = $true; Code = ''; Facts = $facts }
}
