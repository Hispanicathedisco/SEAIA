# Acl.ps1 - restrictive Windows data-directory ACL application and verification (PM1 Task 22).

function Resolve-SeaiaSid {
    param([Parameter(Mandatory = $true)][string]$Identity)
    try { return (New-Object System.Security.Principal.SecurityIdentifier($Identity)).Value }
    catch {
        try { return (New-Object System.Security.Principal.NTAccount($Identity)).Translate([System.Security.Principal.SecurityIdentifier]).Value }
        catch { throw 'acl_identity_invalid' }
    }
}

function Set-SeaiaCollectorAcl {
    param([Parameter(Mandatory = $true)][string]$Path,
          [Parameter(Mandatory = $true)][string]$ServiceIdentity)
    if (-not [System.IO.Directory]::Exists($Path)) { [void][System.IO.Directory]::CreateDirectory($Path) }
    $serviceSid = Resolve-SeaiaSid $ServiceIdentity
    $allowed = @($serviceSid, 'S-1-5-18', 'S-1-5-32-544') | Select-Object -Unique
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetAccessRuleProtection($true, $false)
    foreach ($sidText in $allowed) {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($sidText)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)
        [void]$security.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $security
}

function Test-SeaiaCollectorAcl {
    param([Parameter(Mandatory = $true)][string]$Path,
          [Parameter(Mandatory = $true)][string]$ServiceIdentity)
    if (-not [System.IO.Directory]::Exists($Path)) { return $false }
    $serviceSid = Resolve-SeaiaSid $ServiceIdentity
    $allowed = @($serviceSid, 'S-1-5-18', 'S-1-5-32-544') | Select-Object -Unique
    $forbidden = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545')
    $security = Get-Acl -LiteralPath $Path
    if (-not $security.AreAccessRulesProtected) { return $false }
    $seen = @{}
    foreach ($rule in $security.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        $sid = $rule.IdentityReference.Value
        if ($rule.IsInherited -or $sid -in $forbidden -or $sid -notin $allowed -or
            $rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { return $false }
        if (($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -ne
            [System.Security.AccessControl.FileSystemRights]::FullControl) { return $false }
        $seen[$sid] = $true
    }
    foreach ($sid in $allowed) { if (-not $seen.ContainsKey($sid)) { return $false } }
    return $true
}
