"""Static lint of every collector PowerShell file (PM1 Task 19; design 13, SI-5, SI-12, SI-13, SI-14).

The lint scans ``collector/**/*.ps1`` (and ``*.psm1``) for forbidden constructs. It passes when there are no
such files yet (Task 20 creates them), and the rules themselves are proven here against synthetic snippets, so
the gate works the moment the first script appears. Pure text analysis: no PowerShell, no execution."""
from __future__ import annotations

import pathlib
import re
from typing import Dict, List, Tuple

import pytest

from app.telemetry import schema

ROOT = pathlib.Path(__file__).resolve().parents[1]
COLLECTOR = ROOT / "collector"
SCRIPT_GLOBS = ("*.ps1", "*.psm1")
PREFIX_FUNCTION = "Get-SeaiaScriptTextPrefix"            # the ONE place a script_text prefix may be cut
START_PROCESS_ALLOWED_FILES: frozenset = frozenset()     # no installer exists yet; an allowlist entry is explicit

I = re.IGNORECASE
RULES: Dict[str, Tuple[re.Pattern, str]] = {
    "dynamic_execution": (re.compile(
        r"Invoke-Expression|(?<![\w\-$.])iex(?![\w\-])|Invoke-Command|(?<![\w\-$.])icm(?![\w\-])|"
        r"\[\s*scriptblock\s*\]\s*::\s*Create|\.InvokeScript\s*\(|\.InvokeCommand\b|Add-Type|"
        r"-EncodedCommand|(?<![\w\-])-enc(?:odedcommand)?\b|(?<![\w\-])-ec\b|Assembly\s*\]\s*::\s*Load(?:From|File)?|"
        r"Invoke-Item|Get-Command\s+[^\n|;]*[*?]|(?<![\w\-$.])gcm\s+[^\n|;]*[*?]|(?m:^\s*\.\s+\$)|"
        r"FromBase64String|\[\s*System\.Management\.Automation\.PSSerializer", I),
        "Invoke-Expression and aliases, dynamic code or assembly loading, encoded commands"),
    "process_spawning": (re.compile(
        r"Start-Process|(?<![\w\-$.])saps(?![\w\-])|Diagnostics\.Process\b|ProcessStartInfo|Start-Job|Start-ThreadJob|"
        r"Invoke-WmiMethod|Invoke-CimMethod|Win32_Process|(?<![\w\-$.])cmd(?:\.exe)?\s+/[ck]\b|"
        r"(?<![\w\-$.])(?:powershell|pwsh)(?:\.exe)?\s+-", I),
        "Start-Process or any process spawning"),
    "download_or_eval": (re.compile(
        r"Download(?:String|File|Data)(?:Async)?|Net\.WebClient|Start-BitsTransfer|bitsadmin|certutil|mshta|regsvr32|"
        r"rundll32|(?<![\w\-$.])(?:wscript|cscript)(?![\w\-])|(?<![\w\-$.])(?:curl|wget|iwr)(?![\w\-])", I),
        "download-and-run patterns and living-off-the-land binaries"),
    "tls_validation_disabled": (re.compile(
        r"ServerCertificate(?:Custom)?ValidationCallback|SkipCertificateCheck|\{\s*\$true\s*\}|"
        r"DangerousAcceptAnyServerCertificateValidator|CertificatePolicy|TrustAllCerts|"
        r"SecurityProtocolType\s*\]\s*::\s*(?:Ssl3|Tls|Tls11)\b|SecurityProtocol\s*=\s*['\"]?(?:Ssl3|Tls|Tls11)\b|"
        r"http://(?!(?:localhost|127\.0\.0\.1|\[::1\]|schemas\.microsoft\.com|manifests\.microsoft\.com)(?![\w.\-]))", I),
        "disabled or weakened TLS validation, plain-text http beyond loopback"),
    "embedded_credentials": (re.compile(
        r"ConvertTo-SecureString\s+['\"]|-AsPlainText|-Password\s+['\"]|"
        r"\$(?:password|passwd|pwd|secret|apikey|api_key|token|bearer|credential)\s*=\s*['\"][^'\"\s][^'\"]*['\"]|"
        r"Bearer\s+[A-Za-z0-9._~+/\-]{16,}|-----BEGIN|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_\-]{10,}\.|net\s+use\b[^\n]*/user:|"
        + schema._TOKEN_RE + "|" + schema._COLLECTOR_ID_RE, I),
        "embedded credentials, token-shaped literals, private keys"),
    "inbound_listener": (re.compile(
        r"TcpListener|HttpListener|NamedPipeServerStream|\.Listen\s*\(|\.Bind\s*\(|Start-WebServer|Start-Polaris|"
        r"New-PolarisRoute|Pode\b|-Direction\s+Inbound|netsh\s+advfirewall|Enable-PSRemoting|Enable-WSManCredSSP|"
        r"winrm\s+quickconfig|WebSocketListener", I),
        "any inbound listener or remoting endpoint (SI-14)"),
    "remediation": (re.compile(
        r"Stop-Process|(?<![\w\-$.])spps(?![\w\-])|taskkill|Remove-LocalUser|Disable-LocalUser|Set-LocalUser|"
        r"Disable-ADAccount|net\s+(?:user|localgroup)\b|Set-MpPreference|Add-MpPreference|Remove-MpThreat|Start-MpScan|"
        r"Disable-NetAdapter|Set-NetFirewallRule|New-NetFirewallRule|Restart-Computer|Stop-Computer|shutdown\s+/|"
        r"Clear-EventLog|Remove-EventLog|wevtutil\s+(?:cl|clear-log)|Set-ExecutionPolicy|Disable-WindowsOptionalFeature|"
        r"(?<![\w\-$.])reg(?:\.exe)?\s+(?:add|delete)\b|Set-ItemProperty[^\n]*HKLM|schtasks|"
        r"(?<![\w\-$.])sc(?:\.exe)?\s+(?:stop|delete|config)\b|Remove-Item[^\n]*(?:System32|C:\\Windows)", I),
        "remediation or system-changing commands (SI-14: detect only)"),
    "ordinary_field_truncation": (re.compile(
        r"\.Substring\s*\(|\.Remove\s*\(\s*\d|\.Truncate\b|\.Left\s*\(|\]\s*::\s*Truncate|\[[^\]\n]*\.\.[^\]\n]*\]\s*-join|"
        r"-replace\s+['\"]\^?\(?\.\{\d+", I),
        "substring/truncation of ordinary evidence (only the script-text prefix function may cut)"),
}
FINDING = Tuple[str, int]


def normalize(text: str) -> str:
    """Remove backticks (PowerShell escape/continuation) so ``Invoke-Expr`ession`` cannot hide a token."""
    return text.replace("`", "")


def strip_comments(text: str) -> str:
    """Blank out ``<# #>`` blocks and ``#`` line comments (not inside quotes), keeping line numbers."""
    out: List[str] = []
    index, length, quote = 0, len(text), ""
    while index < length:
        char = text[index]
        if not quote and text.startswith("<#", index):
            end = text.find("#>", index + 2)
            end = length if end < 0 else end + 2
            out.append("".join("\n" if c == "\n" else " " for c in text[index:end]))
            index = end
            continue
        if quote:
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
        elif char == "#":
            end = text.find("\n", index)
            end = length if end < 0 else end
            out.append(" " * (end - index))
            index = end
            continue
        out.append(char)
        index += 1
    return "".join(out)


def function_spans(text: str, name: str) -> List[Tuple[int, int]]:
    spans = []
    for match in re.finditer(r"function\s+" + re.escape(name) + r"\b[^{]*\{", text, re.I):
        depth, position = 1, match.end()
        while position < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[position], 0)
            position += 1
        spans.append((match.start(), position))
    return spans


def lint_text(text: str, filename: str = "x.ps1") -> List[FINDING]:
    clean = strip_comments(normalize(text))
    findings: List[FINDING] = []
    allowed = function_spans(clean, PREFIX_FUNCTION)
    for rule, (pattern, _why) in RULES.items():
        scan = normalize(text) if rule == "embedded_credentials" else clean        # secrets are wrong even in comments
        for match in pattern.finditer(scan):
            if (rule == "tls_validation_disabled" and filename == "Tls.ps1"
                    and match.group(0).lower() == "servercertificatecustomvalidationcallback"):
                continue
            if rule == "ordinary_field_truncation" and any(a <= match.start() < b for a, b in allowed):
                continue
            if rule == "process_spawning" and filename in START_PROCESS_ALLOWED_FILES and "Start-Process" in match.group(0):
                continue
            findings.append((rule, scan.count("\n", 0, match.start()) + 1))
    return sorted(set(findings))


def discover(root: pathlib.Path) -> List[pathlib.Path]:
    return sorted(p for pattern in SCRIPT_GLOBS for p in root.rglob(pattern) if p.is_file())


# ============================ the gate over real collector scripts ============================

def test_every_collector_script_passes_the_static_lint_when_any_exist():
    problems = {}
    for path in discover(COLLECTOR):
        findings = lint_text(path.read_text(encoding="utf-8"), path.name)
        if findings:
            problems[str(path.relative_to(ROOT))] = findings
    assert not problems, problems


def test_the_lint_does_not_require_task_20_files_to_exist():
    assert isinstance(discover(COLLECTOR), list)                      # zero scripts is a pass, not an error
    assert discover(ROOT / "no-such-directory") == []


def test_the_single_tls_callback_exception_is_confined_and_still_rejects_accept_all():
    tls = COLLECTOR / "src" / "SeaiaCollector" / "Private" / "Tls.ps1"
    source = tls.read_text(encoding="utf-8")
    assert source.count("ServerCertificateCustomValidationCallback") == 2
    assert "Test-SeaiaCertificateTrust" in source
    assert lint_text("$h.ServerCertificateCustomValidationCallback = { $true }", "Tls.ps1") == [
        ("tls_validation_disabled", 1)]


def test_at_most_one_script_text_prefix_function_exists_across_all_scripts():
    definitions = 0
    for path in discover(COLLECTOR):
        definitions += len(function_spans(strip_comments(path.read_text(encoding="utf-8")), PREFIX_FUNCTION))
    assert definitions <= 1


def test_discovery_finds_scripts_anywhere_below_the_collector_directory(tmp_path):
    (tmp_path / "src" / "Private").mkdir(parents=True)
    bad = tmp_path / "src" / "Private" / "Convert-Evil.ps1"
    bad.write_text("Invoke-Expression $payload\n", encoding="utf-8")
    (tmp_path / "src" / "Mod.psm1").write_text("Write-Output 'ok'\n", encoding="utf-8")
    (tmp_path / "readme.txt").write_text("iex\n", encoding="utf-8")
    assert sorted(p.name for p in discover(tmp_path)) == ["Convert-Evil.ps1", "Mod.psm1"]
    assert lint_text(bad.read_text(), bad.name) == [("dynamic_execution", 1)]


# ============================ each rule fires on its forbidden construct ============================

BAD: Dict[str, List[str]] = {
    "dynamic_execution": [
        "Invoke-Expression $x", "invoke-expression($x)", "iex $x", "$x | iex", "IEX ($x)", "Invoke-Command -ScriptBlock { 1 }",
        "icm -ScriptBlock $b", "[scriptblock]::Create($text)", "[ScriptBlock]::Create($text).Invoke()",
        "$ExecutionContext.InvokeCommand.InvokeScript($t)", "Add-Type -TypeDefinition $src", "powershell -EncodedCommand AAAA",
        "x -enc AAAA", "[Reflection.Assembly]::Load($bytes)", "[System.Reflection.Assembly]::LoadFile($p)", "Invoke-Item $p",
        "& (Get-Command i*x)", "gcm *ex", ". $path", "[Convert]::FromBase64String($s)", "Invoke-Expr`ession $x",
        "I`nvoke-Expression $x"],
    "process_spawning": [
        "Start-Process notepad", "start-process -FilePath $exe", "saps $exe", "[System.Diagnostics.Process]::Start($i)",
        "New-Object System.Diagnostics.ProcessStartInfo", "Start-Job { 1 }", "Invoke-WmiMethod -Class Win32_Process",
        "Invoke-CimMethod -ClassName Win32_Process", "cmd /c dir", "cmd.exe /k whoami", "powershell -NoProfile -Command x",
        "pwsh -File x.ps1", "Start-Proc`ess calc"],
    "download_or_eval": [
        "(New-Object Net.WebClient).DownloadString($u)", "$w.DownloadFile($u,$p)", "$w.DownloadData($u)",
        "Start-BitsTransfer $u", "bitsadmin /transfer j $u", "certutil -urlcache -f $u x", "mshta $u", "regsvr32 /s x.dll",
        "rundll32 x.dll,Run", "wscript x.js", "cscript x.vbs", "curl $u", "wget $u", "iwr $u", "$x = Net.WebClient"],
    "tls_validation_disabled": [
        "[Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }", "-SkipCertificateCheck",
        "$h.ServerCertificateCustomValidationCallback = { $true }", "$cb = {$true}",
        "[HttpClientHandler]::DangerousAcceptAnyServerCertificateValidator", "[Net.ServicePointManager]::CertificatePolicy = $p",
        "class TrustAllCertsPolicy", "[Net.SecurityProtocolType]::Ssl3", "[Net.SecurityProtocolType]::Tls11",
        "[Net.ServicePointManager]::SecurityProtocol = 'Tls'", "$u = 'http://collector.example.org/api'"],
    "embedded_credentials": [
        "ConvertTo-SecureString 'hunter2' -AsPlainText -Force", "-AsPlainText", "Connect -Password 'abc'",
        "$password = 'hunter2'", "$Token = 'abcdef'", "$secret = \"x\"", "$apikey = 'k'",
        "$h = @{ Authorization = 'Bearer abcdefghijklmnop1234' }", "-----BEGIN PRIVATE " + "KEY-----",
        "AK" + "IAABCDEFGHIJKLMNOP",
        "eyJhbGciOiJIUzI1NiJ9.payload", "net use Z: \\\\h\\s /user:admin", "# col_" + "a" * 26 + " in a comment",
        "$t = 'col_" + "b" * 26 + "." + "A" * 43 + "'"],
    "inbound_listener": [
        "[System.Net.Sockets.TcpListener]::new(8080)", "New-Object Net.Sockets.TcpListener", "$l = [HttpListener]::new()",
        "$s.Listen(10)", "$sock.Bind($ep)", "Start-WebServer", "New-NetFirewallRule -Direction Inbound -Action Allow",
        "netsh advfirewall set allprofiles state off", "Enable-PSRemoting -Force", "NamedPipeServerStream('p')",
        "winrm quickconfig"],
    "remediation": [
        "Stop-Process -Id $pid", "spps -Id 1", "taskkill /F /IM x.exe", "Disable-LocalUser -Name u", "net user u /delete",
        "Set-MpPreference -DisableRealtimeMonitoring $true", "Disable-NetAdapter -Name Ethernet", "Restart-Computer",
        "Stop-Computer", "shutdown /s", "Clear-EventLog -LogName Security", "wevtutil cl Security",
        "Set-ExecutionPolicy -Scope LocalMachine Unrestricted", "reg add HKLM\\x", "schtasks /create /tn x",
        "sc stop svc", "Remove-Item C:\\Windows\\System32\\x.dll", "Set-ItemProperty HKLM:\\SOFTWARE\\x -Name a -Value 1"],
    "ordinary_field_truncation": [
        "$cmd.Substring(0, 100)", "$path.Substring(5)", "$v.Remove(10)", "$s.Truncate(5)", "$q.Left(5)",
        "($chars[0..255] -join '')", "$x -replace '^(.{256}).*','$1'"],
}


@pytest.mark.parametrize("rule", sorted(BAD))
def test_each_rule_catches_every_forbidden_snippet_with_its_own_name(rule):
    assert RULES.keys() == BAD.keys()
    for snippet in BAD[rule]:
        rules = {name for name, _ in lint_text(snippet)}
        assert rule in rules, (rule, snippet, rules)


GOOD = [
    "function Get-SeaiaQueueDepth { param([string]$Path) (Get-ChildItem -LiteralPath $Path -Filter '*.batch').Count }",
    "$uri = 'https://seaia.example.org:8443/api/collector/v1/batches'",
    "$r = Invoke-RestMethod -Method Post -Uri $uri -Headers $headers -Body $body -ContentType 'application/json'",
    "$headers = @{ Authorization = \"Bearer $token\" }",
    "$token = Unprotect-SeaiaToken -Path $tokenPath",
    "$tokenPath = 'C:\\ProgramData\\SEAIA\\Collector\\data\\token.dat'",
    "$ns = 'http://schemas.microsoft.com/win/2004/08/events/event'",
    "$u = 'http://localhost:8443/api/collector/v1/heartbeat'",
    "$u = 'http://127.0.0.1:8443/x'",
    "# Invoke-Expression, Start-Process and Substring( are only mentioned in this comment",
    "<# Stop-Process\n   Add-Type #> Write-Output 'ok'",
    "$page = Get-WinEvent -LogName $channel -MaxEvents 200 -Oldest",
    "Write-Verbose 'queued one batch'; $first = $items | Select-Object -First 5",
    "if ($text.Length -gt 4096) { throw 'too large' }",
    "$x = Get-Content -LiteralPath $p -Raw -Encoding UTF8",
    "$r = [xml]::new(); $settings = [System.Xml.XmlReaderSettings]::new(); $settings.DtdProcessing = 'Prohibit'",
    "$sha = [Security.Cryptography.SHA256]::Create()",
]


@pytest.mark.parametrize("snippet", GOOD)
def test_benign_collector_code_passes(snippet):
    assert lint_text(snippet) == [], snippet


def test_findings_report_rule_and_line_without_the_source_text():
    findings = lint_text("Write-Output 1\n\nStart-Process x\n", "a.ps1")
    assert findings == [("process_spawning", 3)]
    assert all(isinstance(item, tuple) and len(item) == 2 for item in findings)


def test_comments_are_ignored_but_quotes_protect_hash_signs():
    assert lint_text("# Start-Process x") == []
    assert lint_text("<# Start-Process x #>") == []
    assert [r for r, _ in lint_text("$a = '#'; Start-Process x")] == ["process_spawning"]
    assert [r for r, _ in lint_text("$a = \"#\"; Invoke-Expression $a")] == ["dynamic_execution"]


def test_secrets_are_flagged_even_inside_comments():
    assert ("embedded_credentials", 1) in lint_text("# -----BEGIN PRIVATE " + "KEY-----")


# ============================ the single allowlisted script-text prefix function ============================

PREFIX_OK = ("function Get-SeaiaScriptTextPrefix {\n    param([string]$Text, [int]$Max)\n"
             "    if ($Text.Length -le $Max) { return $Text }\n    return $Text.Substring(0, $Max)\n}\n")


def test_the_one_allowlisted_function_may_cut_a_script_text_prefix():
    assert lint_text(PREFIX_OK) == []


def test_the_same_cut_anywhere_else_is_forbidden():
    assert [r for r, _ in lint_text("function Get-OtherThing {\n  return $Text.Substring(0, 10)\n}\n")] == [
        "ordinary_field_truncation"]
    assert [r for r, _ in lint_text(PREFIX_OK + "$cmd = $line.Substring(0, 8192)\n")] == ["ordinary_field_truncation"]
    assert [r for r, _ in lint_text("function Get-SeaiaScriptTextPrefixX { $t.Substring(0,5) }")] == [
        "ordinary_field_truncation"]


def test_the_allowlist_covers_only_truncation_not_other_rules():
    body = PREFIX_OK.replace("return $Text", "Invoke-Expression $Text; return $Text", 1)
    assert "dynamic_execution" in {r for r, _ in lint_text(body)}


def test_start_process_allowlist_is_empty_by_default_and_filename_scoped():
    assert START_PROCESS_ALLOWED_FILES == frozenset()
    assert [r for r, _ in lint_text("Start-Process x", "Install-SeaiaCollector.ps1")] == ["process_spawning"]


def test_every_rule_has_a_reason_and_hostile_snippets_are_never_executed_by_the_lint():
    for rule, (pattern, why) in RULES.items():
        assert why and pattern.pattern
    # the lint is text-only: a snippet that would be destructive if run is merely reported
    assert lint_text("Remove-Item C:\\Windows\\System32 -Recurse; Stop-Process -Name explorer")
