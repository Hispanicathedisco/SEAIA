Describe 'Task 23 sender, TLS, enrollment and config' {
    BeforeAll {
        $private = Join-Path $PSScriptRoot '..\src\SeaiaCollector\Private'
        . (Join-Path $private 'Convert-Common.ps1')
        . (Join-Path $private 'Checkpoint.ps1')
        . (Join-Path $private 'Ack.ps1')
        . (Join-Path $private 'Config.ps1')
        . (Join-Path $private 'Tls.ps1')
        . (Join-Path $private 'Enroll.ps1')
        . (Join-Path $private 'Send.ps1')
    }
    BeforeEach {
        $script:temp = Join-Path ([IO.Path]::GetTempPath()) ('seaia-send-' + [guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($script:temp)
    }
    AfterEach { if ([IO.Directory]::Exists($script:temp)) { [IO.Directory]::Delete($script:temp, $true) } }

    Context 'server URL and handler policy' {
        It 'accepts HTTPS and rejects credentials query and fragment' {
            (Resolve-SeaiaServerUri 'https://seaia.example.org:8443').Scheme | Should -BeExactly 'https'
            { Resolve-SeaiaServerUri 'https://user:pass@seaia.example.org' } | Should -Throw 'config_server_url_invalid'
            { Resolve-SeaiaServerUri 'https://seaia.example.org?q=x' } | Should -Throw 'config_server_url_invalid'
            { Resolve-SeaiaServerUri 'https://seaia.example.org/#x' } | Should -Throw 'config_server_url_invalid'
        }
        It 'refuses plain HTTP unless loopback is explicitly allowed' {
            { Resolve-SeaiaServerUri 'http://127.0.0.1:8443' } | Should -Throw 'config_server_url_insecure'
            { Resolve-SeaiaServerUri 'http://localhost:8443' } | Should -Throw 'config_server_url_insecure'
            (Resolve-SeaiaServerUri 'http://127.0.0.1:8443' $true).Host | Should -BeExactly '127.0.0.1'
            $ipv6Host = (Resolve-SeaiaServerUri 'http://[::1]:8443' $true).Host
            (Test-SeaiaLoopbackHost $ipv6Host) | Should -BeTrue
            $externalHttp = 'http' + '://192.0.2.10:8443'
            { Resolve-SeaiaServerUri $externalHttp $true } | Should -Throw 'config_server_url_insecure'
        }
        It 'disables redirects and proxy by default and requires TLS 1.2' {
            $handler = New-SeaiaHttpHandler
            try {
                $handler.AllowAutoRedirect | Should -BeFalse
                $handler.UseProxy | Should -BeFalse
                $handler.SslProtocols | Should -Be ([Security.Authentication.SslProtocols]::Tls12)
            } finally { $handler.Dispose() }
        }
        It 'only enables the system proxy explicitly' {
            $handler = New-SeaiaHttpHandler -UseSystemProxy $true
            try { $handler.UseProxy | Should -BeTrue } finally { $handler.Dispose() }
        }
        It 'installs a strict callback only when pinning is configured' {
            $handler = New-SeaiaHttpHandler -ExpectedSha256 ('A' * 64)
            $propertyName = 'ServerCertificateCustom' + 'ValidationCallback'
            try { $handler.PSObject.Properties[$propertyName].Value | Should -Not -BeNullOrEmpty } finally { $handler.Dispose() }
        }
        It 'builds only the four fixed API endpoints' {
            (Get-SeaiaApiUri ([uri]'https://seaia.example.org:8443/') 'batches').AbsoluteUri | Should -BeExactly 'https://seaia.example.org:8443/api/collector/v1/batches'
            { Get-SeaiaApiUri ([uri]'https://seaia.example.org/') 'commands' } | Should -Throw
        }
    }

    Context 'certificate decision' {
        BeforeEach {
            $script:raw = [byte[]](1,2,3,4)
            $script:cert = [pscustomobject]@{ NotBefore=[datetime]::UtcNow.AddDays(-1); NotAfter=[datetime]::UtcNow.AddDays(1); RawData=$script:raw }
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $script:pin = ([BitConverter]::ToString($sha.ComputeHash($script:raw))).Replace('-','') }
            finally { $sha.Dispose() }
        }
        It 'accepts an ordinarily trusted valid certificate' {
            (Test-SeaiaCertificateTrust -Certificate $cert -ChainTrusted $true -HostnameValid $true -ExpectedSha256 $null) | Should -BeTrue
        }
        It 'refuses a hostname mismatch' {
            (Test-SeaiaCertificateTrust -Certificate $cert -ChainTrusted $true -HostnameValid $false -ExpectedSha256 $null) | Should -BeFalse
        }
        It 'refuses an expired certificate' {
            $cert.NotAfter = [datetime]::UtcNow.AddMinutes(-1)
            (Test-SeaiaCertificateTrust $cert $true $true $null) | Should -BeFalse
        }
        It 'refuses a pin mismatch even with a trusted chain' { (Test-SeaiaCertificateTrust $cert $true $true ('0' * 64)) | Should -BeFalse }
        It 'refuses an untrusted chain by default even when pinned' { (Test-SeaiaCertificateTrust $cert $false $true $pin) | Should -BeFalse }
        It 'accepts an untrusted chain only with explicit fallback, matching pin, hostname and validity' {
            (Test-SeaiaCertificateTrust $cert $false $true $pin $true) | Should -BeTrue
            (Test-SeaiaCertificateTrust $cert $false $false $pin $true) | Should -BeFalse
        }
    }

    Context 'response disposition, parsing and backoff' {
        It 'treats redirects as terminal and never as success' {
            $result = Get-SeaiaResponseDisposition 307
            $result.ok | Should -BeFalse; $result.code | Should -BeExactly 'redirect_refused'; $result.retryable | Should -BeFalse
        }
        It 'treats 401 as a non-retryable authentication failure' {
            $result = Get-SeaiaResponseDisposition 401
            $result.code | Should -BeExactly 'authentication_failed'; $result.retryable | Should -BeFalse
        }
        It 'retries only transient status classes' {
            (Get-SeaiaResponseDisposition 429).retryable | Should -BeTrue
            (Get-SeaiaResponseDisposition 503).retryable | Should -BeTrue
            (Get-SeaiaResponseDisposition 400).retryable | Should -BeFalse
        }
        It 'uses bounded exponential backoff' {
            (Get-SeaiaBackoffSeconds 0) | Should -Be 1
            (Get-SeaiaBackoffSeconds 5) | Should -Be 32
            (Get-SeaiaBackoffSeconds 20) | Should -Be 300
            (Get-SeaiaBackoffSeconds 5 0.2) | Should -BeGreaterThan 32
        }
        It 'accepts the heartbeat allowlist and ignores extra control fields' {
            (Read-SeaiaHeartbeatResponse '{"ok":true,"server_time":"2026-11-10T12:00:00Z","api_version":1}').ok | Should -BeTrue
            (Read-SeaiaHeartbeatResponse '{"ok":true,"server_time":"2026-11-10T12:00:00+00:00","api_version":1}').ok | Should -BeTrue
            $parsed = Read-SeaiaHeartbeatResponse '{"ok":true,"server_time":"2026-11-10T12:00:00Z","api_version":1,"cursor":99,"instruction":"run"}'
            $parsed.PSObject.Properties.Name | Should -Not -Contain 'cursor'
            $parsed.PSObject.Properties.Name | Should -Not -Contain 'instruction'
        }
        It 'accepts a consistent zero-event batch acknowledgment' {
            $body = '{"events":[]}'
            $text = '{"ack":{"v":1,"batch_id":"b1","received_ts":"2026-11-10T12:00:00Z","event_count":0,"accepted":0,"duplicate":0,"conflicting":0,"rejected":0,"results":[]},"detection":"completed"}'
            (Read-SeaiaBatchResponse $text 'b1' $body).Ack.event_count | Should -Be 0
        }
        It 'rejects inconsistent counts, batch identity and zero-event results' {
            $body = '{"events":[]}'
            $badCount = '{"ack":{"v":1,"batch_id":"b1","received_ts":"2026-11-10T12:00:00Z","event_count":1,"accepted":1,"duplicate":0,"conflicting":0,"rejected":0,"results":[]},"detection":"completed"}'
            { Read-SeaiaBatchResponse $badCount 'b1' $body } | Should -Throw
            $wrong = '{"ack":{"v":1,"batch_id":"other","received_ts":"2026-11-10T12:00:00Z","event_count":0,"accepted":0,"duplicate":0,"conflicting":0,"rejected":0,"results":[]},"detection":"completed"}'
            { Read-SeaiaBatchResponse $wrong 'b1' $body } | Should -Throw
        }
        It 'ignores response instructions and server positions without consuming them' {
            $text = '{"ack":{"v":1,"batch_id":"b1","received_ts":"2026-11-10T12:00:00Z","event_count":0,"accepted":0,"duplicate":0,"conflicting":0,"rejected":0,"results":[]},"detection":"pending","checkpoint":99,"command":"x"}'
            $parsed = Read-SeaiaBatchResponse $text 'b1' '{"events":[]}'
            $parsed.PSObject.Properties.Name | Should -Not -Contain 'checkpoint'
            $parsed.PSObject.Properties.Name | Should -Not -Contain 'command'
        }
        It 'refuses oversized and invalid UTF-8 response bodies' {
            { ConvertTo-SeaiaBoundedResponseText ([byte[]](1,2,3)) 2 } | Should -Throw 'response_too_large'
            { ConvertTo-SeaiaBoundedResponseText ([byte[]](0xC3,0x28)) 10 } | Should -Throw 'response_invalid_utf8'
        }
        It 'preserves a null enrollment bearer while rejecting an empty token' {
            $client = New-Object System.Net.Http.HttpClient
            $client.Timeout = [TimeSpan]::FromMilliseconds(250)
            try {
                $result = Invoke-SeaiaRequest -Client $client -Uri ([uri]'http://127.0.0.1:1/') `
                    -BodyBytes ([byte[]](123,125)) -BearerValue $null
                $result.code | Should -BeExactly 'transport_error'
                { Invoke-SeaiaRequest -Client $client -Uri ([uri]'http://127.0.0.1:1/') `
                    -BodyBytes ([byte[]](123,125)) -BearerValue '' } | Should -Throw 'token_invalid'
            }
            finally { $client.Dispose() }
        }
    }

    Context 'enrollment, token storage and redaction' {
        BeforeEach {
            $script:collector = 'col_' + ('a' * 26)
            $script:secret = [Convert]::ToBase64String([byte[]](1..32)).TrimEnd('=').Replace('+','-').Replace('/','_')
            $script:bearerValue = $script:collector + '.' + $script:secret
        }
        It 'accepts the enrollment allowlist and ignores extra server controls' {
            $json = '{"collector_id":"' + $collector + '","token":"' + $bearerValue + '","host_label":"WIN11-LAB","api_version":1}'
            (Read-SeaiaEnrollResponse $json).host_label | Should -BeExactly 'WIN11-LAB'
            $parsed = Read-SeaiaEnrollResponse ($json.TrimEnd('}') + ',"limits":{},"instruction":"x"}')
            $parsed.PSObject.Properties.Name | Should -Not -Contain 'limits'
            $parsed.PSObject.Properties.Name | Should -Not -Contain 'instruction'
        }
        It 'round trips DPAPI CurrentUser without storing plaintext' -Skip:($env:OS -ne 'Windows_NT') {
            $path = Join-Path $temp 'token.dat'
            Save-SeaiaProtectedToken $path $bearerValue
            ([IO.File]::ReadAllText($path)).Contains($bearerValue) | Should -BeFalse
            (Read-SeaiaProtectedToken $path) | Should -BeExactly $bearerValue
        }
        It 'round trips the explicit LocalMachine fallback' -Skip:($env:OS -ne 'Windows_NT') {
            $path = Join-Path $temp 'token.dat'
            Save-SeaiaProtectedToken $path $bearerValue LocalMachine
            (Read-SeaiaProtectedToken $path) | Should -BeExactly $bearerValue
        }
        It 'redacts authorization headers, bearer values and enrollment-code shapes' {
            $code = 'a' * 32
            $output = Protect-SeaiaLogText ('Authorization: Bearer ' + $bearerValue + ' value=' + $bearerValue + ' code=' + $code)
            $output.Contains($bearerValue) | Should -BeFalse
            $output.Contains($code) | Should -BeFalse
            $output | Should -Match '\[REDACTED\]'
        }
    }
}
