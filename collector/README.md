# SEAIA Windows collector

Outbound-only, read-only Windows event collector for SEAIA PM1. It reads Sysmon, PowerShell Operational and
Security events, converts them to the server contract, queues them locally and sends them over TLS. It has
no inbound listener and never executes telemetry or server-provided content (SI-14).

## Layout (fixed)

| Path | Contents | ACL (inheritance disabled) |
|---|---|---|
| `%ProgramFiles%\SEAIA\Collector\` | program files (only `src\`, `scripts\`, the contract and the example config) | SYSTEM, Administrators full; service account read and execute |
| `%ProgramFiles%\SEAIA\Collector.previous\` | the version replaced by the last upgrade | as above |
| `%ProgramData%\SEAIA\Collector\config\collector.json` | validated configuration | SYSTEM, Administrators full; service account read |
| `%ProgramData%\SEAIA\Collector\data\` | `queue`, `state`, `acks`, `deadletter`, `quarantine`, `tmp`, `token.dat`, `lock` | SYSTEM, Administrators, service account only |
| `%ProgramData%\SEAIA\Collector\logs\` | size-rotated logs | SYSTEM, Administrators full; service account modify |

Users, Everyone and Authenticated Users never receive access. UNC paths are refused; every mutable directory
must be on one local, fixed NTFS volume (checked at install and by the health script).

## Lifecycle scripts (`scripts\`, run from an elevated PowerShell)

All scripts refuse to run without Administrator rights (exit 10) and print only fixed codes and safe counts.

| Script | Purpose |
|---|---|
| `Install-SeaiaCollector.ps1 -ServerUrl https://host:port [-EnrollmentCode (Read-Host -AsSecureString)] [-CollectScriptText] [-ServerCertSha256 <hex>]` | install or repair (idempotent); a failure rolls back only what that run created |
| `Register-SeaiaCollector.ps1 -EnrollmentCode (Read-Host -AsSecureString)` | enroll an installed collector (one-time code) |
| `Start-SeaiaCollector.ps1` / `Stop-SeaiaCollector.ps1 [-TimeoutSeconds 30]` | `Start-ScheduledTask` / `Stop-ScheduledTask`, then wait (bounded) for the lock file to be released |
| `Test-SeaiaCollectorHealth.ps1` | health codes; exit 0 healthy, 1 degraded, 2 unhealthy |
| `Update-SeaiaCollector.ps1` | upgrade from the package the script is in; keeps `Collector.previous`; restores it automatically if health verification fails (exit 24) |
| `Restore-SeaiaCollector.ps1` | put `Collector.previous` back |
| `Uninstall-SeaiaCollector.ps1 [-KeepData]` | remove task, account and program files; `-KeepData` keeps config, data (checkpoint, acks, dead-letter, quarantine, token) and logs |

Exit codes: 0 ok; 10 not administrator; 11 path invalid; 12 volume invalid; 13 account; 14 ACL; 15 copy;
16 config invalid; 17 channel access; 18 scheduled task; 19 enrollment; 20 package or runner missing;
21 not installed; 22 unsupported checkpoint version; 23 lock not released in time; 24 upgrade rolled back;
25 no previous version; 26 checkpoint corrupt; 27 downloaded package blocked; 30 task missing;
31 task start failed; 99 unexpected.

## Recommended Windows audit policy

The collector does not install Sysmon or change Windows audit policy. Prepare each endpoint before relying on
live detections:

1. Enable successful **Process Creation** auditing and command-line inclusion.
2. Enable PowerShell Script Block Logging.
3. Install a current, Microsoft-signed Sysmon build with
   `Sysmon64.exe -accepteula -i .\collector\config\sysmon-seaia.xml` from an elevated PowerShell.
4. Run `Test-SeaiaCollectorHealth.ps1` and confirm the Sysmon, PowerShell and Security sources are readable.

The supplied `config\sysmon-seaia.xml` collects process creation, DNS and most non-loopback network connections,
plus a bounded set of executable/script file creates and persistence-related registry changes. Loopback
network events are excluded so a same-host SEAIA deployment does not ingest its own collector API traffic;
high-volume mDNS and LLMNR traffic is also excluded from connection events (DNS query events remain enabled).
Review the policy against local retention, privacy and performance requirements before organization-wide use.
The tested development baseline is Sysmon 15.14; production deployment should use an approved, signed version.

## Recorded decisions

- **Service account.** `svc-seaia-collector` is a local account created with a 40-character password from
  the OS cryptographic random generator. The password lives only in a `SecureString` for the duration of the
  install, is handed to the scheduled-task registration, and is never printed, logged, written to config or
  returned. It is not a member of Users, Administrators or Remote Desktop Users; it is added to
  **Event Log Readers** only.
- **Logon rights.** Without Users membership the account has no interactive logon on a default client
  configuration. The installer preserves the existing batch-logon (`SeBatchLogonRight`) assignment, adds only the SEAIA
  service-account SID, and verifies the result before registering the task. Uninstall removes only that SID.
  The scripts do NOT add a "deny interactive logon" right automatically:
  changing user-rights assignments is a policy change the operator should apply through Group Policy or
  `secpol.msc` (`Deny log on locally`, `Deny log on through Remote Desktop Services` for `svc-seaia-collector`).
  The health script reports `account_overprivileged` if the account ever gains Users or Administrators membership.
- **Channel access** is checked read-only with `wevtutil gl`; channel ACLs are never changed. A channel the
  account cannot read is reported as `CHANNEL <source> denied` and as a degraded health code.
- **Single instance (both layers).** The scheduled task uses `MultipleInstances=IgnoreNew`, and the collector
  holds an exclusive lock file in `data\lock`; a second instance started by hand exits with code 3 even
  when the task setting is bypassed. Stop and uninstall wait for the lock file to be released and never
  terminate any process.
- **Task.** Trigger at startup, runs as the service account, restart on failure (3 times, 1 minute apart),
  no execution time limit, `StartWhenAvailable`, run level limited.
- **Execution policy.** The task runs `powershell.exe -NoProfile -NonInteractive -File <runner>` with NO
  `-ExecutionPolicy` override, so the machine policy applies. Under `AllSigned` the package must be signed
  before install; the scripts never change execution policy. A package carrying Windows downloaded-file
  (`Zone.Identifier`) metadata is refused with exit 27 before the installer changes the machine. After
  verifying the ZIP source, the operator must explicitly run `Unblock-File` on the extracted package and
  retry. Under Constrained Language Mode the DPAPI and
  ADSI calls are not available and the install fails closed.
- **Token.** Enrollment uses the existing protected-token functions with DPAPI `LocalMachine` scope (the
  administrator who enrolls is not the service account, so `CurrentUser` scope would be unreadable to the
  service); the restricted `data\` ACL is the compensating control (design 8.7 fallback).
- **Upgrade and rollback** never write, convert or downgrade a checkpoint. An unsupported checkpoint version
  stops the upgrade or restore before anything changes (exit 22).
- **Deletion boundary.** Only `Collector`, `Collector.previous`, `Collector.staging`, `Collector.failed`
  under `%ProgramFiles%\SEAIA` and `Collector` under `%ProgramData%\SEAIA` are ever deleted; paths are fully
  resolved first, trees containing reparse points are refused, and the `SEAIA` parent folders are removed
  only when empty.

## Tests

Windows VM (Pester 5): `Invoke-Pester -Path .\collector\tests -Output Detailed`. The lifecycle tests mock every
machine change and use temporary directories; they create no account, task or system directory.
