# PM1 Live Windows Telemetry Verification

Status: **accepted for the isolated single-host Windows lab** on 2026-11-13.
This is not a production-readiness claim.

## Scope and tested build

- Branch: `feature/live-windows-telemetry`
- Final queue-recovery commit: `2e8af67`
- Authorized target: college Windows VM, host label `MALWARE`
- Collector version: `1.0.0`
- Windows PowerShell: 5.1
- Pester: 5.7.1, installed for the VM user from PowerShell Gallery
- Sysmon: 15.14, Microsoft-signed
- Server database schema: 5

## Acceptance evidence

The Windows collector installed under a non-administrator service identity,
enrolled with a one-time code, stored its token with DPAPI, and ran from a
Scheduled Task. Health verification reported the account, restrictive ACL,
configuration, token, queue, quarantine, task, exclusive lock, Sysmon,
PowerShell, and Security sources healthy. The only reported degradation was
the explicitly permitted loopback HTTP transport used for this same-VM test.

Live collection was demonstrated from all three sources. The database grew to
more than 19,000 collector telemetry rows and 157 acknowledged batches.
Sysmon process, network, DNS, file, and registry records; Security 4688 process
records; and PowerShell 4104 records were observed. A live encoded-PowerShell
test created incident 4 (`R1_encoded_powershell`) on `MALWARE`; the analyst
started the read-only model investigation and received an evidence-cited report.

Server and collector restart behavior was exercised. During an offline-server
test, immutable queue files accumulated locally. After the server-side durable
replay correction, the collector recovered the stored acknowledgment for the
previously accepted first batch, submitted the remaining retained batches, and
drained the queue without manual deletion. Stored telemetry and batch counts
increased after recovery.

Every accepted batch keeps a durable detection state. Detection is completed
or visibly failed and is reconciled after server startup; no accepted evidence
is silently abandoned.

## Automated verification

Windows Pester gates:

| Area | Result |
|---|---:|
| Event conversion | 91 passed |
| Checkpoint, acknowledgment, dead letter, crash matrix | 22 passed |
| Bounded queue, quarantine, ACLs | 17 passed |
| Sender, TLS, enrollment, protected tokens | 25 passed |
| Collector loop, heartbeat, logging, lock | 17 passed |
| Production pipeline | 5 passed |
| Lifecycle | 95 passed |

The Mac/Python suite was run repeatedly throughout implementation. The final
pre-acceptance run completed without failures; environment-dependent skips were
limited to unavailable optional packages and restricted local socket behavior.
The dependency locks, repository hygiene, collector contract fixtures, static
lint, migrations, ingestion, authentication, heartbeat, detection ledger, and
presentation safety gates passed.

The migration preflight boundary is tested at 500,000 legacy telemetry rows:
500,000 is accepted and 500,001 fails closed before schema modification, with
the documented offline-procedure direction.

## Security properties verified

- Collector and analyst credentials are separate and mutually unusable.
- Enrollment codes are one-time; tokens are not stored plaintext server-side.
- Collector requests use fixed endpoints and never accept server-controlled
  cursors, commands, scripts, rules, or remediation instructions.
- Queue bodies are immutable across retries; acknowledgments are strict and
  saved before locally owned checkpoints advance.
- Ordinary accepted fields are not silently truncated. Oversized ordinary
  values are rejected locally with hash-only dead-letter accounting.
  `script_text` is the only intentional truncation and is opt-in.
- Scheduled Task `MultipleInstances=IgnoreNew` and the exclusive-open lock file
  independently enforce a single collector instance.
- Telemetry and model output remain untrusted, escaped, bounded, and inert.
- The collector has no inbound listener or remote-command capability.

## Deployment boundary

Live LLM investigations are approved only for the isolated single-host Windows
lab. Enrolling additional sensitive hosts does not imply investigations are
safe across them. Multi-host live investigation remains operationally disabled
until the Milestone 2 investigation-scope gateway binds every tool call to the
current incident's allowed host, PID/process identity, and time window. The
existing investigation tools were not changed in PM1.

## Remaining risks and production work

1. The accepted lab used explicit loopback HTTP. Any network deployment must
   use approved HTTPS (`direct` or approved reverse-proxy mode), protected keys,
   non-placeholder credentials, and restrictive firewall rules.
2. Multi-host live investigation is not approved until the Milestone 2 scope
   gateway exists.
3. SQLite remains a single-instance lab store; backup and restore procedures
   must accompany code/schema rollback.
4. The two narrow deterministic rules can miss attacks and produce false
   positives. SEAIA is an investigation aid, not antivirus or EDR.
5. Provider/model compatibility remains limited to the combinations explicitly
   tested by the operator; there is no provider failover.

## Acceptance decision

PM1 meets its lab acceptance condition: authorized Windows events continue to
arrive after collector and server restarts, durable offline evidence recovers
without duplicates or manual queue deletion, detection state is durable and
visible, and the collector exposes no remote-command capability. Production
and multi-host deployment remain outside this acceptance.
