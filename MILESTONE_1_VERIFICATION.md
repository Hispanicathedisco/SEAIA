# Baseline hardening milestone verification

Date: November 7, 2026  
Branch: `atharva-development`  
Verified documentation commit: `2cee192`

## Outcome

The baseline-hardening milestone is complete for the implemented, offline-tested
scope. This is not a production-readiness claim. Live provider validation,
deployment hardening, and controlled red-team evaluation remain separate gates.

## Verified evidence

| Gate | Result |
|---|---|
| Complete macOS offline suite | 1,637 passed; 2 justified environment skips |
| Complete Windows VM offline suite | 1,576 passed; 63 justified platform/ZIP skips |
| Focused network, repository-hygiene, and lock checks in Git checkout | 108 passed; 1 environment skip |
| Windows dependency installation | Both SHA-256-hashed locks installed successfully in a fresh Python 3.13.14 virtual environment |
| Real OpenAI SDK binding | Offline constructor/binding contract passed on Windows with the locked SDK |
| Outbound access during tests | IP connect, loopback, DNS, and guarded child-process operations fail mechanically; investigation tests inject scripted clients |
| Git state before this record | Branch clean and synchronized with `origin/atharva-development` |
| Diff formatting | `git diff --check` passed |

The Windows ZIP has no `.git` metadata, so its Git-based hygiene tests were
reported as skips. The same hygiene and lock tests passed in the actual Git
checkout. Windows also skips Unix-only ACL, symlink, and `AF_UNIX` cases with
explicit reasons. The macOS SDK-contract skip is covered by the passing Windows
run where the locked SDK is installed.

## Secret and scope review

- Tracked and pending paths were checked for `.env`, private keys,
  certificates, databases, SQLite sidecars, and logs. None are tracked;
  `.env.example` is the intentional placeholder exception.
- Credential-shaped text matches were manually classified as fixed test
  sentinels, explicitly fake keys, or the documented development placeholder
  `change-me-please`. No real API key, certificate, private key, password, or
  database was found.
- The milestone diff from the Task 1 foundation is limited to the planned
  application modules, templates, tests, dependency inputs/locks, configuration,
  and documentation. No remediation or arbitrary-command feature was added.

## Controls demonstrated

- Strict, fail-closed configuration with production credential and TLS checks.
- Provider-neutral, injectable model client with bounded and sanitized errors.
- Exactly three allowlisted, parameterized, read-only investigation tools.
- Bounded agent loop, tool arguments, evidence serialization, and report output.
- Evidence citations restricted to telemetry rows actually shown in the current
  investigation.
- Strict report schema and JSON parsing; invalid output is never stored as a
  successful assessment.
- Atomic, versioned SQLite migrations and atomic success/failure persistence.
- Sanitized incident UI with autoescaping and fixed failure messages.
- Offline test isolation, credential scrubbing, repository-hygiene checks, and
  reproducible Windows dependency locks.

## Remaining risks and later gates

1. **No live model/provider is validated.** Gemini is only the intended first
   target. OpenAI, DeepSeek, OpenRouter, and other providers/models are also
   unverified. Quotas, authentication, response dialects, and tool calling need
   controlled live tests without weakening offline-test isolation.
2. **No provider failover or key rotation exists.** Future failover must use a
   fresh conversation and must never transfer opaque provider state between
   vendors.
3. **Tool authorization is not yet incident-bound.** Tool inputs are validated
   and read-only, but the requested host is not cryptographically or
   authoritatively tied to the active incident. Add an incident-scoped tool
   context before treating citation validation as authorization.
4. **Telemetry ingestion is manual.** There is no live Sysmon/Event Log
   collector, continuous pipeline, packet capture, or PCAP support. The sample
   file is synthetic.
5. **Web perimeter controls are MVP controls.** HTTP Basic Auth has one
   credential pair and no roles, MFA, lockout, or sessions. Rate limiting is
   in-memory/per-process, and the request limit relies on `Content-Length`.
   Production requires an approved reverse proxy and firewall controls.
6. **Real FastAPI route integration remains a gate.** Presentation and route
   behavior are heavily tested offline, but a deployed TestClient/browser
   integration pass should verify authentication, redirects, 404/413/429/500
   responses, templates, and proxy behavior end to end.
7. **Operational deployment is not complete.** Service-account ACLs,
   institution-approved TLS, secret storage, Windows service configuration,
   firewall/egress policy, log handling, backup restoration, and VM rollback
   must be exercised on the authorized Windows VM.
8. **Controlled red-team evaluation is pending.** Kali testing must remain
   limited to the authorized Windows VM and agreed test window. Record expected
   controls, observed results, evidence, and recovery for every case.
9. **Detection coverage is narrow.** R1 and R2 can miss attacks and generate
   false positives. Additional rules and evaluation data require their own
   measured precision/recall work.
10. **Dependency vulnerability review is separate from reproducibility.** Locks
    provide exact, hashed installation; they do not prove that every pinned
    version is free of a newly disclosed vulnerability. Run an approved,
    current advisory scan before deployment and review every lock update.

## Milestone decision

Proceed to controlled deployment/provider validation planning. Do not describe
SEAIA as production-ready, unbreakable, autonomous remediation, or compatible
with a live provider until the corresponding later gate has passed and its
evidence is recorded.
