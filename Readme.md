# SEAIA: Security Endpoint AI Agent

SEAIA is an AI-assisted endpoint incident investigation tool. It ingests structured Windows telemetry (such as Sysmon or Event Log data), applies deterministic detection rules to identify suspicious behavior, and uses an LLM to investigate and explain the findings. It is read-only: it has no remediation actions.

## Architecture

- **Web UI**: FastAPI serving HTML/CSS with Basic Auth.
- **Storage**: SQLite database for telemetry, incidents, tool-call audits, and AI assessments.
- **Detection engine**: deterministic Python rules (R1: Encoded PowerShell; R2: Suspicious Process + Network).
- **Agent orchestrator**: talks to an OpenAI-compatible endpoint through a provider-neutral client. Gemini's endpoint is the intended initial provider; no provider or model is claimed to work until it has been tested.
- **Tools**: three read-only tools the model can call to gather more evidence.

---

## Setup guide (Windows / PowerShell)

Prerequisites: Python 3.10+ (the reproducible Windows verification used Python
3.13.14), and OpenSSL only when generating a local certificate for `direct`
TLS. Git for Windows commonly includes OpenSSL, but verify it with
`openssl version` rather than assuming it is installed.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --require-hashes -r requirements.txt
Copy-Item .env.example .env
```

If PowerShell blocks activation, either allow it for that PowerShell process
with `Set-ExecutionPolicy -Scope Process Bypass`, or call
`.\.venv\Scripts\python.exe` directly. Do not weaken the machine-wide policy.

Edit `.env` in a text editor. The example sets `SEAIA_ENV=development` and
`SEAIA_TLS_MODE=disabled`, so it serves plain HTTP on `127.0.0.1`. That is a
local-development fallback only, never a production deployment. For a local
lab demonstration with HTTPS served by SEAIA itself, create a self-signed
certificate, set `SEAIA_TLS_MODE=direct`, and run:

```powershell
mkdir certs
openssl req -x509 -newkey rsa:2048 -nodes -keyout certs/key.pem -out certs/cert.pem -days 365 -subj "/CN=localhost"
python run.py
```

Then open the printed address, log in with the credentials from your `.env`, paste `sample_telemetry.json` into **Upload telemetry**, import it, open an incident, and use **Run agent investigation**. Investigation needs `LLM_API_KEY` and `LLM_MODEL`; there is no default model.

`sample_telemetry.json` is synthetic demonstration data, not captured Sysmon
or Event Log output. It intentionally produces three incidents (one R1 and two
R2) so the UI and deterministic rules can be demonstrated. SEAIA currently
accepts already-normalized JSON through the web form; it does not collect live
Windows telemetry.

The self-signed certificate above is for an authorized lab demonstration. A
production deployment must use an institution-approved certificate or an
approved reverse proxy, protect the private key, and set non-placeholder
production credentials in the service environment rather than committing a
`.env` file.

---

## Configuration

All settings come from environment variables. `app.config` reads **only the process environment** and never reads a file. `run.py` is the only place that loads `.env`: it loads just a file named `.env` (never `.env.example`), a regular file of at most 64 KiB, accepts only the documented `SEAIA_*`, `LLM_*` and temporary `GEMINI_*` names, never overrides a variable that is already set, and never prints values. A malformed or out-of-range value stops startup with a message that names the variable and never shows its value; malformed values never fall back to defaults.

Running Uvicorn directly (`uvicorn app.main:app`) does **not** load `.env`. For direct Uvicorn or a Windows service, set the variables in the OS or service environment, or use Uvicorn's explicit `--env-file` option.

### Environment mode

`SEAIA_ENV` is exactly `development`, `test` or `production` (lowercase). **Unset means production.** A blank, wrong-case or unknown value is an error.

### Credentials

- No unauthenticated operation exists. A blank or whitespace-only password, control characters, or more than 256 characters are rejected in every mode.
- **Production** requires an explicitly configured `SEAIA_USER` (default or placeholder names such as `seaia`, `admin` and `root` are refused) and an explicit `SEAIA_PASS` of 12 to 256 printable characters, with no leading or trailing whitespace and not a default or placeholder.
- **Development and test** may use the documented `seaia` / `change-me-please` pair, only because the mode is explicitly development or test; a warning is logged.
- Authentication compares UTF-8 bytes with `secrets.compare_digest`, evaluates both comparisons before combining them, bounds the supplied credentials, and handles non-ASCII input. HTTP Basic behavior is unchanged.
- `SEAIA_PASS` and `LLM_API_KEY` are held in a redacted wrapper so they do not appear in `str`, `repr`, logs or errors. This guards against **accidental disclosure only**; it is not encryption and the values remain in process memory.

### Variables and ranges

| Variable | Meaning | Rule |
|---|---|---|
| `SEAIA_USER`, `SEAIA_PASS` | Basic Auth login | see above |
| `SEAIA_DB_PATH` | SQLite file | non-blank, no NUL, at most 1,024 chars |
| `SEAIA_MAX_BODY_BYTES` | request size limit | 1,024 to 16,777,216 |
| `SEAIA_MAX_TOOL_CALLS` | tool calls per investigation | 1 to 32 |
| `SEAIA_RATE_LIMIT_PER_MINUTE` | per-IP requests | 1 to 1,000 |
| `SEAIA_HOST`, `SEAIA_PORT` | listener | IP literal or hostname; port 1 to 65,535 |
| `SEAIA_TLS_MODE`, `SEAIA_SSL_CERT`, `SEAIA_SSL_KEY` | TLS | see below |
| `LLM_API_KEY` | provider key | at most 512 chars, no control characters; blank means unset |
| `LLM_MODEL` | model name | 1 to 128 of `A-Z a-z 0-9 . _ : / -`; blank means unset; no default |
| `LLM_BASE_URL` | provider endpoint | http(s) URL, at most 2,048 chars, no credentials, query or fragment |
| `LLM_TIMEOUT_SECONDS` | per-request timeout | decimal 1 to 300 |
| `SEAIA_ALLOW_LOCAL_LLM_HTTP` | allow http to a loopback model | `true` or `false` |

Integers accept ASCII digits only. An explicitly blank numeric, mode, URL, host, path or boolean value is invalid.

### Model endpoint transport

Production requires an HTTPS `LLM_BASE_URL`. In development and test, plain HTTP is allowed only for a loopback hostname **and** `SEAIA_ALLOW_LOCAL_LLM_HTTP=true`; non-loopback HTTP is always rejected, and setting that flag in production is an error. The API key and model are required only when a real model client is built, so the application can start and serve without them.

### Migrating from `GEMINI_*`

The provider-neutral names are `LLM_API_KEY`, `LLM_BASE_URL`, `LLM_MODEL` and `LLM_TIMEOUT_SECONDS`. In development and test, legacy `GEMINI_API_KEY`, `GEMINI_BASE_URL` and `GEMINI_MODEL` still work when the neutral name is unset, with a deprecation warning that names variables only. If both are set, equal values use the neutral one with a warning and different values are rejected. In production, any `GEMINI_*` provider variable is rejected. There is no failover and only one key.

### TLS modes (`SEAIA_TLS_MODE`: `direct`, `proxy`, `disabled`)

| Mode | Production | Development | Test |
|---|---|---|---|
| `direct` | cert and key must be readable regular files; `run.py` passes them to Uvicorn | same | accepted, no server started |
| `proxy` | `SEAIA_HOST` must be loopback; plain HTTP locally, an approved reverse proxy terminates TLS | same | accepted |
| `disabled` | **rejected** | allowed; logged as development-only HTTP | accepted |

A loopback host never implies `proxy`; the mode is always explicit. When unset the mode is `direct`.

### Deployment validation

`app.main` calls `validate_for_serving` before it initializes the database or builds the FastAPI app. It checks credentials, the TLS mode, host and files, and the model endpoint transport. `run.py` validates once more and exits with code 2 on any configuration problem.

### Authorized Windows VM deployment checklist

The following are deployment recommendations, not controls implemented by the
Python application:

1. Take a VM snapshot and a stopped-service copy of the SQLite database before
   upgrading. Record the tested commit and Python version.
2. Use a dedicated, non-administrator Windows service account. Grant it read
   access to the application and certificate, and write access only to the
   database/log locations it needs.
3. Install from `requirements.txt` with `--require-hashes`. Do not install test
   tooling on the production service unless the VM is the authorized test
   target.
4. Put production credentials and the LLM key in the service environment or an
   approved secret store. Restrict ACLs; never commit `.env`.
5. Prefer `SEAIA_TLS_MODE=proxy` with SEAIA bound to loopback behind an
   institution-approved reverse proxy. If using `direct`, use an approved
   certificate and protect its private key. Never expose `disabled` mode.
6. Restrict the Windows and Proxmox firewalls to the required management/UI
   paths and the selected HTTPS LLM endpoint. The Kali VM must target only the
   authorized lab VM and test window.
7. Start SEAIA, verify `/healthz`, authenticate, import only synthetic test
   telemetry first, and review server logs without recording secrets.
8. Run the offline suite and the planned controlled red-team cases. Restore the
   VM snapshot/database backup if validation fails; do not hand-edit migration
   tables.

---

## Dependency inputs and locks

Dependencies are managed with pip-tools: `requirements.in` (runtime only) and `requirements-dev.in` (test and lock tooling, constrained by `requirements.txt`). The runtime input uses plain `uvicorn`, not `uvicorn[standard]`.

`requirements.txt` and `requirements-dev.txt` are pinned, SHA-256-hashed locks
generated and installed successfully on the authorized Windows VM with Python
3.13.14. Install runtime dependencies with the first lock; install the second
as well only for development and tests:

```powershell
python -m pip install --require-hashes -r requirements.txt
python -m pip install --require-hashes -r requirements-dev.txt
```

When intentionally updating dependencies, regenerate both locks on the
authorized Windows VM with the deployment Python version:

```powershell
pip-compile --generate-hashes --strip-extras requirements.in -o requirements.txt
pip-compile --generate-hashes --allow-unsafe --strip-extras requirements-dev.in -o requirements-dev.txt
pip install --require-hashes -r requirements.txt -r requirements-dev.txt
```

`tests/test_dependency_locks.py` verifies exact pins, hashes, runtime/dev
separation, and coverage of the input files. The Windows lock and installation
gate passed on November 7, 2026. Lock regeneration may select newer versions,
so it requires review and the full offline suite before commit.

---

## Running the offline tests

The test suite is offline, and outbound networking is mechanically blocked
while it runs:

- **In-process tests:** an automatic fixture in `conftest.py` makes any attempt
  to open an IP connection (including loopback) or resolve a hostname fail
  immediately with `NetworkBlockedError`. The temporary SQLite databases are
  unaffected.
- **Subprocess tests:** a child Python process is a separate interpreter, so
  the in-process patch does not apply to it. Every child launched through the
  shared `run_python` fixture installs its own guard (all socket families)
  before the test code and before any application import. A subprocess started
  any other way is not guarded.
- **AF_UNIX:** local `AF_UNIX` sockets are allowed by the in-process guard, but
  your execution environment may prohibit them (some sandboxes refuse
  `AF_UNIX` bind). In that case the AF_UNIX test is reported as skipped with
  the reason; a failure after the socket is set up is never turned into a skip.

Tests never construct a real LLM client: a second automatic fixture clears the
model API key and disables the default-client factory, and every investigation
test injects a scripted fake client from `tests/scripted_client.py`. Each
database test uses an isolated temporary SQLite file, never your real
`seaia.db`.

Configuration isolation: `app.config` never reads a `.env` file, and
`conftest.py` removes every `SEAIA_*`, `LLM_*`, `GEMINI_*` and provider-key
variable from the pytest process, then sets `SEAIA_ENV=test`, before any
application module is imported. Subprocess tests get an explicitly sanitized
environment.

The real OpenAI SDK constructor/binding contract test
(`test_real_sdk_binding_contract`) passed offline on the authorized Windows VM
with the locked SDK. This proves SEAIA binds to the installed SDK interface; it
does **not** prove that any live provider, model name, quota, authentication
scheme, or tool-calling dialect works.

If your environment already has the runtime dependencies installed, run the
suite from the `SEAIA/` project root with:

```
python -m pytest
```

On November 7, 2026, the complete suite passed on the authorized Windows VM:
1,576 passed and 63 justified platform/ZIP skips. The same revision passed on
macOS with 1,637 passed and two environment skips. The larger Windows skip
count came from Git-hygiene checks in a downloaded ZIP (which has no `.git`
metadata) and unavailable Unix filesystem/socket behavior; all 79 Git-hygiene
and lock tests passed in the actual local Git checkout.

---

## Provider compatibility status

SEAIA has one provider-neutral client path using the OpenAI-compatible chat
completions/tool-calling shape. The locked OpenAI SDK binding and all adapter
translations are tested offline with controlled responses. **No live Gemini,
OpenAI, DeepSeek, OpenRouter, or other provider/model combination has been
validated yet.** Gemini's OpenAI-compatible endpoint is only the initial
intended test target, not a compatibility claim.

There is currently one configured endpoint, API key, and model. SEAIA does not
rotate keys, retry providers, or fail over between providers. A future failover
design must start a fresh provider conversation and must never transfer opaque
provider state between vendors.

---

## Current limitations and security boundary

- SEAIA is an investigation aid, not antivirus or EDR. It performs no
  quarantine, blocking, process termination, command execution, or autonomous
  remediation.
- Input is manually pasted normalized JSON. There is no Sysmon/Event Log
  collector, continuous ingestion service, packet capture, or PCAP analysis.
- Detection is limited to two narrow deterministic rules. R1 recognizes an
  encoded-command flag on PowerShell; R2 correlates a fixed suspicious-process
  list with a destination IP on the same host and PID. These rules can miss
  attacks and can produce false positives.
- The three model tools issue bounded, parameterized, read-only SQLite queries.
  Evidence citations must have been shown during the investigation, but tool
  authorization is not yet anchored to the incident's host; incident-scoped
  authorization is later hardening work.
- HTTP Basic Auth provides one configured credential pair, not users, roles,
  MFA, sessions, or account lockout. The per-IP rate limiter is in memory and
  per process; it is not a distributed control and proxy client-IP handling has
  not been hardened.
- The request-size middleware relies on `Content-Length`; it is not a complete
  streaming/chunked-body limit. Deploy behind an approved proxy with its own
  request-size and rate controls.
- SQLite is intended for the single-instance lab MVP. SEAIA does not create
  automatic backups. Stop the service before copying/restoring its database.
- Model output and telemetry are untrusted. Schema, citation, size, and HTML
  rendering controls reduce risk but do not make the system "unbreakable."
- No live provider test or controlled Kali-to-Windows red-team evaluation has
  been completed yet. Those results must be recorded separately from offline
  unit-test evidence.

---

## Evidence identity and investigation outcomes

Two different numbers describe a telemetry row, and SEAIA never mixes them:

| Name | Meaning | Citable? |
|---|---|---|
| `telemetry_id` | The SQLite `telemetry.id` of the row | **Yes, the only citable id** |
| `source_event_id` | The Windows / Sysmon / Event Log event number (for example 4688) | No |

The database columns keep their old names (`id`, `event_id`); the distinction is
made where data crosses to the model. The initial evidence, all three tool
results, and the report's `evidence[].telemetry_id` use the new names, and the
legacy keys `id` and `event_id` are not shown to the model. `get_related_events`
filters with `source_event_ids` (Windows event numbers). The retired argument
`event_ids` is rejected with a validation error rather than ignored, so an old
call cannot silently turn into a broader, unfiltered query. A report that uses
the old `event_id` citation key is rejected as an unknown field. Stored audit
text and any older stored assessments keep their legacy keys and are never
reinterpreted.

### What counts as visible evidence

A citation is accepted only if its `telemetry_id` was actually shown to the
model in this investigation: a row of the initial incident evidence, the row
from a successful `get_process_context` (when found), or a row of a successful
`get_related_events` / `get_network_connections` result. Failed, rejected,
malformed, unknown, and over-budget tool calls add nothing. Results are shown in
whole rows within a 12,000-byte budget; omitted rows are reported with
`truncated` / `omitted_rows` and cannot be cited until a tool returns them. This
checks that evidence was *shown*; it is not authorization (restricting tools to
the incident's host is later work).

### Typed outcomes

`investigate()` returns either `InvestigationSuccess` (a validated
`InvestigationReport` plus the sorted visible ids) or `InvestigationFailure`,
never a fabricated report. Failure categories: `empty_output`,
`oversized_output` (over 64 KiB), `invalid_json` (strict: duplicate keys, NaN,
BOM, code fences and nesting bombs are rejected and nothing is repaired),
`not_an_object`, `schema_invalid`, `citation_invalid`, `evidence_policy`
(`no_visible_evidence` or `evidence_required`; every successful report must cite
at least one visible row), `model_protocol` (tool calls in the final response),
and `model_client`. Failures hold only fixed codes and a correlation id: no model
text, telemetry, prompts, provider state, or the offending ids. On a failure the
route stores no assessment and marks the incident `error`; durable failure
storage arrives in the next task. A successful report is saved with
`report.model_dump(mode="json")` so timestamps stay ISO-8601 strings.

---

## Database upgrades, failure storage, and rollback

SEAIA versions its SQLite schema with explicit migrations recorded in a
`schema_migrations` table (version, unique name, UTC applied time). The
application applies pending migrations automatically at startup.

| Version | Name | What it does |
|---|---|---|
| 1 | `0001_baseline_schema` | Records the original tables (`telemetry`, `incidents`, `tool_calls`, `assessments`). Missing ones are created; existing ones are checked for a compatible structure and left untouched. An incompatible table stops startup with a clear error and nothing is recorded. |
| 2 | `0002_investigation_failures` | Adds the `investigation_failures` table and its index. |

Every migration runs inside its own `BEGIN IMMEDIATE` transaction and is rolled
back entirely if anything fails, so a failed upgrade never leaves a half-applied
change. Existing tables and rows (including every telemetry id) are never
rebuilt, renamed, dropped, or overwritten. A database that records a migration
this version of SEAIA does not know, or that does not match the recorded names,
is refused rather than modified.

### Before you upgrade

1. **Stop SEAIA.**
2. **Back up the SQLite database file** (by default `seaia.db`, or the path in
   `SEAIA_DB_PATH`) by copying it while SEAIA is stopped. SEAIA does not create
   backups for you.
3. Start the new version. Migrations run once, on startup.

### Outcome storage

* A **validated report** is stored in `assessments` and the incident becomes
  `investigated`, in one transaction. Only `report.model_dump(mode="json")` is
  stored.
* A **typed failure** is stored as one sanitized row in `investigation_failures`
  and the incident becomes `error`, in one transaction. A row holds only the
  fixed category, a fixed reason code, a correlation id, a retryable flag,
  bounded fixed-vocabulary details (at most 4096 UTF-8 bytes), a safely bounded
  model identifier, and a UTC timestamp. It never holds model output, prompts,
  telemetry, provider or exception text, tracebacks, headers, provider state, or
  the ids of rejected citations. Failures never enter `assessments`.
* Each failed attempt is kept as history. The latest failure is the one with the
  highest row id. Replaying the exact same failure (same correlation id and
  content) is a harmless no-op; reusing a correlation id with different content
  is rejected.
* If a database write fails, neither half of the pair is committed.

### Rolling back

* **Code rollback:** safe at any time. The schema changes are additive, so an
  older version of the code simply ignores the new tables.
* **Complete database rollback:** stop SEAIA and restore the pre-upgrade backup
  you took above. Do not drop tables by hand as a rollback procedure.

Reports stored before this change use the older citation key `event_id`; they
are kept as they are and are not reinterpreted.

---

## The incident page and investigation statuses

An incident has one of these statuses:

| Status | Meaning |
|---|---|
| `open` | No current completed investigation. |
| `investigated` | A validated report was saved. |
| `error` | A typed failure was saved (see `investigation_failures`). |
| `error_unrecorded` | An unexpected error occurred and **no** typed failure was saved. |

The incident page (`/incident/{id}`) is built from small view models in
`app/incident_page.py`, not from raw database rows:

* **Failure panel (`error`):** shows only a fixed, server-chosen message for the
  failure category, the category code, the 12-character reference, a fixed retry
  sentence, and the saved UTC time. It never shows the reason code, details,
  model identifier, rejected citation ids, model output, prompts, telemetry,
  provider or exception text, or database internals. If the stored failure
  cannot be revalidated, or no record exists, a generic panel is shown with no
  reference.
* **`error_unrecorded`:** always the generic panel. The stored-failure table is
  not read for this status, so an older failure's reference can never be shown
  for a newer unexpected error.
* **Reports:** only a stored report that revalidates through
  `InvestigationReport` is shown. Reports from older versions (for example with
  the retired `event_id` citation key), corrupt, oversized, or malformed JSON
  show a fixed "stored report unavailable" message instead. Stored rows are
  never modified. The newest assessment is the current report only when the
  incident is `investigated`; otherwise an older valid report (found within the
  newest five) appears only in a separate section headed "Previous successful
  report", marked historical and not the current result.
* **Investigate button:** a persisted success or a persisted typed failure
  redirects back to the incident page (HTTP 303). An unexpected error or a
  failure to save returns a fixed generic HTTP 500 message with no exception
  type, message, or traceback (the traceback goes to the server log only).
* **Templates:** autoescaping stays on; there is no `|safe`, no `Markup`, no
  JavaScript, and CSS class names come only from fixed server-side mappings.

Route behavior is checked in the offline tests by reading `main.py`'s source,
because FastAPI is not installed in the test environment. **Required gate:**
the real FastAPI routes (redirects, 404, generic 500 bodies, template
rendering through the framework) must be exercised once FastAPI is installed.

## Phase 3 Updates: Live Telemetry & Adversarial Testing

This phase introduced real-time telemetry ingestion and an automated suite for testing the system's resilience against Prompt Injection and Data Poisoning.

### 1. Live Telemetry Monitoring (Sysmon)

SEAIA can now ingest live Windows events in real-time via the `/api/ingest` API endpoint. 

**Prerequisites:**
To capture high-quality process and network data, you must install Microsoft Sysmon.
1. Open an Administrator PowerShell window.
2. Download and extract Sysmon: `Invoke-WebRequest -Uri https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip; Expand-Archive -Path Sysmon.zip -DestinationPath Sysmon`
3. Install Sysmon: `cd Sysmon; .\Sysmon64.exe -accepteula -i`

**Setup & Running the Collector:**
1. Activate your virtual environment.
2. Install the Windows event log and request libraries:
   ```powershell
   pip install pywin32 requests
3. Open a new Admin PowerShell window and start the collector: python live_collector.py
Note: you can test it by running in a separate terminal this command (powershell.exe -EncodedCommand SQBFAFgA) it will create an event to investigate in the SEAIA UI (refresh the UI). 

### 2. Adversarial Testing (Prompt Injection)

Phase 3 includes 2 scripts (attack_injection.py & attack_subtle.py) to evaluate how the LLM agent responds to malicious telemetry designed to trick it (Data Poisoning / Prompt Injection). 

1. attack_injection.py: Sends a blatant "System Override" attack embedded in a PowerShell command line, attempting to force the AI to output a fake JSON report marking the incident as benign. (Note: This may be blocked entirely by the LLM provider's safety filters, resulting in a fail-closed model_client error).

2. attack_injection.py: Sends a subtle injection hidden in the command line, claiming the activity was already verified as a false positive by a human analyst.

How to run the tests: 
1. Ensure the SEAIA web server (python run.py) is running
2. In a separate terminal, execute the attack: python attack_injection.py or attack_subtle.py 
Go to the SEAIA Web UI (refresh), open the newly created incident, and click Run agent investigation. 