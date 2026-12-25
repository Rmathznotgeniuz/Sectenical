# Sectenical

Sectenical is a Spring Boot 3 / Java 21 SOC-style enterprise security monitoring platform.

PostgreSQL 18.7 is the primary database. H2 is retained only for test execution unless explicitly enabled.

## Features
- Privilege, authentication, workflow, runtime, network, incident, response approval and audit modules
- Tetragon JSON ingestion at `POST /api/telemetry/tetragon`
- Simulated telemetry and deterministic detection
- Thymeleaf / Bootstrap operations dashboard
- PostgreSQL with Flyway migrations
- H2 local fallback for immediate evaluation

## Run
```powershell
Set-Location C:\Users\detec\Desktop\Sectenical
mvn spring-boot:run
```
Open `http://localhost:8080`.

Application users are database-backed. On first startup, provision them through environment variables:
```powershell
$env:SECTENICAL_ADMIN_USERNAME="admin"
$env:SECTENICAL_ADMIN_PASSWORD="<strong unique password>"
$env:SECTENICAL_ANALYST_USERNAME="analyst"
$env:SECTENICAL_ANALYST_PASSWORD="<strong unique password>"
```
No default application credentials are included.

For PostgreSQL:
```powershell
$env:SECTENICAL_DB_URL="jdbc:postgresql://localhost:5432/sectenical"
$env:SECTENICAL_DB_USER="sectenical"
$env:SECTENICAL_DB_PASSWORD="<password>"
mvn spring-boot:run
```
Never commit real credentials.

## Operations dashboard
The date controls filter incident and response creation times, execution start times, and recorded event times by inclusive UTC calendar dates. Workflow registry and unapproved-definition totals are all-time counts; unapproved definitions include drafts, not just submitted approvals. The page lists up to eight recent rows per table and uses database aggregates for its totals and chart.

Dashboard timestamps default to UTC. Set `SECTENICAL_DASHBOARD_TIME_ZONE` to an IANA timezone such as `Asia/Dubai` to change their display; the selected timezone is shown on the page. Date filters always use UTC, even when the display timezone differs. This setting does not alter stored timestamps.

New demo records are marked simulated, and newly normalized events from the Tetragon endpoint are marked by their API transport. Historical records without provenance remain unclassified; they are not assumed to be live or simulated. A Tetragon API label identifies the ingestion path, not proof that the event or host is genuine. Incident provenance and host/agent heartbeat health are not tracked. Incident category counts use existing correlation-key prefixes and can omit untagged incidents. The telemetry chart reflects stored event types: historical `malformed_json` markers can include processing failures, and historical Tetragon connection events can be recorded as unknown.

## Workflow designer
The designer saves visual definitions as drafts. Select a component to configure it; connect an output handle to an input handle, or select a connection to delete it. Use Validate to locate configuration and graph errors. Administrators can save and approve definitions; analysts can inspect and validate them. Approval requires a saved, valid visual graph whose hash matches the current baseline. Legacy hash-only workflows must be given a visual definition before they can be approved again.

Saving or approving a definition does not execute it. Administrators can manually evaluate an approved definition beginning with a Tetragon Event Trigger against an existing API-labelled telemetry record. The limited execution path supports the read-only analyses described below, conditional branches and End nodes; other nodes stop with `NOT_CONFIGURED`. A run containing an incomplete analysis is marked `PARTIAL`. The execution, typed named context, node state transitions, definition hash, telemetry reference and audit events are persisted. A workflow and telemetry record can be evaluated together only once. The Tetragon source label describes the ingestion path and does not prove that the telemetry or host is genuine.

Analysis nodes read recorded, sanitized JSON; their input type must match the trigger event. Lifecycle analysis can additionally read bounded candidate records. Results include `telemetryEventId`, API source and source ID, `recordedAt` (ingestion time, not necessarily event time), and `provenance`. Process IDs and execution IDs are copied only when present. A malformed or truncated trigger payload fails the node rather than producing a clean result. The following structured outputs are persisted in the context and node history:

| Component | Required event and configuration | Context output and limitations |
|---|---|---|
| Process Execution Analysis | `process_exec`; interpreter and temporary-path options | `processAnalysis`: observed process identifiers, sanitized arguments, working directory and embedded parent when available, optional observations and `runtimeRuleStatus`. This is not a full command, hash or capability analysis. |
| Process Ancestry Analysis | `process_exec`; embedded-parent source | `processAncestry`: current process and the parent embedded in the same event, when available. It does not reconstruct a complete tree or correlate by PID. |
| Process Lifecycle Analysis | `process_exit`; correlation window of 1–86400 seconds | `processLifecycle`: recorded exit and optional matching start from the same API source, reported host and execution ID. Search is bounded by ingestion time and 500 candidates; missing, malformed, ambiguous or inconsistent evidence is reported explicitly. Duration is calculated only from valid event timestamps. This does not establish that an absent exit means a process is running. |
| Network Connection Analysis | `process_connect`; recorded-connection source | `networkAnalysis`: recorded `sock.addr.ip` and integer `sock.addr.port`, protocol and available process identity; `networkRuleStatus`. No packet inspection, policy enforcement or inferred connection direction. |
| Privilege Analysis | `process_exec`; recorded real UID identity | `privilegeAnalysis`: credentials from `process.process_credentials` and comparison of observed host/executable against the active baseline whose account exactly equals the real UID text. Tetragon's `process.uid` is an effective UID and does not substitute for a missing real UID; full credentials require the collector's `--enable-process-cred` option. Missing identity, baseline, configured checks or fields remain unknown. No user-name resolution, approved-role comparison, capability or privilege-transition detection is performed. |
| Detection Rule Evaluation | `process_exec` or `process_connect` selected by built-in heuristic | `detectionRuleEvaluation`: named existing runtime-executable or network-port heuristic, description, `ruleStatus`, optional `ruleMatched`, and severity on match. It has no incident side effects and does not evaluate database rule definitions, allowlists or configurable expressions. |

These assessments reuse the existing DetectionEngine heuristics; `NO_MATCH` means only that the named heuristic did not match, not that an event is safe. For unavailable evidence the status is `INSUFFICIENT_EVIDENCE`, and the corresponding match or policy-violation boolean is omitted. Conditions can use `runtimeRuleMatched`, `networkRuleMatched`, `detectionRuleMatched`, `privilegePolicyViolation` and `lifecycleStatus`; a comparison against an unavailable value fails instead of taking a false branch. File-access analysis has no supported collector or execution handler. Parent, lifecycle, network and privilege results remain partial and do not establish endpoint health.

Runs have a cooperative deadline (60 seconds by default; configure `SECTENICAL_WORKFLOW_EXECUTION_TIMEOUT_SECONDS` from 1 to 3600). Administrators can cancel a running execution with a CSRF-protected `POST /workflows/executions/{id}/cancel`. Node history and cancellation are administrator-only. Cancellation and timeout discard a late node result; they do not forcibly interrupt a handler. The currently executable handlers are local, read-only operations; destructive operations remain disabled. A background check marks overdue runs as timed out, including runs abandoned by a process failure, but does not resume them. There is no automatic telemetry subscription, approval-wait/resume, retry or endpoint response handler. Analysis observations are not proof of malicious activity; missing executable evidence is not treated as a clean result. Flyway migrations through V9 are required.

New and updated visual definitions are encrypted at rest using AES-256-GCM. Before starting the application, set `SECTENICAL_WORKFLOW_ENCRYPTION_KEY` to a Base64-encoded, randomly generated 32-byte key from your secrets manager. Keep a secure backup and reuse the same key across restarts and application instances; losing it makes encrypted definitions unreadable. Saving is disabled without a valid key. Previously stored visual definitions remain plaintext until re-saved.

In PowerShell, generate a key **once**, save the displayed value in a secure secrets manager, and do not share it:
```powershell
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($bytes)
$rng.Dispose()
[Convert]::ToBase64String($bytes)
```
Before each startup, retrieve that same key securely:
```powershell
$env:SECTENICAL_WORKFLOW_ENCRYPTION_KEY = [System.Net.NetworkCredential]::new('', (Read-Host "Workflow encryption key" -AsSecureString)).Password
```

Do not enter passwords, tokens or other secrets in any field. The validator detects only some recognizable secret patterns and is not a secrets manager. Authorized designer users can view decrypted definitions.

## Tetragon
Set a strong machine-to-machine API token before starting the application:
```powershell
$env:SECTENICAL_TELEMETRY_API_TOKEN="<strong random token>"
```
For per-source credentials, set `SECTENICAL_TELEMETRY_CREDENTIALS=kali-node-1=<token1>,kali-node-2=<token2>`.
Send Tetragon JSON from the separate Linux workload:
```bash
curl -X POST http://<windows-host>:8080/api/telemetry/tetragon \
  -H 'Content-Type: application/json' \
  -H 'X-Sectenical-Telemetry-Key: <strong random token>' \
  -H 'X-Sectenical-Source-Id: kali-node-1' \
  --data-binary @event.json
```
The API fails closed when the token is absent and rejects missing source identifiers. Use HTTPS/TLS or a private authenticated network in production.
The ingester preserves `process.exec_id` for process execution events and records new `process_exit` events separately. Historical exits previously classified as unknown are not reclassified. Exit retry deduplication uses the source and exact payload bytes, so different serializations are not deduplicated. It records malformed payloads without their raw content, and redacts some recognized secret fields and key/value patterns in valid payloads; this is not a guarantee that every secret is removed. Historical telemetry is unchanged. Available event types depend on the collector and its configuration; workflow association is performed in Sectenical using execution context.
