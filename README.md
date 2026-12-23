# Get-EntraLogs.ps1

PowerShell script to collect Microsoft Entra ID audit and sign-in logs via Microsoft Graph API and export them as JSON files — without requiring the Microsoft Graph PowerShell SDK or any additional modules.

Designed for SOC analysts and incident responders who need a quick, dependency-free way to pull Entra logs from the command line.

Besides the raw per-source JSON files, every run also writes a single **`timeline.csv`**: all events from all sources (Graph and Unified Audit Log) merged into one chronological table, so an analyst can read what happened in order instead of correlating files by hand. The tool deliberately does **not** label events as "recon" or "persistence"; interpreting the sequence is the analyst's job.

---

## Log Types Collected

| Parameter | Log Type | Graph Endpoint |
|---|---|---|
| `signins` | Interactive sign-ins | `beta/auditLogs/signIns` |
| `signins-ni` | Non-interactive sign-ins | `beta/auditLogs/signIns` (filtered by `nonInteractiveUser`) |
| `signins-sp` | Service principal sign-ins | `beta/auditLogs/signIns` (filtered by `servicePrincipal`) |
| `audits` | Directory audit logs | `v1.0/auditLogs/directoryAudits` |
| `risky` | Risky users snapshot | `v1.0/identityProtection/riskyUsers` |
| `risk-detections` | Risk detections | `v1.0/identityProtection/riskDetections` |
| `ual` | Unified Audit Log (Exchange, SharePoint, OneDrive, Teams, Entra, etc.) | `beta/security/auditLog/queries` (async) |

---

## Prerequisites

### PowerShell
- Windows PowerShell 5.1 or PowerShell 7+
- No additional modules required — uses only built-in `Invoke-RestMethod`

### App Registration in Entra ID
Create an app registration with the following **Application permissions** (not Delegated) and grant admin consent:

| Permission | Used for |
|---|---|
| `AuditLog.Read.All` | Sign-in logs and audit logs |
| `Directory.Read.All` | General directory access |
| `IdentityRiskyUser.Read.All` | Risky users |
| `IdentityRiskEvent.Read.All` | Risk detections |
| `AuditLogsQuery.Read.All` | Unified Audit Log (`ual`) |

> **Note:** Sign-in logs (interactive and non-interactive) require an Entra ID P1 or P2 license in the target tenant. Without a P1/P2 license the endpoint returns 403 and the log type is skipped.

---

## Setup

### 1. Clone or download the script

```
Get-EntraLogs.ps1
.env               <-- create this file (see below)
```

### 2. Create a `.env` file in the same directory

```
ENTRA_TENANT_ID=your-tenant-id-or-domain
ENTRA_CLIENT_ID=your-app-registration-client-id
ENTRA_CLIENT_SECRET=your-client-secret
```

The script loads `.env` automatically on startup. Lines starting with `#` are treated as comments and ignored. Values with or without surrounding quotes both work.

### 3. Allow script execution (first time only)

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

Or bypass per-run without changing the policy:

```powershell
PowerShell -ExecutionPolicy Bypass -File .\Get-EntraLogs.ps1 -Days 7
```

---

## Usage

```powershell
# Pull all log types for the last 7 days (default)
.\Get-EntraLogs.ps1

# Pull all log types for the last 30 days
.\Get-EntraLogs.ps1 -Days 30

# Pull only sign-in and audit logs
.\Get-EntraLogs.ps1 -Days 7 -LogTypes signins,audits

# Everything for one suspected victim over the last day
.\Get-EntraLogs.ps1 -Days 1 -UserPrincipalName victim@contoso.com

# Everything in an explicit window
.\Get-EntraLogs.ps1 -StartTime 2026-10-20T08:00:00Z -EndTime 2026-10-21T08:00:00Z

# Write output to a specific directory
.\Get-EntraLogs.ps1 -Days 7 -OutputDir C:\Investigations\Tenant-2026-10

# Pass credentials inline (overrides .env)
.\Get-EntraLogs.ps1 -Days 7 `
    -TenantId "contoso.onmicrosoft.com" `
    -ClientId "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" `
    -ClientSecret "your-secret"
```

### Parameters

| Parameter | Type | Default | Description |
|---|---|---|---|
| `-Days` | int | `7` | Number of days to look back |
| `-StartTime` / `-EndTime` | datetime | - | Explicit UTC time range; `-StartTime` overrides `-Days`, `-EndTime` defaults to now |
| `-UserPrincipalName` (`-Upn`) | string | none | Scope every user-related source to one user, e.g. `victim@contoso.com` |
| `-OutputDir` | string | `.\entra-logs-<timestamp>` | Output directory for JSON files |
| `-TenantId` | string | from `.env` | Tenant ID (GUID) or domain |
| `-ClientId` | string | from `.env` | App registration client ID |
| `-ClientSecret` | string | from `.env` | App registration client secret |
| `-LogTypes` | string | `all` | Comma-separated log types or `all` |
| `-UalOperations` | string | none | Limit the Unified Audit Log search to these operations, e.g. `MailItemsAccessed,New-InboxRule` |
| `-UalTimeoutMinutes` | int | `120` | Max wait for the Unified Audit Log search to finish |

---

## Output

Each log type is written to a separate JSON file in the output directory:

```
entra-logs-20261022-143000\
    signins_interactive.json
    signins_noninteractive.json
    signins_serviceprincipal.json
    audit_logs.json
    risky_users.json
    risk_detections.json
    unified_audit_log.json
    timeline.csv              <-- all of the above merged, sorted by time
```

Each file contains a JSON array of objects using the Microsoft Graph API field names. Results are paginated automatically — all pages are collected before writing.

### timeline.csv

One row per event, sorted by `Time` (UTC):

| Column | Meaning |
|---|---|
| `Time` | Event time, UTC |
| `Source` | `Graph` or `UAL` (where the record was gathered from) |
| `Log` | Log type: `SignIn-Interactive`, `SignIn-NonInteractive`, `SignIn-ServicePrincipal`, `DirectoryAudit`, `RiskDetection`, `RiskyUser`, `UnifiedAuditLog/<service>` |
| `Event` | What happened (audit activity, UAL operation, risk event type, or the sign-in's target resource) |
| `User` | Actor UPN (or app/service principal name) |
| `IP` | Source IP where available |
| `App` | Application / client |
| `Result` | Success/failure or status |
| `Details` | Key fields as `key=value; ...` (location, device, user agent, targets, modified properties, ...) |
| `Id`, `File` | Record id and raw JSON file, for pivoting back to the full record |

When `-UserPrincipalName` is set, directory audits include events where the user is the **actor** and where the user is the **target** (e.g. someone else added a credential to this account). Service principal sign-ins are skipped in that mode.

### Example console output

```
  Entra ID Log Collector
  -----------------------------------------
  Tenant:     contoso.onmicrosoft.com
  Client:     bdc238f0-07db-415a-b73d-bb74f50e10e1
  Since:      2026-10-15T14:30:00Z  (7 days)
  Log types:  signins, signins-ni, signins-sp, audits, risky, risk-detections
  Output:     C:\Logs\entra-logs-20261022-143000

  [*] Acquiring token... OK

  [*] Interactive sign-ins since 2026-10-15T14:30:00Z
    Page 1 (0 so far)... +312
    Page 2 (312 so far)... +88
  [+] Interactive sign-ins - 400 entries -> signins_interactive.json

  [*] Non-interactive sign-ins since 2026-10-15T14:30:00Z
    Page 1 (0 so far)... +999
    Page 2 (999 so far)... +674
  [+] Non-interactive sign-ins - 1673 entries -> signins_noninteractive.json
  ...
```

---

## Unified Audit Log notes

- When `-UserPrincipalName` is set, the search is filtered to that user as the actor. Events *about* the user performed by others only show up via directory audits.
- The search is **asynchronous**: the script submits a query, polls every 20 s until it succeeds, then downloads the records. Wide time ranges across a busy tenant can take many minutes to hours, so for large tenants narrow it with `-UserPrincipalName` / `-UalOperations`, or run it alone: `-LogTypes ual`.
- Each record has the Purview metadata plus an `auditData` object with the workload-specific details (mailbox, file, IP, client, etc.).
- Auditing must be enabled in the tenant (default for most). Retention is 180 days for most licenses (90 days on older plans); some events such as `MailItemsAccessed` need Audit (Premium) / E5-level licensing to be logged.
- If the search fails with `AuditingDisabledTenant`, auditing is off in the tenant. Enable it in Purview > Audit (or `Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true` in Exchange Online PowerShell). It takes up to ~60 minutes and only records from then on, with no backfill.
- The Graph audit log query API is in `beta`, and the permission must be an **Application** permission with admin consent.

---

## Get-AuditPolicy.ps1 - is the tenant recording what you need?

A read-only compliance-style check. Run it before (or at the start of) an investigation to learn which evidence will exist and which will not. It uses the same `.env` credentials.

```powershell
.\Get-AuditPolicy.ps1
.\Get-AuditPolicy.ps1 -OutputFile .\audit-policy-report.json
```

Each check is `PASS`, `WARN` (works, with a gap), `FAIL` (not recording / not reachable), `UNKNOWN` (the app cannot verify it) or `MANUAL` (run the shown command yourself). Anything that is not a PASS prints where to fix it. Exit code is `1` if any check is `FAIL`.

| Check | How it is verified |
|---|---|
| App permissions | Read from the access token |
| Entra ID P1/P2, Purview Audit (Premium) licenses | `v1.0/subscribedSkus` service plans |
| Sign-in logs / directory audit logs reachable | Probe request (`$top=1`) |
| Unified Audit Log ingestion enabled | Submits a 1-hour test search; `AuditingDisabledTenant` means it is off. The test search is deleted afterwards (best effort) |
| Entra diagnostic settings, incl. **Microsoft Graph Activity Logs** | Azure Resource Manager. The app usually lacks rights, so expect `UNKNOWN` plus the manual steps unless you grant `Monitoring Reader` at tenant scope |
| Exchange mailbox auditing | `MANUAL`: commands are printed, as this needs Exchange Online PowerShell |

---

## Credential Priority

Credentials are resolved in this order:

1. Script parameters (`-TenantId`, `-ClientId`, `-ClientSecret`)
2. `.env` file in the script directory
3. Environment variables (`ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET`)

---

## Security Notes

- The `.env` file contains sensitive credentials — add it to `.gitignore` before committing
- The script uses `client_credentials` flow (app-only) — no user interaction required
- The client secret is transmitted only to `login.microsoftonline.com` for token acquisition
- Output JSON files contain raw log data — handle according to your organization's data classification policy

---

## Troubleshooting

| Error | Cause | Fix |
|---|---|---|
| `TenantId required` | `.env` not found or not loaded | Check `.env` is in the same directory as the script |
| `403 - skipped` | Missing permission or no P1/P2 license | Add missing API permission and grant admin consent |
| `400 - Bad Request` | Filter syntax issue | Check tenant has sign-in logging enabled |
| Script not digitally signed | PowerShell execution policy | Run with `-ExecutionPolicy Bypass` or set `RemoteSigned` |
| Empty output files | No logs in the time range | Increase `-Days` or verify log retention settings |

---

## License

For internal SOC use. Adapt freely.
# get-entra-logs
