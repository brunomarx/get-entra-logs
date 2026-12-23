#Requires -Version 5.1
<#
.SYNOPSIS
    Checks whether a Microsoft tenant is set up to record the logs needed for an investigation,
    and tells you where to turn on whatever is missing.

.DESCRIPTION
    Read-only compliance-style check. Run it BEFORE an incident (or at the start of one) to learn
    what evidence will and will not exist. Each check reports one of:

        PASS     Configured / available
        WARN     Works, but with a gap (short retention, missing license for richer events, ...)
        FAIL     Not recording, or not reachable. You will have no evidence for this source.
        UNKNOWN  The app registration lacks rights to verify it. Follow the manual step.
        MANUAL   Cannot be checked with an app registration. Run the shown command yourself.

    Checks performed:
        1. App permissions granted to this tool (read from the token)
        2. Licenses that determine log availability and retention (Entra P1/P2, Audit Premium)
        3. Entra sign-in logs reachable
        4. Entra directory audit logs reachable
        5. Unified Audit Log (Purview) ingestion enabled   (probe: submits a 1-hour search)
        6. Entra diagnostic settings (export to Log Analytics / storage / Event Hub),
           including Microsoft Graph Activity Logs
        7. Exchange mailbox auditing (manual commands)

.PARAMETER TenantId
    Entra tenant ID or domain. Falls back to ENTRA_TENANT_ID env var or .env file.

.PARAMETER ClientId
    App registration client ID. Falls back to ENTRA_CLIENT_ID env var or .env file.

.PARAMETER ClientSecret
    App registration client secret. Falls back to ENTRA_CLIENT_SECRET env var or .env file.

.PARAMETER OutputFile
    Optional path to write the results as JSON.

.PARAMETER SkipUalProbe
    Do not submit the 1-hour test search used to detect whether the Unified Audit Log is enabled.

.EXAMPLE
    .\Get-AuditPolicy.ps1

.EXAMPLE
    .\Get-AuditPolicy.ps1 -OutputFile .\audit-policy-report.json

.NOTES
    Exit code is 1 if any check is FAIL, otherwise 0.

    Useful app permissions (Application, admin consent). Missing ones only turn a check into UNKNOWN:
        AuditLog.Read.All, AuditLogsQuery.Read.All, Directory.Read.All (or Organization.Read.All),
        IdentityRiskyUser.Read.All, IdentityRiskEvent.Read.All
    Diagnostic settings are read from Azure Resource Manager and need an Azure role that the app
    usually does not have; expect UNKNOWN there unless you grant it (Monitoring Reader at tenant scope).
#>

[CmdletBinding()]
param(
    [string] $TenantId     = "",
    [string] $ClientId     = "",
    [string] $ClientSecret = "",
    [string] $OutputFile   = "",
    [switch] $SkipUalProbe
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# -- Load .env file if present -------------------------------------------------
$envFile = Join-Path $PSScriptRoot ".env"
if (Test-Path $envFile) {
    foreach ($line in (Get-Content $envFile)) {
        $line = $line.Trim()
        if ($line -eq "" -or $line.StartsWith("#")) { continue }
        $idx = $line.IndexOf("=")
        if ($idx -lt 1) { continue }
        $key = $line.Substring(0, $idx).Trim()
        $val = $line.Substring($idx + 1).Trim().Trim('"').Trim("'")
        [System.Environment]::SetEnvironmentVariable($key, $val, "Process")
    }
    Write-Host "  [*] Loaded .env from $envFile" -ForegroundColor Gray
}
if (-not $TenantId)     { $TenantId     = $env:ENTRA_TENANT_ID }
if (-not $ClientId)     { $ClientId     = $env:ENTRA_CLIENT_ID }
if (-not $ClientSecret) { $ClientSecret = $env:ENTRA_CLIENT_SECRET }
if (-not $TenantId)     { throw "TenantId required. Set ENTRA_TENANT_ID in .env or pass -TenantId" }
if (-not $ClientId)     { throw "ClientId required. Set ENTRA_CLIENT_ID in .env or pass -ClientId" }
if (-not $ClientSecret) { throw "ClientSecret required. Set ENTRA_CLIENT_SECRET in .env or pass -ClientSecret" }

$GRAPH      = "https://graph.microsoft.com/v1.0"
$GRAPH_BETA = "https://graph.microsoft.com/beta"

# -- Helpers -------------------------------------------------------------------
function Get-AppToken {
    param([string]$Scope)
    $body = @{
        grant_type    = "client_credentials"
        client_id     = $ClientId
        client_secret = $ClientSecret
        scope         = $Scope
    }
    (Invoke-RestMethod -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
        -Method POST -Body $body).access_token
}

function Get-Prop {
    param($Obj, [string]$Path)
    foreach ($seg in $Path.Split(".")) {
        if ($null -eq $Obj) { return $null }
        if ($Obj.PSObject.Properties.Match($seg).Count -eq 0) { return $null }
        $Obj = $Obj.$seg
    }
    return $Obj
}

# Calls an API and never throws: returns Ok, Status (HTTP code or 0), Body, Error text
function Invoke-Api {
    param([string]$Uri, [string]$Token, [string]$Method = "GET", $Body = $null)
    $res = [ordered]@{ Ok = $false; Status = 0; Body = $null; Error = "" }
    try {
        $p = @{ Uri = $Uri; Method = $Method; Headers = @{ Authorization = "Bearer $Token" }; ErrorAction = "Stop" }
        if ($null -ne $Body) { $p.Body = ($Body | ConvertTo-Json -Depth 5); $p.ContentType = "application/json" }
        $res.Body = Invoke-RestMethod @p
        $res.Ok = $true
        $res.Status = 200
    }
    catch {
        $res.Error = $_.Exception.Message
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $res.Error = "$($res.Error) | $($_.ErrorDetails.Message)" }
        $resp = Get-Prop $_.Exception 'Response'
        if ($resp) { try { $res.Status = [int]$resp.StatusCode } catch { } }
    }
    [pscustomobject]$res
}

$Results = New-Object System.Collections.ArrayList
function Add-Check {
    param([string]$Area, [string]$Check, [ValidateSet("PASS","WARN","FAIL","UNKNOWN","MANUAL")][string]$Status,
          [string]$Detail, [string]$Fix = "")
    [void]$Results.Add([pscustomobject]@{ Area = $Area; Check = $Check; Status = $Status; Detail = $Detail; Fix = $Fix })
    $color = switch ($Status) { "PASS" {"Green"} "WARN" {"Yellow"} "FAIL" {"Red"} "UNKNOWN" {"DarkYellow"} default {"Cyan"} }
    Write-Host ("  [{0,-7}] " -f $Status) -ForegroundColor $color -NoNewline
    Write-Host "$Area - $Check"
    if ($Detail) { Write-Host "            $Detail" -ForegroundColor Gray }
    if ($Fix -and $Status -ne "PASS") {
        foreach ($l in ($Fix -split "`n")) { Write-Host "            -> $l" -ForegroundColor $color }
    }
}

Write-Host ""
Write-Host "  Microsoft Tenant Audit Policy Check" -ForegroundColor Cyan
Write-Host "  -----------------------------------------"
Write-Host "  Tenant:  $TenantId"
Write-Host "  Client:  $ClientId"
Write-Host ""

$token = Get-AppToken -Scope "https://graph.microsoft.com/.default"

# -- 1. App permissions (from the token) ---------------------------------------
$roles = @()
try {
    $payload = $token.Split(".")[1].Replace("-", "+").Replace("_", "/")
    switch ($payload.Length % 4) { 2 { $payload += "==" } 3 { $payload += "=" } }
    $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload)) | ConvertFrom-Json
    $roles  = @(Get-Prop $claims 'roles')
} catch { }

$wanted = @("AuditLog.Read.All", "AuditLogsQuery.Read.All", "IdentityRiskyUser.Read.All", "IdentityRiskEvent.Read.All")
$missing = @($wanted | Where-Object { $roles -notcontains $_ })
if (-not ($roles -contains "Directory.Read.All" -or $roles -contains "Organization.Read.All")) {
    $missing += "Directory.Read.All (or Organization.Read.All)"
}
if ($roles.Count -eq 0) {
    Add-Check "Collector app" "Granted application permissions" "UNKNOWN" "Could not read roles from the token." `
        "Entra admin center > App registrations > your app > API permissions"
} elseif ($missing.Count -eq 0) {
    Add-Check "Collector app" "Granted application permissions" "PASS" "All recommended permissions granted."
} else {
    Add-Check "Collector app" "Granted application permissions" "WARN" "Missing: $($missing -join ', ')" `
        "Entra admin center > App registrations > your app > API permissions > Add (Application) > Grant admin consent"
}

# -- 2. Licenses ---------------------------------------------------------------
$plans = @()
$sku = Invoke-Api -Uri "$GRAPH/subscribedSkus" -Token $token
if ($sku.Ok) {
    foreach ($s in @(Get-Prop $sku.Body 'value')) {
        foreach ($sp in @(Get-Prop $s 'servicePlans')) {
            if ($sp -and (Get-Prop $sp 'provisioningStatus') -eq "Success") { $plans += (Get-Prop $sp 'servicePlanName') }
        }
    }
    $plans = @($plans | Select-Object -Unique)

    if ($plans -contains "AAD_PREMIUM_P2" -or $plans -contains "AAD_PREMIUM") {
        $tier = if ($plans -contains "AAD_PREMIUM_P2") { "P2" } else { "P1" }
        Add-Check "Licensing" "Entra ID P1/P2" "PASS" "Entra ID $tier present: sign-in logs available through the API, 30-day retention."
    } else {
        Add-Check "Licensing" "Entra ID P1/P2" "WARN" "No Entra ID P1/P2 plan found: sign-in logs are not available via API and audit retention is 7 days." `
            "Microsoft 365 admin center > Billing > Licenses (Entra ID P1/P2, or Microsoft 365 E3/E5/Business Premium)`nOr export logs continuously (see Diagnostic settings check)."
    }
    if ($plans -contains "M365_ADVANCED_AUDITING") {
        Add-Check "Licensing" "Microsoft Purview Audit (Premium)" "PASS" "Audit Premium plan present: longer retention and additional high-value audit events."
    } else {
        Add-Check "Licensing" "Microsoft Purview Audit (Premium)" "WARN" "No Audit (Premium) plan found: Unified Audit Log is Audit (Standard) with shorter retention (180 days) and fewer high-value events." `
            "Microsoft 365 E5 / E5 Compliance add-on. Check in Purview > Audit > Audit retention policies."
    }
} else {
    Add-Check "Licensing" "Entra P1/P2 and Audit Premium" "UNKNOWN" "Could not read subscribed SKUs (HTTP $($sku.Status))." `
        "Grant Directory.Read.All (or Organization.Read.All), or check Microsoft 365 admin center > Billing > Licenses"
}

# -- 3. Sign-in logs reachable -------------------------------------------------
$r = Invoke-Api -Uri "$GRAPH_BETA/auditLogs/signIns?`$top=1" -Token $token
if ($r.Ok) {
    $n = @(Get-Prop $r.Body 'value').Count
    $d = if ($n -gt 0) { "Reachable, records present." } else { "Reachable, but no records returned (new tenant, or no sign-ins in the retention window)." }
    Add-Check "Entra ID" "Sign-in logs" "PASS" $d
} elseif ($r.Status -eq 403) {
    Add-Check "Entra ID" "Sign-in logs" "FAIL" "403: missing AuditLog.Read.All permission or the tenant has no Entra ID P1/P2 license." `
        "Grant AuditLog.Read.All with admin consent, and make sure an Entra ID P1/P2 license is assigned in the tenant."
} else {
    Add-Check "Entra ID" "Sign-in logs" "UNKNOWN" "HTTP $($r.Status): $($r.Error)"
}

# -- 4. Directory audit logs reachable -----------------------------------------
$r = Invoke-Api -Uri "$GRAPH/auditLogs/directoryAudits?`$top=1" -Token $token
if ($r.Ok) {
    $n = @(Get-Prop $r.Body 'value').Count
    $d = if ($n -gt 0) { "Reachable, records present." } else { "Reachable, but no records returned." }
    Add-Check "Entra ID" "Directory audit logs" "PASS" $d
} elseif ($r.Status -eq 403) {
    Add-Check "Entra ID" "Directory audit logs" "FAIL" "403: missing AuditLog.Read.All permission." `
        "Grant AuditLog.Read.All with admin consent."
} else {
    Add-Check "Entra ID" "Directory audit logs" "UNKNOWN" "HTTP $($r.Status): $($r.Error)"
}

# -- 5. Unified Audit Log ingestion (probe) ------------------------------------
if ($SkipUalProbe) {
    Add-Check "Purview" "Unified Audit Log ingestion" "UNKNOWN" "Probe skipped (-SkipUalProbe)." `
        "Purview portal > Solutions > Audit. Or in Exchange Online PowerShell: Get-AdminAuditLogConfig | fl UnifiedAuditLogIngestionEnabled"
} else {
    $now  = (Get-Date).ToUniversalTime()
    $body = @{
        "@odata.type"       = "#microsoft.graph.security.auditLogQuery"
        displayName         = "Get-AuditPolicy probe $($now.ToString('yyyyMMdd-HHmmss'))"
        filterStartDateTime = $now.AddHours(-1).ToString("yyyy-MM-ddTHH:mm:ssZ")
        filterEndDateTime   = $now.ToString("yyyy-MM-ddTHH:mm:ssZ")
    }
    $r = Invoke-Api -Uri "$GRAPH_BETA/security/auditLog/queries" -Token $token -Method POST -Body $body
    if ($r.Ok) {
        Add-Check "Purview" "Unified Audit Log ingestion" "PASS" "Tenant accepted an audit search, so auditing is enabled. (Inferred from a 1-hour probe search.)"
        $qid = Get-Prop $r.Body 'id'
        if ($qid) { [void](Invoke-Api -Uri "$GRAPH_BETA/security/auditLog/queries/$qid" -Token $token -Method DELETE) }
    } elseif ($r.Error -match "AuditingDisabledTenant") {
        Add-Check "Purview" "Unified Audit Log ingestion" "FAIL" "Auditing is DISABLED. No M365 activity (mail, files, Teams, admin actions) is being recorded." `
            "Purview portal > Solutions > Audit > 'Start recording user and admin activity'`nOr Exchange Online PowerShell: Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled `$true`nTakes up to ~60 min and only records from then on (no backfill)."
    } elseif ($r.Status -eq 403 -or $r.Status -eq 401) {
        Add-Check "Purview" "Unified Audit Log ingestion" "UNKNOWN" "HTTP $($r.Status): app lacks AuditLogsQuery.Read.All." `
            "Grant AuditLogsQuery.Read.All with admin consent, or check manually: Purview portal > Solutions > Audit"
    } else {
        Add-Check "Purview" "Unified Audit Log ingestion" "UNKNOWN" "HTTP $($r.Status): $($r.Error)" `
            "Check manually: Purview portal > Solutions > Audit"
    }
}

# -- 6. Diagnostic settings (long-term export, Graph Activity Logs) ------------
$diagFix = "Entra admin center > Monitoring & health > Diagnostic settings > Add diagnostic setting`n" +
           "Tick AuditLogs, SignInLogs, NonInteractiveUserSignInLogs, ServicePrincipalSignInLogs, ManagedIdentitySignInLogs, MicrosoftGraphActivityLogs, and send to Log Analytics / storage / Event Hub."
try {
    $armToken = Get-AppToken -Scope "https://management.azure.com/.default"
    $r = Invoke-Api -Uri "https://management.azure.com/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01-preview" -Token $armToken
    if ($r.Ok) {
        $enabled = @()
        foreach ($ds in @(Get-Prop $r.Body 'value')) {
            foreach ($l in @(Get-Prop $ds 'properties.logs')) {
                if ($l -and (Get-Prop $l 'enabled') -eq $true) { $enabled += (Get-Prop $l 'category') }
            }
        }
        $enabled = @($enabled | Select-Object -Unique)
        if ($enabled.Count -eq 0) {
            Add-Check "Retention" "Entra diagnostic settings (log export)" "WARN" "No export configured. Logs exist only for the built-in retention window (7 days free, 30 days P1/P2)." $diagFix
        } else {
            $core = @("AuditLogs", "SignInLogs", "NonInteractiveUserSignInLogs", "ServicePrincipalSignInLogs")
            $gap  = @($core | Where-Object { $enabled -notcontains $_ })
            if ($gap.Count -eq 0) {
                Add-Check "Retention" "Entra diagnostic settings (log export)" "PASS" "Exporting: $($enabled -join ', ')"
            } else {
                Add-Check "Retention" "Entra diagnostic settings (log export)" "WARN" "Exporting: $($enabled -join ', '). Not exported: $($gap -join ', ')" $diagFix
            }
            if ($enabled -contains "MicrosoftGraphActivityLogs") {
                Add-Check "Retention" "Microsoft Graph Activity Logs" "PASS" "Exported: you can see which Graph calls a stolen token made."
            } else {
                Add-Check "Retention" "Microsoft Graph Activity Logs" "FAIL" "Not enabled. After token theft you will not be able to see what the token did through Microsoft Graph." $diagFix
            }
        }
    } else {
        Add-Check "Retention" "Entra diagnostic settings (log export)" "UNKNOWN" "HTTP $($r.Status): the app cannot read Azure Resource Manager at tenant scope." `
            "Check manually: Entra admin center > Monitoring & health > Diagnostic settings`nLook for MicrosoftGraphActivityLogs (needed to see what a stolen token did via Graph).`nTo automate: grant the app 'Monitoring Reader' at tenant root scope."
    }
} catch {
    Add-Check "Retention" "Entra diagnostic settings (log export)" "UNKNOWN" "Could not get an Azure Resource Manager token for this app." $diagFix
}

# -- 7. Exchange mailbox auditing (manual) -------------------------------------
Add-Check "Exchange" "Mailbox auditing" "MANUAL" "Not readable with an app registration. Run in Exchange Online PowerShell:" `
    "Get-OrganizationConfig | fl AuditDisabled          (should be False)`nGet-MailboxAuditBypassAssociation -ResultSize Unlimited | ? AuditBypassEnabled   (should return nothing)`nGet-Mailbox -Identity user@domain | fl AuditEnabled,AuditLogAgeLimit,AuditOwner"

# -- Summary -------------------------------------------------------------------
Write-Host ""
Write-Host "  -----------------------------------------"
$counts = $Results | Group-Object Status | ForEach-Object { "$($_.Count) $($_.Name)" }
Write-Host "  Summary: $($counts -join ', ')" -ForegroundColor Cyan
$fails = @($Results | Where-Object { $_.Status -eq "FAIL" })
if ($fails.Count -gt 0) {
    Write-Host "  Evidence gaps (FAIL): $(($fails | ForEach-Object { $_.Check }) -join '; ')" -ForegroundColor Red
}
Write-Host ""

if ($OutputFile) {
    $report = [ordered]@{
        tenant    = $TenantId
        checkedAt = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        results   = $Results
    }
    $report | ConvertTo-Json -Depth 5 | Set-Content -Path $OutputFile -Encoding UTF8
    Write-Host "  [+] Report written to $OutputFile" -ForegroundColor Green
    Write-Host ""
}

if ($fails.Count -gt 0) { exit 1 } else { exit 0 }
