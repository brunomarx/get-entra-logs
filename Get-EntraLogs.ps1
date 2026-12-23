#Requires -Version 5.1
<#
.SYNOPSIS
    Pulls Microsoft Entra ID logs via Graph API and exports them to JSON files.

.PARAMETER Days
    Number of days to look back. Default: 7. Ignored if -StartTime is given.

.PARAMETER StartTime
    Optional explicit start of the time range (UTC, e.g. "2026-10-20T08:00:00Z").

.PARAMETER EndTime
    Optional explicit end of the time range (UTC). Default: now.

.PARAMETER UserPrincipalName
    Optional. Restrict every user-related source (sign-ins, directory audits as actor
    or target, risk data, Unified Audit Log) to this UPN, e.g. victim@contoso.com.
    Service principal sign-ins are skipped in this mode (they have no UPN).

.PARAMETER OutputDir
    Directory to write JSON files to. Default: .\entra-logs-<timestamp>

.PARAMETER TenantId
    Entra tenant ID or domain. Falls back to ENTRA_TENANT_ID env var or .env file.

.PARAMETER ClientId
    App registration client ID. Falls back to ENTRA_CLIENT_ID env var or .env file.

.PARAMETER ClientSecret
    App registration client secret. Falls back to ENTRA_CLIENT_SECRET env var or .env file.

.PARAMETER LogTypes
    Comma-separated list of log types to collect.
    Options: signins, signins-ni, signins-sp, audits, risky, risk-detections, ual, all
    Default: all

.PARAMETER UalOperations
    Optional. Comma-separated operation names (e.g. MailItemsAccessed,New-InboxRule)
    to restrict the Unified Audit Log query to.

.PARAMETER UalTimeoutMinutes
    Max minutes to wait for the Unified Audit Log search to finish. Default: 120.

.EXAMPLE
    .\Get-EntraLogs.ps1 -Days 7

.EXAMPLE
    .\Get-EntraLogs.ps1 -Days 30 -LogTypes signins,audits

.NOTES
    Required app permissions (Application, admin consent):
        AuditLog.Read.All
        Directory.Read.All
        IdentityRiskyUser.Read.All
        IdentityRiskEvent.Read.All
        AuditLogsQuery.Read.All      (Unified Audit Log, only for -LogTypes ual)
#>

[CmdletBinding()]
param(
    [int]    $Days         = 7,
    [datetime] $StartTime,
    [datetime] $EndTime,
    [Alias("Upn")]
    [string] $UserPrincipalName = "",
    [string] $OutputDir    = "",
    [string] $TenantId     = "",
    [string] $ClientId     = "",
    [string] $ClientSecret = "",
    [string] $LogTypes     = "all",
    [string] $UalOperations = "",
    [int]    $UalTimeoutMinutes = 120
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# -- Load .env file if present -------------------------------------------------
$envFile = Join-Path $PSScriptRoot ".env"
if (Test-Path $envFile) {
    $lines = Get-Content $envFile
    foreach ($line in $lines) {
        $line = $line.Trim()
        # Skip empty lines and comments
        if ($line -eq "" -or $line.StartsWith("#")) { continue }
        # Split on first = only
        $idx = $line.IndexOf("=")
        if ($idx -lt 1) { continue }
        $key = $line.Substring(0, $idx).Trim()
        $val = $line.Substring($idx + 1).Trim()
        # Strip surrounding quotes
        $val = $val.Trim('"').Trim("'")
        [System.Environment]::SetEnvironmentVariable($key, $val, "Process")
    }
    Write-Host "  [*] Loaded .env from $envFile" -ForegroundColor Gray
}

# Fall back to env vars if params not provided
if (-not $TenantId)     { $TenantId     = $env:ENTRA_TENANT_ID }
if (-not $ClientId)     { $ClientId     = $env:ENTRA_CLIENT_ID }
if (-not $ClientSecret) { $ClientSecret = $env:ENTRA_CLIENT_SECRET }

# -- Validate ------------------------------------------------------------------
if (-not $TenantId)     { throw "TenantId required. Set ENTRA_TENANT_ID in .env or pass -TenantId" }
if (-not $ClientId)     { throw "ClientId required. Set ENTRA_CLIENT_ID in .env or pass -ClientId" }
if (-not $ClientSecret) { throw "ClientSecret required. Set ENTRA_CLIENT_SECRET in .env or pass -ClientSecret" }

# -- Setup ---------------------------------------------------------------------
$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
if (-not $OutputDir) {
    $OutputDir = Join-Path (Get-Location) "entra-logs-$timestamp"
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

$isoFmt = "yyyy-MM-ddTHH:mm:ssZ"
$since = if ($PSBoundParameters.ContainsKey('StartTime')) { $StartTime.ToUniversalTime().ToString($isoFmt) }
         else { (Get-Date).ToUniversalTime().AddDays(-$Days).ToString($isoFmt) }
$until = if ($PSBoundParameters.ContainsKey('EndTime')) { $EndTime.ToUniversalTime().ToString($isoFmt) }
         else { (Get-Date).ToUniversalTime().ToString($isoFmt) }
$upn   = $UserPrincipalName.Replace("'", "''")   # OData-escaped

$collect = if ($LogTypes -eq "all") {
    @("signins", "signins-ni", "signins-sp", "audits", "risky", "risk-detections", "ual")
} else {
    $LogTypes -split "," | ForEach-Object { $_.Trim() }
}

Write-Host ""
Write-Host "  Entra ID Log Collector" -ForegroundColor Cyan
Write-Host "  -----------------------------------------"
Write-Host "  Tenant:     $TenantId"
Write-Host "  Client:     $ClientId"
Write-Host "  Range:      $since -> $until"
if ($UserPrincipalName) { Write-Host "  User:       $UserPrincipalName" }
Write-Host "  Log types:  $($collect -join ', ')"
Write-Host "  Output:     $OutputDir"
Write-Host ""

# -- Auth ----------------------------------------------------------------------
function Get-AppToken {
    param($TenantId, $ClientId, $ClientSecret)
    Write-Host "  [*] Acquiring token..." -NoNewline
    $body = @{
        grant_type    = "client_credentials"
        client_id     = $ClientId
        client_secret = $ClientSecret
        scope         = "https://graph.microsoft.com/.default"
    }
    $r = Invoke-RestMethod `
        -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
        -Method POST -Body $body
    Write-Host " OK" -ForegroundColor Green
    return $r.access_token
}

# -- Pagination helper ---------------------------------------------------------
function Get-AllPages {
    param($Uri, $Token, $Label, [switch]$Eventual)
    $headers = @{ Authorization = "Bearer $Token" }
    if ($Eventual) { $headers["ConsistencyLevel"] = "eventual" }

    $all  = New-Object System.Collections.ArrayList
    $page = 0
    $url  = $Uri

    while ($null -ne $url -and $url -ne "") {
        $page++
        $totalSoFar = $all.Count
        Write-Host "    Page $page ($totalSoFar so far)..." -NoNewline

        try {
            $r = Invoke-RestMethod -Uri $url -Headers $headers -Method GET -ErrorAction Stop

            # Get value array safely
            $val = @()
            if ($null -ne $r -and $r.PSObject.Properties.Match('value').Count -gt 0) {
                $val = @($r.value)
            }

            foreach ($item in $val) {
                [void]$all.Add($item)
            }

            # Get nextLink safely
            $url = $null
            if ($null -ne $r -and $r.PSObject.Properties.Match('@odata.nextLink').Count -gt 0) {
                $url = $r.'@odata.nextLink'
            }

            Write-Host " +$($val.Count)" -ForegroundColor Gray
        }
        catch {
            $msg = $_.Exception.Message
            if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $msg = "$msg | $($_.ErrorDetails.Message)" }
            if ($msg -match "403|Forbidden|AuthorizationFailed") {
                Write-Host " 403 - skipped (no license or missing permission)" -ForegroundColor Yellow
            }
            else {
                Write-Host " ERROR: $msg" -ForegroundColor Red
            }
            return $null
        }
    }

    # The comma keeps an empty list from being unrolled to $null (empty != failed)
    return ,$all
}

function Save-Logs {
    param($Data, $Filename, $Label)
    if ($null -eq $Data) {
        Write-Host "  [-] $Label - skipped" -ForegroundColor Yellow
        return
    }
    $arr     = @($Data)
    $count   = $arr.Count
    $outFile = Join-Path $OutputDir $Filename
    $json = if ($count -eq 0) { "[]" } else { ConvertTo-Json -InputObject $arr -Depth 20 -Compress }
    Set-Content -Path $outFile -Value $json -Encoding UTF8
    Write-Host "  [+] $Label - $count entries -> $Filename" -ForegroundColor Green
}

# -- Collect -------------------------------------------------------------------
$GRAPH      = "https://graph.microsoft.com/v1.0"
$GRAPH_BETA = "https://graph.microsoft.com/beta"

$token = Get-AppToken -TenantId $TenantId -ClientId $ClientId -ClientSecret $ClientSecret
Write-Host ""

# -- Timeline helpers ----------------------------------------------------------
$Timeline = New-Object System.Collections.ArrayList

# Safe nested property read (StrictMode-friendly): Get-Prop $obj 'a.b.c'
function Get-Prop {
    param($Obj, [string]$Path)
    foreach ($seg in $Path.Split(".")) {
        if ($null -eq $Obj) { return $null }
        if ($Obj.PSObject.Properties.Match($seg).Count -eq 0) { return $null }
        $Obj = $Obj.$seg
    }
    return $Obj
}

function Join-Details {
    param([hashtable]$Pairs)
    ($Pairs.GetEnumerator() | Where-Object { $null -ne $_.Value -and "$($_.Value)" -ne "" } |
        Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join "; "
}

function New-Row {
    param($Time, $Source, $Log, $Event, $User, $IP, $App, $Result, $Details, $Id, $File)
    $t = ""
    if ($Time) { try { $t = ([datetime]$Time).ToUniversalTime().ToString($isoFmt) } catch { $t = "$Time" } }
    [pscustomobject]@{
        Time = $t; Source = $Source; Log = $Log; Event = $Event; User = $User; IP = $IP
        App = $App; Result = $Result; Details = $Details; Id = $Id; File = $File
    }
}

# Collects one dataset: fetch -> save raw JSON -> add normalized rows to the timeline
function Invoke-Dataset {
    param($Label, $Url, $Filename, [scriptblock]$ToRow, [switch]$Eventual, $Data = $null, [switch]$HaveData)
    if (-not $HaveData) {
        Write-Host "  [*] $Label" -ForegroundColor Cyan
        $Data = if ($Eventual) { Get-AllPages -Uri $Url -Token $token -Label $Label -Eventual }
                else           { Get-AllPages -Uri $Url -Token $token -Label $Label }
    }
    Save-Logs -Data $Data -Filename $Filename -Label $Label
    if ($null -ne $Data) {
        foreach ($rec in @($Data)) { [void]$Timeline.Add((& $ToRow $rec $Filename)) }
    }
}

# -- Row converters (raw Graph record -> common timeline row) ------------------
$SignInRow = {
    param($r, $f, $log)
    $code = Get-Prop $r 'status.errorCode'
    $res  = if ($null -eq $code -or $code -eq 0) { "Success" } else { "Failure($code): $(Get-Prop $r 'status.failureReason')" }
    $user = Get-Prop $r 'userPrincipalName'
    if (-not $user) { $user = Get-Prop $r 'servicePrincipalName' }
    New-Row -Time (Get-Prop $r 'createdDateTime') -Source "Graph" -Log $log `
        -Event ("Sign-in to " + (Get-Prop $r 'resourceDisplayName')) -User $user `
        -IP (Get-Prop $r 'ipAddress') -App (Get-Prop $r 'appDisplayName') -Result $res `
        -Details (Join-Details @{
            client    = Get-Prop $r 'clientAppUsed'
            location  = ((Get-Prop $r 'location.city'), (Get-Prop $r 'location.countryOrRegion') | Where-Object { $_ }) -join "/"
            os        = Get-Prop $r 'deviceDetail.operatingSystem'
            browser   = Get-Prop $r 'deviceDetail.browser'
            deviceId  = Get-Prop $r 'deviceDetail.deviceId'
            CA        = Get-Prop $r 'conditionalAccessStatus'
            risk      = Get-Prop $r 'riskLevelAggregated'
            tokenType = Get-Prop $r 'incomingTokenType'
            userAgent = Get-Prop $r 'userAgent'
        }) -Id (Get-Prop $r 'id') -File $f
}
$InteractiveRow = { param($r, $f) & $SignInRow $r $f "SignIn-Interactive" }
$NonInteractiveRow = { param($r, $f) & $SignInRow $r $f "SignIn-NonInteractive" }
$ServicePrincipalRow = { param($r, $f) & $SignInRow $r $f "SignIn-ServicePrincipal" }

$AuditRow = {
    param($r, $f)
    $actor = Get-Prop $r 'initiatedBy.user.userPrincipalName'
    if (-not $actor) { $actor = Get-Prop $r 'initiatedBy.app.displayName' }
    $ip = Get-Prop $r 'initiatedBy.user.ipAddress'
    $targets = @(Get-Prop $r 'targetResources') | Where-Object { $_ } | ForEach-Object {
        $n = if ((Get-Prop $_ 'userPrincipalName')) { (Get-Prop $_ 'userPrincipalName') } else { (Get-Prop $_ 'displayName') }
        "$((Get-Prop $_ 'type')):$n"
    }
    $props = @(Get-Prop $r 'targetResources') | Where-Object { $_ } | ForEach-Object { @((Get-Prop $_ 'modifiedProperties')) } |
        Where-Object { $_ } | ForEach-Object { (Get-Prop $_ 'displayName') }
    New-Row -Time (Get-Prop $r 'activityDateTime') -Source "Graph" -Log "DirectoryAudit" -Event (Get-Prop $r 'activityDisplayName') `
        -User $actor -IP $ip -App (Get-Prop $r 'loggedByService') -Result (Get-Prop $r 'result') `
        -Details (Join-Details @{
            category = (Get-Prop $r 'category')
            targets  = ($targets -join ", ")
            modified = (($props | Select-Object -Unique) -join ", ")
            reason   = (Get-Prop $r 'resultReason')
        }) -Id (Get-Prop $r 'id') -File $f
}

$RiskDetectionRow = {
    param($r, $f)
    New-Row -Time (Get-Prop $r 'detectedDateTime') -Source "Graph" -Log "RiskDetection" -Event (Get-Prop $r 'riskEventType') `
        -User (Get-Prop $r 'userPrincipalName') -IP (Get-Prop $r 'ipAddress') -App "" -Result "$((Get-Prop $r 'riskLevel')) / $((Get-Prop $r 'riskState'))" `
        -Details (Join-Details @{
            detail    = (Get-Prop $r 'riskDetail')
            activity  = (Get-Prop $r 'activity')
            source    = (Get-Prop $r 'source')
            location  = ((Get-Prop $r 'location.city'), (Get-Prop $r 'location.countryOrRegion') | Where-Object { $_ }) -join "/"
        }) -Id (Get-Prop $r 'id') -File $f
}

$RiskyUserRow = {
    param($r, $f)
    New-Row -Time (Get-Prop $r 'riskLastUpdatedDateTime') -Source "Graph" -Log "RiskyUser" -Event "Risky user snapshot" `
        -User (Get-Prop $r 'userPrincipalName') -IP "" -App "" -Result "$((Get-Prop $r 'riskLevel')) / $((Get-Prop $r 'riskState'))" `
        -Details (Join-Details @{ detail = (Get-Prop $r 'riskDetail') }) -Id (Get-Prop $r 'id') -File $f
}

$UalRow = {
    param($r, $f)
    $ad = Get-Prop $r 'auditData'
    New-Row -Time (Get-Prop $r 'createdDateTime') -Source "UAL" -Log "UnifiedAuditLog/$((Get-Prop $r 'service'))" -Event (Get-Prop $r 'operation') `
        -User (Get-Prop $r 'userPrincipalName') -IP (Get-Prop $r 'clientIp') -App (Get-Prop $ad 'ClientInfoString') `
        -Result (Get-Prop $ad 'ResultStatus') `
        -Details (Join-Details @{
            recordType = (Get-Prop $r 'auditLogRecordType')
            object     = (Get-Prop $r 'objectId')
            userType   = (Get-Prop $r 'userType')
            workload   = Get-Prop $ad 'Workload'
        }) -Id (Get-Prop $r 'id') -File $f
}

# -- Collect -------------------------------------------------------------------
$tf = "createdDateTime ge $since and createdDateTime le $until"   # sign-in time filter
$userSignIn = if ($UserPrincipalName) { " and userPrincipalName eq '$upn'" } else { "" }

if ($collect -contains "signins") {
    $url = "$GRAPH_BETA/auditLogs/signIns?`$filter=$tf$userSignIn&`$top=999"
    Invoke-Dataset -Label "Interactive sign-ins" -Url $url -Filename "signins_interactive.json" -ToRow $InteractiveRow
}

if ($collect -contains "signins-ni") {
    $type = "signInEventTypes/any(t: t eq 'nonInteractiveUser')"
    $url  = "$GRAPH_BETA/auditLogs/signIns?`$filter=$type and $tf$userSignIn&`$top=999"
    Invoke-Dataset -Label "Non-interactive sign-ins" -Url $url -Filename "signins_noninteractive.json" -ToRow $NonInteractiveRow
}

if ($collect -contains "signins-sp") {
    if ($UserPrincipalName) {
        Write-Host "  [-] Service principal sign-ins - skipped (not user-scoped)" -ForegroundColor Yellow
    } else {
        $type = "signInEventTypes/any(t: t eq 'servicePrincipal')"
        $url  = "$GRAPH_BETA/auditLogs/signIns?`$filter=$type and $tf&`$top=999"
        Invoke-Dataset -Label "Service principal sign-ins" -Url $url -Filename "signins_serviceprincipal.json" -ToRow $ServicePrincipalRow
    }
}

if ($collect -contains "audits") {
    $atf = "activityDateTime ge $since and activityDateTime le $until"
    if ($UserPrincipalName) {
        # User as actor, then user as target (OData cannot OR across these reliably); dedupe by id
        Write-Host "  [*] Directory audits (user as actor)" -ForegroundColor Cyan
        $d1 = Get-AllPages -Uri "$GRAPH/auditLogs/directoryAudits?`$filter=$atf and initiatedBy/user/userPrincipalName eq '$upn'&`$top=999" -Token $token -Label "audits-actor"
        Write-Host "  [*] Directory audits (user as target)" -ForegroundColor Cyan
        $d2 = Get-AllPages -Uri "$GRAPH/auditLogs/directoryAudits?`$filter=$atf and targetResources/any(t: t/userPrincipalName eq '$upn')&`$top=999" -Token $token -Label "audits-target"
        $merged = $null
        if ($null -ne $d1 -or $null -ne $d2) {
            $seen = @{}; $merged = New-Object System.Collections.ArrayList
            foreach ($x in @($d1) + @($d2)) { if ($x -and -not $seen.ContainsKey($x.id)) { $seen[$x.id] = 1; [void]$merged.Add($x) } }
        }
        Invoke-Dataset -Label "Directory audit logs" -Filename "audit_logs.json" -ToRow $AuditRow -Data $merged -HaveData
    } else {
        $url = "$GRAPH/auditLogs/directoryAudits?`$filter=$atf&`$top=999"
        Invoke-Dataset -Label "Directory audit logs" -Url $url -Filename "audit_logs.json" -ToRow $AuditRow
    }
}

if ($collect -contains "risky") {
    $f   = if ($UserPrincipalName) { "&`$filter=userPrincipalName eq '$upn'" } else { "" }
    $url = "$GRAPH/identityProtection/riskyUsers?`$top=200$f"
    Invoke-Dataset -Label "Risky users (snapshot)" -Url $url -Filename "risky_users.json" -ToRow $RiskyUserRow -Eventual
}

if ($collect -contains "risk-detections") {
    $f   = if ($UserPrincipalName) { " and userPrincipalName eq '$upn'" } else { "" }
    $url = "$GRAPH/identityProtection/riskDetections?`$filter=detectedDateTime ge $since and detectedDateTime le $until$f&`$top=200"
    Invoke-Dataset -Label "Risk detections" -Url $url -Filename "risk_detections.json" -ToRow $RiskDetectionRow
}

# Unified Audit Log (Purview) via Graph audit log query API (beta, async)
if ($collect -contains "ual") {
    Write-Host "  [*] Unified Audit Log" -ForegroundColor Cyan
    $headers = @{ Authorization = "Bearer $token" }
    $data    = $null
    try {
        $q = @{
            "@odata.type"       = "#microsoft.graph.security.auditLogQuery"
            displayName         = "Get-EntraLogs $timestamp"
            filterStartDateTime = $since
            filterEndDateTime   = $until
        }
        if ($UserPrincipalName) { $q.userPrincipalNameFilters = @($UserPrincipalName) }
        if ($UalOperations)     { $q.operationFilters         = @($UalOperations -split "," | ForEach-Object { $_.Trim() }) }

        $created = Invoke-RestMethod -Uri "$GRAPH_BETA/security/auditLog/queries" -Headers $headers `
            -Method POST -ContentType "application/json" -Body ($q | ConvertTo-Json -Depth 5)
        $qid = $created.id
        Write-Host "    Query $qid submitted, waiting for completion..." -ForegroundColor Gray

        $deadline = (Get-Date).AddMinutes($UalTimeoutMinutes)
        $status   = $created.status
        while ($status -notin @("succeeded", "failed", "cancelled")) {
            if ((Get-Date) -gt $deadline) { throw "Timed out after $UalTimeoutMinutes min (query $qid still $status)" }
            Start-Sleep -Seconds 20
            # App tokens last ~60 min; refresh so long searches don't fail
            $token   = Get-AppToken -TenantId $TenantId -ClientId $ClientId -ClientSecret $ClientSecret
            $headers = @{ Authorization = "Bearer $token" }
            $status  = (Invoke-RestMethod -Uri "$GRAPH_BETA/security/auditLog/queries/$qid" -Headers $headers -Method GET).status
            Write-Host "    Status: $status" -ForegroundColor Gray
        }
        if ($status -ne "succeeded") { throw "Query ended with status '$status'" }

        $data = Get-AllPages -Uri "$GRAPH_BETA/security/auditLog/queries/$qid/records?`$top=1000" -Token $token -Label "ual"
    }
    catch {
        $detail = if ($_.ErrorDetails -and $_.ErrorDetails.Message) { " | $($_.ErrorDetails.Message)" } else { "" }
        if ($detail -match "AuditingDisabledTenant") {
            Write-Host "    ERROR: Auditing is disabled in this tenant, so there is no Unified Audit Log to search." -ForegroundColor Red
            Write-Host "    Enable it in Purview > Audit, or: Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled `$true" -ForegroundColor Yellow
            Write-Host "    It can take up to ~60 min to activate and only records events from then on." -ForegroundColor Yellow
        } else {
            Write-Host "    ERROR: $($_.Exception.Message)$detail" -ForegroundColor Red
        }
        Write-Host "    Request body was: $($q | ConvertTo-Json -Compress -Depth 5)" -ForegroundColor DarkGray
    }
    Invoke-Dataset -Label "Unified Audit Log" -Filename "unified_audit_log.json" -ToRow $UalRow -Data $data -HaveData
}

# -- Timeline ------------------------------------------------------------------
if ($Timeline.Count -gt 0) {
    $tlFile = Join-Path $OutputDir "timeline.csv"
    $sorted = $Timeline | Sort-Object Time
    if ($PSVersionTable.PSVersion.Major -ge 6) { $sorted | Export-Csv -Path $tlFile -Encoding UTF8 }
    else { $sorted | Export-Csv -Path $tlFile -NoTypeInformation -Encoding UTF8 }
    Write-Host ""
    Write-Host "  [+] Timeline - $($Timeline.Count) events from all sources -> timeline.csv" -ForegroundColor Green
}

# -- Summary -------------------------------------------------------------------
Write-Host ""
Write-Host "  -----------------------------------------"
Write-Host "  Done. Files written to: $OutputDir" -ForegroundColor Cyan

$files = Get-ChildItem -Path $OutputDir -Include "*.json","*.csv" -Recurse
foreach ($f in $files) {
    $size = [math]::Round($f.Length / 1KB, 1)
    Write-Host "    $($f.Name)  ($size KB)" -ForegroundColor Gray
}
Write-Host ""
