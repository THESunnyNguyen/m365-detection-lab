<#
.SYNOPSIS
    Bootstraps a Microsoft Sentinel workspace with data connectors and starter analytics rules.

.DESCRIPTION
    Creates (or uses existing):
      - Resource Group
      - Log Analytics Workspace
      - Sentinel onboarded onto that workspace
      - Data connectors: Entra ID, Defender XDR, Office 365, Defender for Cloud Apps
      - Starter analytics rules covering MITRE ATT&CK tactics from the JD

.NOTES
    Prereqs:
      Install-Module Az -Scope CurrentUser
      Connect-AzAccount

    Cost note: Sentinel ingestion is billed via Azure consumption. The free tier
    gives 5 GB/day for the first 31 days, then $2-$5/GB depending on commitment.
    For a 75-user lab generating intermittent activity, expect under $1/day.

    Cost guardrails this script applies:
      - Daily cap of 1 GB on the workspace
      - 30-day retention (the minimum)

.PARAMETER SubscriptionId
    Azure subscription ID to deploy into.

.PARAMETER ResourceGroupName
    RG name to create or reuse.

.PARAMETER Location
    Azure region (must match between RG, workspace, and Sentinel). 'eastus' is safe.

.PARAMETER WorkspaceName
    Log Analytics workspace name. Must be globally unique.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$SubscriptionId,
    [string]$ResourceGroupName = "rg-secops-lab",
    [string]$Location = "eastus",
    [Parameter(Mandatory=$true)][string]$WorkspaceName,
    [int]$DailyCapGB = 1,
    [int]$RetentionDays = 30
)

$ErrorActionPreference = "Stop"

# Connect
$ctx = Get-AzContext
if (-not $ctx) { Connect-AzAccount }
Set-AzContext -SubscriptionId $SubscriptionId | Out-Null

# Resource group
Write-Host "Ensuring resource group $ResourceGroupName in $Location..." -ForegroundColor Cyan
if (-not (Get-AzResourceGroup -Name $ResourceGroupName -ErrorAction SilentlyContinue)) {
    New-AzResourceGroup -Name $ResourceGroupName -Location $Location | Out-Null
}

# Log Analytics workspace
Write-Host "Ensuring workspace $WorkspaceName..." -ForegroundColor Cyan
$ws = Get-AzOperationalInsightsWorkspace -ResourceGroupName $ResourceGroupName -Name $WorkspaceName -ErrorAction SilentlyContinue
if (-not $ws) {
    $ws = New-AzOperationalInsightsWorkspace `
        -ResourceGroupName $ResourceGroupName `
        -Name $WorkspaceName `
        -Location $Location `
        -Sku "PerGB2018" `
        -RetentionInDays $RetentionDays
    Write-Host "  Created workspace." -ForegroundColor Green
}

# Apply daily cap
Write-Host "Applying daily cap of $DailyCapGB GB..." -ForegroundColor Cyan
Set-AzOperationalInsightsWorkspace -ResourceGroupName $ResourceGroupName -Name $WorkspaceName -DailyQuotaGb $DailyCapGB | Out-Null

# Onboard Sentinel onto the workspace
Write-Host "Onboarding Sentinel..." -ForegroundColor Cyan
$solutionName = "SecurityInsights($WorkspaceName)"
$existingSolution = Get-AzResource -ResourceGroupName $ResourceGroupName -ResourceType "Microsoft.OperationsManagement/solutions" -Name $solutionName -ErrorAction SilentlyContinue
if (-not $existingSolution) {
    $properties = @{
        workspaceResourceId = $ws.ResourceId
    }
    $plan = @{
        name = $solutionName
        publisher = "Microsoft"
        product = "OMSGallery/SecurityInsights"
        promotionCode = ""
    }
    New-AzResource `
        -ResourceGroupName $ResourceGroupName `
        -Location $Location `
        -ResourceType "Microsoft.OperationsManagement/solutions" `
        -ResourceName $solutionName `
        -Properties $properties `
        -Plan $plan `
        -Force | Out-Null
    Write-Host "  Sentinel onboarded." -ForegroundColor Green
} else {
    Write-Host "  Sentinel already onboarded." -ForegroundColor DarkGray
}

# Wait briefly
Start-Sleep -Seconds 15

# Get an Azure Mgmt access token for Sentinel REST calls (no Az.SecurityInsights cmdlet for all connectors yet)
$token = (Get-AzAccessToken -ResourceUrl "https://management.azure.com/").Token
$headers = @{ Authorization = "Bearer $token"; 'Content-Type' = 'application/json' }
$baseUri = "https://management.azure.com/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroupName/providers/Microsoft.OperationalInsights/workspaces/$WorkspaceName/providers/Microsoft.SecurityInsights"

# Data connectors require tenant tying - most are configured by adding the data connector ARM resource.
# For E5 trial, the simplest reliable path is to enable them from the portal:
Write-Host @"

=== Data connector setup (manual step) ===
After this script completes, go to:
  https://portal.azure.com -> Microsoft Sentinel -> $WorkspaceName -> Data connectors

Enable these (all are free for the E5 trial):
  - Microsoft Entra ID (sign-in + audit logs)         <-- REQUIRED FIRST
  - Microsoft Defender XDR (unified Defender alerts)
  - Microsoft 365 (Exchange, SharePoint, Teams audit)
  - Microsoft Defender for Cloud Apps
  - Microsoft Defender for Endpoint
  - Microsoft Defender for Identity
  - Microsoft Defender for Office 365

For each: click 'Open connector page' -> 'Connect'.

Allow 15-30 minutes for first data to arrive in the workspace.

"@ -ForegroundColor Yellow

# --- Starter analytics rules -----------------------------------------------
Write-Host "Deploying starter analytics rules..." -ForegroundColor Cyan

$rules = @(
    @{
        Name = "Password-spray-pattern"
        DisplayName = "Password spray pattern: many failures, few successes"
        Description = "Detects classic password spray: same source attempting many usernames with few successes."
        Severity = "Medium"
        Tactics = @("CredentialAccess")
        Techniques = @("T1110.003")
        Query = @"
SigninLogs
| where TimeGenerated > ago(1h)
| where ResultType in ("50126", "50053", "50055")  // bad password, locked, expired
| summarize FailedAttempts = count(), DistinctUsers = dcount(UserPrincipalName), Users = make_set(UserPrincipalName, 10) by IPAddress, bin(TimeGenerated, 30m)
| where DistinctUsers >= 10 and FailedAttempts >= 15
"@
        QueryFrequency = "PT1H"
        QueryPeriod = "PT1H"
        TriggerOperator = "GreaterThan"
        TriggerThreshold = 0
    },
    @{
        Name = "Impossible-travel"
        DisplayName = "Impossible travel between sign-ins"
        Description = "User sign-ins from geographically distant locations within a window too short for legitimate travel."
        Severity = "High"
        Tactics = @("InitialAccess")
        Techniques = @("T1078.004")
        Query = @"
let lookback = 1h;
let travel_threshold_minutes = 60;
SigninLogs
| where TimeGenerated > ago(lookback) and ResultType == 0
| extend Country = tostring(LocationDetails.countryOrRegion), City = tostring(LocationDetails.city)
| where isnotempty(Country)
| project TimeGenerated, UserPrincipalName, IPAddress, Country, City
| sort by UserPrincipalName asc, TimeGenerated asc
| serialize
| extend PrevTime = prev(TimeGenerated), PrevUser = prev(UserPrincipalName), PrevCountry = prev(Country), PrevCity = prev(City)
| where UserPrincipalName == PrevUser and Country != PrevCountry
| extend MinutesBetween = (TimeGenerated - PrevTime) / 1m
| where MinutesBetween < travel_threshold_minutes
| project TimeGenerated, UserPrincipalName, FromCountry=PrevCountry, ToCountry=Country, MinutesBetween, IPAddress
"@
        QueryFrequency = "PT15M"
        QueryPeriod = "PT1H"
        TriggerOperator = "GreaterThan"
        TriggerThreshold = 0
    },
    @{
        Name = "After-hours-leadership-signin"
        DisplayName = "Leadership sign-in outside business hours"
        Description = "Sign-ins by leadership/HVT accounts outside 06:00-20:00 local time."
        Severity = "Medium"
        Tactics = @("InitialAccess")
        Techniques = @("T1078")
        Query = @"
let hvt_titles = dynamic(["Chief Executive Officer","Chief Financial Officer","Chief Information Officer","Controller","IT Director","General Counsel"]);
SigninLogs
| where TimeGenerated > ago(1h) and ResultType == 0
| extend Hour = hourofday(TimeGenerated)
| where Hour < 6 or Hour > 20
| join kind=inner (
    // You'll need to enrich with user attributes - Sentinel can pull from Entra ID
    IdentityInfo
    | where JobTitle in (hvt_titles)
    | project AccountUPN
) on `$left.UserPrincipalName == `$right.AccountUPN
| project TimeGenerated, UserPrincipalName, Hour, IPAddress, AppDisplayName
"@
        QueryFrequency = "PT30M"
        QueryPeriod = "PT1H"
        TriggerOperator = "GreaterThan"
        TriggerThreshold = 0
    },
    @{
        Name = "OAuth-illicit-consent"
        DisplayName = "User consented to third-party OAuth app"
        Description = "Possible illicit consent grant - user authorized an OAuth application."
        Severity = "Medium"
        Tactics = @("InitialAccess","CredentialAccess")
        Techniques = @("T1528")
        Query = @"
AuditLogs
| where TimeGenerated > ago(1h)
| where OperationName == "Consent to application"
| extend AppName = tostring(parse_json(tostring(TargetResources[0].modifiedProperties))[0].newValue)
| project TimeGenerated, InitiatedBy = tostring(InitiatedBy.user.userPrincipalName), AppName, Result
"@
        QueryFrequency = "PT15M"
        QueryPeriod = "PT1H"
        TriggerOperator = "GreaterThan"
        TriggerThreshold = 0
    },
    @{
        Name = "Inbox-rule-redirect-external"
        DisplayName = "Inbox rule created to forward/redirect externally"
        Description = "Classic post-compromise behavior: attacker creates a forwarding rule to exfil mail."
        Severity = "High"
        Tactics = @("Collection","Exfiltration")
        Techniques = @("T1114.003")
        Query = @"
OfficeActivity
| where TimeGenerated > ago(1h)
| where Operation in ("New-InboxRule","Set-InboxRule")
| extend Params = parse_json(Parameters)
| mv-expand p = Params
| extend pname = tostring(p.Name), pval = tostring(p.Value)
| where pname in ("ForwardTo","RedirectTo","ForwardAsAttachmentTo")
| project TimeGenerated, UserId, ClientIP, Operation, ForwardTarget = pval
"@
        QueryFrequency = "PT15M"
        QueryPeriod = "PT1H"
        TriggerOperator = "GreaterThan"
        TriggerThreshold = 0
    }
)

foreach ($rule in $rules) {
    $ruleId = [Guid]::NewGuid().ToString()
    $body = @{
        kind = "Scheduled"
        properties = @{
            displayName = $rule.DisplayName
            description = $rule.Description
            severity = $rule.Severity
            enabled = $true
            query = $rule.Query
            queryFrequency = $rule.QueryFrequency
            queryPeriod = $rule.QueryPeriod
            triggerOperator = $rule.TriggerOperator
            triggerThreshold = $rule.TriggerThreshold
            tactics = $rule.Tactics
            techniques = $rule.Techniques
            suppressionDuration = "PT1H"
            suppressionEnabled = $false
            incidentConfiguration = @{
                createIncident = $true
                groupingConfiguration = @{
                    enabled = $true
                    reopenClosedIncident = $false
                    lookbackDuration = "PT5H"
                    matchingMethod = "AllEntities"
                }
            }
        }
    } | ConvertTo-Json -Depth 20

    $uri = "$baseUri/alertRules/$ruleId" + "?api-version=2023-12-01-preview"
    try {
        Invoke-RestMethod -Method PUT -Uri $uri -Headers $headers -Body $body | Out-Null
        Write-Host "  [CREATE] $($rule.DisplayName)" -ForegroundColor Green
    } catch {
        Write-Warning "  [FAIL] $($rule.DisplayName): $($_.Exception.Message)"
    }
}

Write-Host "`n=== Sentinel bootstrap complete ===" -ForegroundColor Green
Write-Host "Workspace:    $WorkspaceName" -ForegroundColor White
Write-Host "Resource Grp: $ResourceGroupName" -ForegroundColor White
Write-Host "Region:       $Location" -ForegroundColor White
Write-Host "Daily cap:    $DailyCapGB GB (~`$$([Math]::Round($DailyCapGB * 5, 2))/day max)" -ForegroundColor White
Write-Host "`nNext: enable data connectors in the portal (link above), then run hunting queries from kql/." -ForegroundColor Yellow

