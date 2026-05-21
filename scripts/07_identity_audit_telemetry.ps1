<#
.SYNOPSIS
    Generates reversible Entra ID audit telemetry for an M365 security lab.

.DESCRIPTION
    Creates realistic AuditLogs events through benign identity administration actions:
    group membership changes, user attribute changes, and optional app registration/service principal activity.

    Intended for synthetic lab tenants only.

.EXAMPLES
    .\07_identity_audit_telemetry.ps1 -TenantDomain "contoso-lab.onmicrosoft.com" -CsvPath "..\data\synthetic_users.csv" -Mode GroupChanges
    .\07_identity_audit_telemetry.ps1 -TenantDomain "contoso-lab.onmicrosoft.com" -CsvPath "..\data\synthetic_users.csv" -Mode UserLifecycle
    .\07_identity_audit_telemetry.ps1 -TenantDomain "contoso-lab.onmicrosoft.com" -Mode Cleanup
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$TenantDomain,
    [string]$CsvPath = "..\data\synthetic_users.csv",
    [ValidateSet("GroupChanges","UserLifecycle","AppActivity","All","Cleanup")]
    [string]$Mode = "All",
    [int]$MaxUsers = 12,
    [switch]$WhatIfOnly
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

function Ensure-Graph {
    $scopes = @(
        "User.ReadWrite.All",
        "Group.ReadWrite.All",
        "Application.ReadWrite.All",
        "Directory.ReadWrite.All",
        "AuditLog.Read.All"
    )
    if (-not (Get-Module Microsoft.Graph -ListAvailable)) {
        throw "Microsoft.Graph module not found. Install-Module Microsoft.Graph -Scope CurrentUser"
    }
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
    Import-Module Microsoft.Graph.Users -ErrorAction Stop
    Import-Module Microsoft.Graph.Groups -ErrorAction Stop
    Import-Module Microsoft.Graph.Applications -ErrorAction Stop
    Connect-MgGraph -Scopes $scopes -NoWelcome
}

function Get-LabUsers {
    if (-not (Test-Path $CsvPath)) { throw "CSV not found: $CsvPath" }
    $raw = (Get-Content $CsvPath -Raw).Replace("{TENANT_DOMAIN}", $TenantDomain)
    $tmp = Join-Path $env:TEMP "identity_audit_users.csv"
    $raw | Out-File $tmp -Encoding UTF8
    return @(Import-Csv $tmp | Select-Object -First $MaxUsers)
}

function Invoke-IfNotWhatIf {
    param([scriptblock]$Action, [string]$Message)
    Write-Host $Message -ForegroundColor Cyan
    if (-not $WhatIfOnly) { & $Action }
}

function Invoke-GroupChanges {
    $users = Get-LabUsers
    $groupName = "Lab-Audit-Privileged-Review"
    $group = Get-MgGroup -Filter "displayName eq '$groupName'" -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $group) {
        Invoke-IfNotWhatIf { $script:group = New-MgGroup -DisplayName $groupName -MailEnabled:$false -MailNickname "lab-audit-priv-review" -SecurityEnabled:$true } "Creating security group: $groupName"
        if (-not $script:group) { $group = Get-MgGroup -Filter "displayName eq '$groupName'" | Select-Object -First 1 } else { $group = $script:group }
    }

    foreach ($u in $users) {
        $mgUser = Get-MgUser -Filter "userPrincipalName eq '$($u.UserPrincipalName)'" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($mgUser) {
            Invoke-IfNotWhatIf { New-MgGroupMember -GroupId $group.Id -DirectoryObjectId $mgUser.Id -ErrorAction SilentlyContinue } "Adding $($u.UserPrincipalName) to $groupName"
            Start-Sleep -Milliseconds 600
            if ((Get-Random -Minimum 1 -Maximum 5) -eq 2) {
                Invoke-IfNotWhatIf { Remove-MgGroupMemberByRef -GroupId $group.Id -DirectoryObjectId $mgUser.Id -ErrorAction SilentlyContinue } "Removing $($u.UserPrincipalName) from $groupName"
            }
        }
    }
}

function Invoke-UserLifecycle {
    $users = Get-LabUsers
    foreach ($u in $users) {
        $mgUser = Get-MgUser -Filter "userPrincipalName eq '$($u.UserPrincipalName)'" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($mgUser) {
            $tag = "LabAudit-$((Get-Date).ToString('yyyyMMdd-HHmmss'))"
            Invoke-IfNotWhatIf { Update-MgUser -UserId $mgUser.Id -CompanyName "Sunny IT Solutions" -EmployeeType $tag } "Updating user attributes for $($u.UserPrincipalName)"
            Start-Sleep -Milliseconds 500
        }
    }
}

function Invoke-AppActivity {
    $name = "Lab-Suspicious-OAuth-App-$(Get-Date -Format yyyyMMddHHmmss)"
    Invoke-IfNotWhatIf {
        $app = New-MgApplication -DisplayName $name -SignInAudience "AzureADMyOrg"
        New-MgServicePrincipal -AppId $app.AppId | Out-Null
    } "Creating temporary app registration and service principal: $name"
}

function Invoke-Cleanup {
    $groups = Get-MgGroup -Filter "startswith(displayName,'Lab-Audit-')" -All
    foreach ($g in $groups) { Invoke-IfNotWhatIf { Remove-MgGroup -GroupId $g.Id } "Deleting group $($g.DisplayName)" }
    $apps = Get-MgApplication -Filter "startswith(displayName,'Lab-Suspicious-OAuth-App')" -All
    foreach ($a in $apps) { Invoke-IfNotWhatIf { Remove-MgApplication -ApplicationId $a.Id } "Deleting app $($a.DisplayName)" }
}

Ensure-Graph
switch ($Mode) {
    "GroupChanges" { Invoke-GroupChanges }
    "UserLifecycle" { Invoke-UserLifecycle }
    "AppActivity" { Invoke-AppActivity }
    "All" { Invoke-GroupChanges; Invoke-UserLifecycle; Invoke-AppActivity }
    "Cleanup" { Invoke-Cleanup }
}
Write-Host "Done. Check AuditLogs after ingestion delay." -ForegroundColor Green
