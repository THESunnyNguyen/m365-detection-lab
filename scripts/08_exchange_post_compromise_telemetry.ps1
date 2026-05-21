<#
.SYNOPSIS
    Generates Exchange/OfficeActivity post-compromise telemetry in a synthetic lab tenant.

.DESCRIPTION
    Creates and optionally removes inbox rules, forwarding settings, and mailbox permissions.
    These actions are benign but map to real BEC/post-compromise investigation workflows.

.EXAMPLES
    .\08_exchange_post_compromise_telemetry.ps1 -TenantDomain "contoso-lab.onmicrosoft.com" -CsvPath "..\data\synthetic_users.csv" -Mode InboxRules
    .\08_exchange_post_compromise_telemetry.ps1 -TenantDomain "contoso-lab.onmicrosoft.com" -CsvPath "..\data\synthetic_users.csv" -Mode Cleanup
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$TenantDomain,
    [string]$CsvPath = "..\data\synthetic_users.csv",
    [ValidateSet("InboxRules","Forwarding","MailboxPermissions","All","Cleanup")]
    [string]$Mode = "All",
    [int]$TargetCount = 5,
    [switch]$WhatIfOnly
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

function Connect-Exo {
    if (-not (Get-Module ExchangeOnlineManagement -ListAvailable)) {
        throw "ExchangeOnlineManagement module not found. Install-Module ExchangeOnlineManagement -Scope CurrentUser"
    }
    Import-Module ExchangeOnlineManagement -ErrorAction Stop
    Connect-ExchangeOnline -ShowBanner:$false
}

function Get-LabUsers {
    if (-not (Test-Path $CsvPath)) { throw "CSV not found: $CsvPath" }
    $raw = (Get-Content $CsvPath -Raw).Replace("{TENANT_DOMAIN}", $TenantDomain)
    $tmp = Join-Path $env:TEMP "exo_lab_users.csv"
    $raw | Out-File $tmp -Encoding UTF8
    return @(Import-Csv $tmp | Select-Object -First ($TargetCount + 3))
}

function Invoke-Action { param([scriptblock]$Action, [string]$Message) Write-Host $Message -ForegroundColor Cyan; if (-not $WhatIfOnly) { & $Action } }

function Invoke-InboxRules {
    $users = Get-LabUsers | Select-Object -First $TargetCount
    foreach ($u in $users) {
        $ruleName = "Lab Suspicious Redirect $(Get-Random -Minimum 1000 -Maximum 9999)"
        $target = "bailey.bell@$TenantDomain"
        Invoke-Action { New-InboxRule -Mailbox $u.UserPrincipalName -Name $ruleName -SubjectContainsWords "invoice","payment","wire" -RedirectTo $target -StopProcessingRules $true -ErrorAction SilentlyContinue } "Creating redirect inbox rule for $($u.UserPrincipalName) -> $target"
        Start-Sleep -Milliseconds 800
    }
}

function Invoke-Forwarding {
    $users = Get-LabUsers | Select-Object -Skip 1 -First $TargetCount
    foreach ($u in $users) {
        $target = "bailey.bell@$TenantDomain"
        Invoke-Action { Set-Mailbox -Identity $u.UserPrincipalName -ForwardingSmtpAddress $target -DeliverToMailboxAndForward $true } "Setting mailbox forwarding for $($u.UserPrincipalName) -> $target"
        Start-Sleep -Milliseconds 800
    }
}

function Invoke-MailboxPermissions {
    $users = Get-LabUsers
    $delegate = $users[-1].UserPrincipalName
    foreach ($u in ($users | Select-Object -First $TargetCount)) {
        if ($u.UserPrincipalName -ne $delegate) {
            Invoke-Action { Add-MailboxPermission -Identity $u.UserPrincipalName -User $delegate -AccessRights FullAccess -InheritanceType All -AutoMapping:$false -ErrorAction SilentlyContinue } "Adding FullAccess mailbox permission: $delegate -> $($u.UserPrincipalName)"
            Start-Sleep -Milliseconds 800
        }
    }
}

function Invoke-Cleanup {
    $users = Get-LabUsers
    foreach ($u in $users) {
        $rules = Get-InboxRule -Mailbox $u.UserPrincipalName -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "Lab Suspicious Redirect*" }
        foreach ($r in $rules) { Invoke-Action { Remove-InboxRule -Mailbox $u.UserPrincipalName -Identity $r.Identity -Confirm:$false } "Removing rule $($r.Name) from $($u.UserPrincipalName)" }
        Invoke-Action { Set-Mailbox -Identity $u.UserPrincipalName -ForwardingSmtpAddress $null -DeliverToMailboxAndForward $false -ErrorAction SilentlyContinue } "Clearing forwarding for $($u.UserPrincipalName)"
    }
}

Connect-Exo
switch ($Mode) {
    "InboxRules" { Invoke-InboxRules }
    "Forwarding" { Invoke-Forwarding }
    "MailboxPermissions" { Invoke-MailboxPermissions }
    "All" { Invoke-InboxRules; Invoke-Forwarding; Invoke-MailboxPermissions }
    "Cleanup" { Invoke-Cleanup }
}
Write-Host "Done. Check OfficeActivity and Exchange admin audit logs after ingestion delay." -ForegroundColor Green
