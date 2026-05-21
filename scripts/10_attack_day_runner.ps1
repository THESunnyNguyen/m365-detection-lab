<#
.SYNOPSIS
    Orchestrates repeatable M365 lab incident days by calling the existing and expansion scripts.

.DESCRIPTION
    This wrapper keeps attack days consistent: identity-first, then email/collab, then optional endpoint.
    It expects to be placed in the same scripts folder as scripts 02/03/05 and the expansion scripts.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$TenantDomain,
    [Parameter(Mandatory=$true)][string]$UserPassword,
    [string]$CsvPath = "..\data\synthetic_users.csv",
    [ValidateSet("IdentityCompromise","MailCompromise","DataExfil","FullKillChain")]
    [string]$Scenario = "FullKillChain"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

function Run-Step { param([string]$Name, [scriptblock]$Block) Write-Host "`n=== $Name ===" -ForegroundColor Magenta; & $Block }

switch ($Scenario) {
    "IdentityCompromise" {
        Run-Step "Failed sign-ins / spray" { .\02_signin_simulation_v2.ps1 -TenantDomain $TenantDomain -UserPassword $UserPassword -CsvPath $CsvPath -Scenario FailedSignIns -Iterations 1 }
        Run-Step "Audit log group/app changes" { .\07_identity_audit_telemetry.ps1 -TenantDomain $TenantDomain -CsvPath $CsvPath -Mode All }
    }
    "MailCompromise" {
        Run-Step "Baseline sign-ins" { .\02_signin_simulation_v2.ps1 -TenantDomain $TenantDomain -UserPassword $UserPassword -CsvPath $CsvPath -Scenario Baseline -Iterations 1 }
        Run-Step "Suspicious mail" { .\03_mail_simulation_v2_fixed.ps1 -TenantDomain $TenantDomain -UserPassword $UserPassword -CsvPath $CsvPath -Mode SuspiciousMail -MessageCount 20 }
        Run-Step "Inbox rules and forwarding" { .\08_exchange_post_compromise_telemetry.ps1 -TenantDomain $TenantDomain -CsvPath $CsvPath -Mode All }
    }
    "DataExfil" {
        Run-Step "SPO/Teams suspicious activity" { .\05_spo_teams_activity.ps1 -TenantDomain $TenantDomain -CsvPath $CsvPath -Mode Suspicious }
        Run-Step "OneDrive upload/share/download burst" { .\09_spo_exfil_telemetry.ps1 -TenantDomain $TenantDomain -CsvPath $CsvPath -Mode All }
    }
    "FullKillChain" {
        Run-Step "Identity spray" { .\02_signin_simulation_v2.ps1 -TenantDomain $TenantDomain -UserPassword $UserPassword -CsvPath $CsvPath -Scenario FailedSignIns -Iterations 1 }
        Run-Step "Suspicious mail" { .\03_mail_simulation_v2_fixed.ps1 -TenantDomain $TenantDomain -UserPassword $UserPassword -CsvPath $CsvPath -Mode SuspiciousMail -MessageCount 20 }
        Run-Step "Post-compromise mail actions" { .\08_exchange_post_compromise_telemetry.ps1 -TenantDomain $TenantDomain -CsvPath $CsvPath -Mode All }
        Run-Step "Identity audit changes" { .\07_identity_audit_telemetry.ps1 -TenantDomain $TenantDomain -CsvPath $CsvPath -Mode All }
        Run-Step "Data exfil" { .\09_spo_exfil_telemetry.ps1 -TenantDomain $TenantDomain -CsvPath $CsvPath -Mode All }
    }
}

Write-Host "`nAttack day complete. Wait for ingestion, then work the incident from Sentinel and Defender XDR." -ForegroundColor Green
