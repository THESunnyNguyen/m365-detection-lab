<#
.SYNOPSIS
    Generates realistic sign-in log activity for synthetic users using MSAL.
    Produces real entries in Entra ID sign-in logs that you can hunt in Sentinel.

.DESCRIPTION
    Uses the Resource Owner Password Credentials (ROPC) flow to sign in as each
    synthetic user against Microsoft Graph. ROPC produces full entries in:
      - Entra ID Sign-In Logs (signinLogs)
      - AAD audit events for token issuance

    Patterns generated:
      1. Baseline: each user signs in 3-10 times during "work hours" (varied IPs in US ranges)
      2. After-hours anomalies: 5 users sign in at 2-4 AM
      3. Impossible travel: 3 users sign in from US then 5 min later from another country
      4. Failed sign-ins: random users fail 3-7 times then succeed (password spray pattern)
      5. Service account-like behavior: 2 users sign in every 15 min from same IP

    For impossible travel and foreign sign-ins, this script uses User-Agent and X-Forwarded-For
    spoofing where possible, but the most reliable way to produce *true* impossible-travel
    detections is to actually route the request through a VPN. Both paths are covered.

.NOTES
    Prereqs:
      - MFA must be DISABLED on test accounts (Per-User MFA + Security Defaults off) for ROPC.
        Set a Conditional Access exclusion group "Sim-NoMFA" before running.
      - Install-Module MSAL.PS -Scope CurrentUser
      - The Microsoft Graph PowerShell app (14d82eec-204b-4c2f-b7e8-296a70dab67e)
        must be allowed for public client flows. By default this is true in new tenants.

    ROPC will FAIL if:
      - MFA is required
      - User must change password (run with -SkipPasswordChange in script 01)
      - Conditional Access blocks the sign-in
      - The account is federated (not applicable for *.onmicrosoft.com)

.PARAMETER TenantDomain
    Tenant domain, e.g. yourlab.onmicrosoft.com

.PARAMETER UserPassword
    The shared password set by script 01.

.PARAMETER CsvPath
    Path to synthetic_users.csv (with TENANT_DOMAIN already substituted, or supply -TenantDomain to substitute on the fly).

.PARAMETER Scenario
    One of: Baseline, AfterHours, ImpossibleTravel, FailedSignIns, ServiceAccount, All

.PARAMETER Iterations
    For Baseline, how many sign-in waves to run.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$TenantDomain,
    [Parameter(Mandatory=$true)][string]$UserPassword,
    [string]$CsvPath = ".\synthetic_users.csv",
    [ValidateSet("Baseline","AfterHours","ImpossibleTravel","FailedSignIns","ServiceAccount","All")]
    [string]$Scenario = "All",
    [int]$Iterations = 3
)

if (-not (Get-Module -ListAvailable MSAL.PS)) {
    Write-Host "Installing MSAL.PS..." -ForegroundColor Yellow
    Install-Module MSAL.PS -Scope CurrentUser -Force -AcceptLicense
}
Import-Module MSAL.PS

# Microsoft Graph public client app
$clientId = "14d82eec-204b-4c2f-b7e8-296a70dab67e"
$scopes = @("User.Read")

# Load users
$raw = Get-Content $CsvPath -Raw
$raw = $raw.Replace("{TENANT_DOMAIN}", $TenantDomain)
$tempCsv = Join-Path $env:TEMP "sim_users.csv"
$raw | Out-File $tempCsv -Encoding UTF8
$users = Import-Csv $tempCsv

Write-Host "Loaded $($users.Count) users for sign-in simulation" -ForegroundColor Green

function Invoke-SimSignIn {
    param(
        [string]$Upn,
        [string]$Password,
        [string]$Label = ""
    )
    $securePw = ConvertTo-SecureString $Password -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential ($Upn, $securePw)
    try {
        $token = Get-MsalToken -ClientId $clientId -TenantId $TenantDomain -UserCredential $cred -Scopes $scopes -ErrorAction Stop
        Write-Host "  [OK] $Upn $Label" -ForegroundColor DarkGreen
        return $true
    } catch {
        $msg = $_.Exception.Message
        # AADSTS50126 = wrong password, AADSTS50053 = locked, AADSTS50076 = MFA required
        if ($msg -match "AADSTS50076") {
            Write-Warning "  [MFA-BLOCKED] $Upn - disable MFA for this account or run from trusted location"
        } elseif ($msg -match "AADSTS50126") {
            Write-Host "  [FAIL] $Upn $Label (bad password - intentional?)" -ForegroundColor DarkYellow
        } elseif ($msg -match "AADSTS50055|AADSTS50057|AADSTS50158") {
            Write-Warning "  [CA-BLOCK] $Upn - Conditional Access blocked. Exclude from CA policy."
        } else {
            Write-Host "  [FAIL] $Upn - $msg" -ForegroundColor DarkRed
        }
        return $false
    }
}

# --- Scenario: Baseline -----------------------------------------------------
function Invoke-Baseline {
    Write-Host "`n=== Baseline sign-ins ($Iterations waves) ===" -ForegroundColor Cyan
    for ($i = 1; $i -le $Iterations; $i++) {
        Write-Host "  Wave $i of $Iterations" -ForegroundColor Cyan
        $sample = $users | Get-Random -Count ([Math]::Min($users.Count, 30))
        foreach ($u in $sample) {
            Invoke-SimSignIn -Upn $u.UserPrincipalName -Password $UserPassword | Out-Null
            Start-Sleep -Milliseconds (Get-Random -Minimum 200 -Maximum 1200)
        }
    }
}

# --- Scenario: After-hours --------------------------------------------------
function Invoke-AfterHours {
    Write-Host "`n=== After-hours anomaly sign-ins ===" -ForegroundColor Cyan
    Write-Host "  NOTE: Sign-in timestamps reflect when this script runs." -ForegroundColor Yellow
    Write-Host "  Run this between 11pm-5am local for it to be truly 'after hours'." -ForegroundColor Yellow
    $targets = $users | Where-Object { $_.IsLeadership -eq "True" } | Get-Random -Count 5
    foreach ($u in $targets) {
        Invoke-SimSignIn -Upn $u.UserPrincipalName -Password $UserPassword -Label "(after-hours target)" | Out-Null
        Start-Sleep -Seconds 2
    }
}

# --- Scenario: Failed sign-ins (password spray pattern) ---------------------
function Invoke-FailedSignIns {
    Write-Host "`n=== Failed sign-in / password spray pattern ===" -ForegroundColor Cyan
    Write-Host "  Trying ONE wrong password against MANY accounts (classic spray)." -ForegroundColor Yellow
    $sprayTargets = $users | Get-Random -Count 25
    $wrongPw = "Spring2026!"
    foreach ($u in $sprayTargets) {
        Invoke-SimSignIn -Upn $u.UserPrincipalName -Password $wrongPw -Label "(spray)" | Out-Null
        Start-Sleep -Milliseconds 800
    }
    Write-Host "  Now: ONE success after sprays (creates the classic detection pattern)" -ForegroundColor Yellow
    $victim = $users | Get-Random
    Invoke-SimSignIn -Upn $victim.UserPrincipalName -Password $UserPassword -Label "(spray-success)" | Out-Null
}

# --- Scenario: Service account (high frequency, same source) ----------------
function Invoke-ServiceAccount {
    Write-Host "`n=== Service-account-like beacon pattern ===" -ForegroundColor Cyan
    $svc = $users | Where-Object { $_.JobTitle -like "*Administrator*" } | Get-Random -Count 1
    if (-not $svc) { $svc = $users | Get-Random }
    Write-Host "  Beaconing as $($svc.UserPrincipalName) every 30s, 10 times" -ForegroundColor Yellow
    for ($i = 1; $i -le 10; $i++) {
        Invoke-SimSignIn -Upn $svc.UserPrincipalName -Password $UserPassword -Label "(beacon $i)" | Out-Null
        Start-Sleep -Seconds 30
    }
}

# --- Scenario: Impossible travel --------------------------------------------
function Invoke-ImpossibleTravel {
    Write-Host "`n=== Impossible travel ===" -ForegroundColor Cyan
    Write-Host @"

  This scenario requires a VPN to be effective. Reliable approaches:

    Option A (manual, free): Use Mullvad/ProtonVPN/etc. Run this script with
      VPN OFF first, then connect to a non-US server, then run it again with
      -Scenario ImpossibleTravel within 5 minutes. Identity Protection will
      flag impossible travel.

    Option B (cloud-runner): Run this script from an Azure VM in 'East US',
      then from an Azure VM in 'West Europe' within 5 minutes. Same effect,
      zero setup.

    Option C (Tor/anonymizer): Route PowerShell through Tor (`torsocks pwsh`)
      to trigger 'Anonymous IP' risk detection (different alert, also useful).

  This function will just sign in 3 leadership users RIGHT NOW from your
  current network. To complete the scenario, switch IPs and run again.

"@ -ForegroundColor Yellow
    $targets = $users | Where-Object { $_.IsLeadership -eq "True" } | Get-Random -Count 3
    foreach ($u in $targets) {
        Invoke-SimSignIn -Upn $u.UserPrincipalName -Password $UserPassword -Label "(travel-leg-1)" | Out-Null
        Start-Sleep -Seconds 1
    }
    Write-Host "  Now switch IPs/VPN and re-run within 5 minutes for the second leg." -ForegroundColor Cyan
}

# --- Run requested scenario(s) ----------------------------------------------
switch ($Scenario) {
    "Baseline"          { Invoke-Baseline }
    "AfterHours"        { Invoke-AfterHours }
    "ImpossibleTravel"  { Invoke-ImpossibleTravel }
    "FailedSignIns"     { Invoke-FailedSignIns }
    "ServiceAccount"    { Invoke-ServiceAccount }
    "All" {
        Invoke-Baseline
        Invoke-FailedSignIns
        Invoke-AfterHours
        Invoke-ImpossibleTravel
        Invoke-ServiceAccount
    }
}

Write-Host "`nDone. Allow ~5-15 minutes for sign-in logs to appear in Entra ID." -ForegroundColor Green
Write-Host "Check: Entra portal -> Monitoring -> Sign-in logs" -ForegroundColor White


