<#
.SYNOPSIS
    Generates realistic Entra ID sign-in telemetry for synthetic M365 lab users.

.DESCRIPTION
    Patched version of 02_signin_simulation.ps1 that avoids MSAL.PS entirely.
    Uses direct OAuth2 Resource Owner Password Credentials (ROPC) requests with
    Invoke-RestMethod to generate real Entra ID sign-in log activity.

    This avoids the common Windows PowerShell 5.1 Microsoft.Identity.Client
    assembly conflict between Microsoft.Graph and MSAL.PS.

.PARAMETER TenantDomain
    Tenant domain, e.g. SunnyITSolutions.onmicrosoft.com

.PARAMETER UserPassword
    Shared password set by 01_provision_users.ps1.

.PARAMETER CsvPath
    Path to synthetic_users.csv.

.PARAMETER Scenario
    One of: Baseline, AfterHours, ImpossibleTravel, FailedSignIns, ServiceAccount, All

.PARAMETER Iterations
    Number of baseline waves.

.PARAMETER MaxUsers
    Optional cap on users loaded from the CSV. Default 0 means all users.

.PARAMETER SelfCheck
    Prints environment and file sanity checks, then exits.

.NOTES
    ROPC will fail if MFA, Security Defaults, Conditional Access, password change
    requirements, disabled accounts, or wrong passwords block the sign-in.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)][string]$TenantDomain,
    [Parameter(Mandatory=$false)][string]$UserPassword,
    [string]$CsvPath = ".\synthetic_users.csv",
    [ValidateSet("Baseline","AfterHours","ImpossibleTravel","FailedSignIns","ServiceAccount","All")]
    [string]$Scenario = "All",
    [int]$Iterations = 3,
    [int]$MaxUsers = 0,
    [switch]$SelfCheck
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

function Invoke-SelfCheck {
    Write-Host "=== 02_signin_simulation_v2.ps1 SelfCheck ===" -ForegroundColor Cyan
    Write-Host "PowerShell version: $($PSVersionTable.PSVersion)" -ForegroundColor White
    Write-Host "Current directory:  $(Get-Location)" -ForegroundColor White
    Write-Host "Script path:        $PSCommandPath" -ForegroundColor White

    if ($CsvPath) {
        if (Test-Path $CsvPath) {
            Write-Host "CSV found:          $CsvPath" -ForegroundColor Green
            try {
                $sample = Import-Csv $CsvPath | Select-Object -First 1
                if ($sample) {
                    Write-Host "CSV parse:          OK" -ForegroundColor Green
                    Write-Host "First UPN:          $($sample.UserPrincipalName)" -ForegroundColor White
                }
            }
            catch {
                Write-Host "CSV parse:          FAILED - $($_.Exception.Message)" -ForegroundColor Red
            }
        }
        else {
            Write-Host "CSV found:          NO - $CsvPath" -ForegroundColor Red
        }
    }

    if ($TenantDomain) {
        Write-Host "TenantDomain:       $TenantDomain" -ForegroundColor White
    }
    else {
        Write-Host "TenantDomain:       Not supplied" -ForegroundColor Yellow
    }

    Write-Host "MSAL.PS required:   No" -ForegroundColor Green
    Write-Host "Microsoft.Graph required: No" -ForegroundColor Green
    Write-Host "SelfCheck complete." -ForegroundColor Cyan
}

if ($SelfCheck) {
    Invoke-SelfCheck
    return
}

if ([string]::IsNullOrWhiteSpace($TenantDomain)) {
    throw "TenantDomain is required unless using -SelfCheck."
}

if ([string]::IsNullOrWhiteSpace($UserPassword)) {
    throw "UserPassword is required unless using -SelfCheck."
}

if (-not (Test-Path $CsvPath)) {
    throw "CsvPath not found: $CsvPath"
}

# Microsoft Graph PowerShell public client app ID.
# This public client is commonly used for delegated Graph sign-ins in lab scripts.
$script:ClientId = "14d82eec-204b-4c2f-b7e8-296a70dab67e"
$script:TenantDomain = $TenantDomain
$script:UserPassword = $UserPassword
$script:TokenEndpoint = "https://login.microsoftonline.com/$TenantDomain/oauth2/v2.0/token"
$script:Scopes = "https://graph.microsoft.com/User.Read openid offline_access"

# Load users and replace tenant placeholder.
$raw = Get-Content $CsvPath -Raw
$raw = $raw.Replace("{TENANT_DOMAIN}", $TenantDomain)
$tempCsv = Join-Path $env:TEMP "sim_users_v2.csv"
$raw | Out-File $tempCsv -Encoding UTF8
$users = Import-Csv $tempCsv

if ($MaxUsers -gt 0) {
    $users = $users | Select-Object -First $MaxUsers
}

if (-not $users -or $users.Count -lt 1) {
    throw "No users loaded from CSV."
}

Write-Host "Loaded $($users.Count) users for sign-in simulation" -ForegroundColor Green
Write-Host "Using direct OAuth ROPC requests; MSAL.PS is not used." -ForegroundColor DarkGray

function Get-ErrorResponseBody {
    param([object]$ErrorRecord)

    try {
        $response = $ErrorRecord.Exception.Response
        if ($null -ne $response) {
            $stream = $response.GetResponseStream()
            if ($null -ne $stream) {
                $reader = New-Object System.IO.StreamReader($stream)
                return $reader.ReadToEnd()
            }
        }
    }
    catch {}

    return ""
}

function Get-AadErrorCode {
    param([string]$MessageText)

    if ($MessageText -match "AADSTS\d+") {
        return $Matches[0]
    }

    return $null
}

function Invoke-SimSignIn {
    param(
        [Parameter(Mandatory=$true)][string]$Upn,
        [Parameter(Mandatory=$true)][string]$Password,
        [string]$Label = ""
    )

    $body = @{
        client_id  = $script:ClientId
        scope      = $script:Scopes
        username   = $Upn
        password   = $Password
        grant_type = "password"
    }

    try {
        $tokenResponse = Invoke-RestMethod `
            -Method POST `
            -Uri $script:TokenEndpoint `
            -Body $body `
            -ContentType "application/x-www-form-urlencoded" `
            -ErrorAction Stop

        if ($tokenResponse.access_token) {
            Write-Host "  [OK] $Upn $Label" -ForegroundColor DarkGreen
            return $true
        }

        Write-Host "  [FAIL] $Upn $Label - no access_token returned" -ForegroundColor DarkRed
        return $false
    }
    catch {
        $msg = $_.Exception.Message
        $errorBody = Get-ErrorResponseBody -ErrorRecord $_
        $fullText = "$msg $errorBody"
        $aadCode = Get-AadErrorCode -MessageText $fullText

        switch -Regex ($fullText) {
            "AADSTS50076" {
                Write-Warning "  [MFA-BLOCKED] $Upn $Label - MFA required. Disable MFA/Security Defaults or exclude lab users from CA."
                return $false
            }
            "AADSTS50126" {
                Write-Host "  [FAIL] $Upn $Label - bad password or invalid credentials" -ForegroundColor DarkYellow
                return $false
            }
            "AADSTS50053" {
                Write-Warning "  [BLOCKED] $Upn $Label - account locked or sign-in blocked."
                return $false
            }
            "AADSTS50055" {
                Write-Warning "  [PASSWORD-EXPIRED] $Upn $Label - password expired or must be changed."
                return $false
            }
            "AADSTS50057" {
                Write-Warning "  [DISABLED] $Upn $Label - account is disabled."
                return $false
            }
            "AADSTS50158|AADSTS53003|AADSTS53000|AADSTS53004" {
                Write-Warning "  [CA-BLOCK] $Upn $Label - Conditional Access blocked the sign-in."
                return $false
            }
            "AADSTS65001" {
                Write-Warning "  [CONSENT] $Upn $Label - admin/user consent missing for the public client app."
                return $false
            }
            default {
                if ($aadCode) {
                    Write-Host "  [FAIL] $Upn $Label - $aadCode $msg" -ForegroundColor DarkRed
                }
                else {
                    Write-Host "  [FAIL] $Upn $Label - $msg" -ForegroundColor DarkRed
                }
                return $false
            }
        }
    }
}

function Get-RandomUsersSafe {
    param(
        [Parameter(Mandatory=$true)][object[]]$InputUsers,
        [Parameter(Mandatory=$true)][int]$Count
    )

    $safeCount = [Math]::Min($InputUsers.Count, $Count)
    if ($safeCount -le 0) { return @() }
    return @($InputUsers | Get-Random -Count $safeCount)
}

# --- Scenario: Baseline -----------------------------------------------------
function Invoke-Baseline {
    Write-Host "`n=== Baseline sign-ins ($Iterations waves) ===" -ForegroundColor Cyan

    for ($i = 1; $i -le $Iterations; $i++) {
        Write-Host "  Wave $i of $Iterations" -ForegroundColor Cyan
        $sample = Get-RandomUsersSafe -InputUsers $users -Count 30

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

    $leadership = @($users | Where-Object { $_.IsLeadership -eq "True" })
    if ($leadership.Count -lt 1) { $leadership = @($users) }

    $targets = Get-RandomUsersSafe -InputUsers $leadership -Count 5
    foreach ($u in $targets) {
        Invoke-SimSignIn -Upn $u.UserPrincipalName -Password $UserPassword -Label "(after-hours target)" | Out-Null
        Start-Sleep -Seconds 2
    }
}

# --- Scenario: Failed sign-ins / password spray -----------------------------
function Invoke-FailedSignIns {
    Write-Host "`n=== Failed sign-in / password spray pattern ===" -ForegroundColor Cyan
    Write-Host "  Trying ONE wrong password against MANY accounts." -ForegroundColor Yellow

    $sprayTargets = Get-RandomUsersSafe -InputUsers $users -Count 25
    $wrongPw = "Spring2026!"

    foreach ($u in $sprayTargets) {
        Invoke-SimSignIn -Upn $u.UserPrincipalName -Password $wrongPw -Label "(spray)" | Out-Null
        Start-Sleep -Milliseconds 800
    }

    Write-Host "  Now: ONE success after sprays for the classic detection pattern." -ForegroundColor Yellow
    $victim = $users | Get-Random
    Invoke-SimSignIn -Upn $victim.UserPrincipalName -Password $UserPassword -Label "(spray-success)" | Out-Null
}

# --- Scenario: Service-account-like behavior --------------------------------
function Invoke-ServiceAccount {
    Write-Host "`n=== Service-account-like beacon pattern ===" -ForegroundColor Cyan

    $admins = @($users | Where-Object { $_.JobTitle -like "*Administrator*" })
    if ($admins.Count -gt 0) {
        $svc = $admins | Get-Random
    }
    else {
        $svc = $users | Get-Random
    }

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

  This scenario requires a real IP/location change to be effective.

  Reliable method:
    1. Run this once with VPN OFF.
    2. Connect to a distant VPN location, ideally non-US.
    3. Re-run this scenario within 5 minutes.

  This script cannot spoof the true source IP of Azure AD sign-ins.
  The sign-in logs will reflect the actual egress IP of this machine.

"@ -ForegroundColor Yellow

    $leadership = @($users | Where-Object { $_.IsLeadership -eq "True" })
    if ($leadership.Count -lt 1) { $leadership = @($users) }

    $targets = Get-RandomUsersSafe -InputUsers $leadership -Count 3
    foreach ($u in $targets) {
        Invoke-SimSignIn -Upn $u.UserPrincipalName -Password $UserPassword -Label "(travel-leg)" | Out-Null
        Start-Sleep -Seconds 1
    }

    Write-Host "  Switch IPs/VPN and re-run within 5 minutes for the second leg." -ForegroundColor Cyan
}

# --- Run requested scenario(s) ----------------------------------------------
switch ($Scenario) {
    "Baseline"         { Invoke-Baseline }
    "AfterHours"       { Invoke-AfterHours }
    "ImpossibleTravel" { Invoke-ImpossibleTravel }
    "FailedSignIns"    { Invoke-FailedSignIns }
    "ServiceAccount"   { Invoke-ServiceAccount }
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
