<#
.SYNOPSIS
    M365 E5 lab mail simulation v2.1.

.DESCRIPTION
    Sends baseline or suspicious internal mail using only the first licensed/mailbox-enabled users.
    Each synthetic sender authenticates as itself using direct OAuth ROPC and sends through /me/sendMail.

    This version avoids MSAL.PS to prevent Microsoft.Identity.Client assembly conflicts in Windows PowerShell 5.1.

.NOTES
    Tenant prerequisites:
      - Synthetic users must have Exchange Online mailboxes.
      - Security defaults/MFA/Conditional Access must not block password-based auth for these lab users.
      - Delegated Microsoft Graph Mail.Send consent should already be granted.
      - Use this only in your synthetic lab tenant.

    Parse checking:
      - You can run: .\03_mail_simulation_v2.ps1 -SelfCheck
      - The script also prints a self-check result at startup.
      - Important limitation: a script cannot run its own self-check if the file has a fatal syntax error,
        because PowerShell must parse the file before executing it.
#>

[CmdletBinding(DefaultParameterSetName = "Run")]
param(
    [Parameter(ParameterSetName = "SelfCheck", Mandatory = $true)]
    [switch]$SelfCheck,

    [Parameter(ParameterSetName = "Run", Mandatory = $true)]
    [string]$TenantDomain,

    [Parameter(ParameterSetName = "Run")]
    [string]$CsvPath = "..\data\synthetic_users.csv",

    [Parameter(ParameterSetName = "Run", Mandatory = $true)]
    [string]$UserPassword,

    [Parameter(ParameterSetName = "Run")]
    [ValidateSet("BaselineMail","SuspiciousMail","All")]
    [string]$Mode = "BaselineMail",

    [Parameter(ParameterSetName = "Run")]
    [int]$MessageCount = 50,

    [Parameter(ParameterSetName = "Run")]
    [int]$LicensedUserCount = 24,

    [Parameter(ParameterSetName = "Run")]
    [int]$MinDelayMs = 500,

    [Parameter(ParameterSetName = "Run")]
    [int]$MaxDelayMs = 1500
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

function Test-CurrentScriptParse {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $tokens = $null
    $parseErrors = $null

    [void][System.Management.Automation.Language.Parser]::ParseFile(
        $Path,
        [ref]$tokens,
        [ref]$parseErrors
    )

    if ($parseErrors -and $parseErrors.Count -gt 0) {
        Write-Host "[SELF-CHECK] Parse check failed for $Path" -ForegroundColor Red
        foreach ($err in $parseErrors) {
            Write-Host ("  Line {0}, Column {1}: {2}" -f $err.Extent.StartLineNumber, $err.Extent.StartColumnNumber, $err.Message) -ForegroundColor Red
        }
        return $false
    }

    Write-Host "[SELF-CHECK] Parse check passed: $Path" -ForegroundColor Green
    return $true
}

if ($SelfCheck) {
    [void](Test-CurrentScriptParse -Path $PSCommandPath)
    return
}

[void](Test-CurrentScriptParse -Path $PSCommandPath)

# Microsoft Graph PowerShell public client ID. This is a public client commonly used for delegated lab auth.
$GraphClientId = "14d82eec-204b-4c2f-b7e8-296a70dab67e"

# Token cache keyed by UPN so the script does not request a new token for every single message.
$TokenCache = @{}

function Get-LabCsvUsers {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$Domain,

        [Parameter(Mandatory = $true)]
        [int]$Limit
    )

    if (-not (Test-Path $Path)) {
        throw "CSV not found: $Path"
    }

    $raw = (Get-Content $Path -Raw).Replace("{TENANT_DOMAIN}", $Domain)
    $tempCsv = Join-Path $env:TEMP "mail_users_v2.csv"
    $raw | Out-File $tempCsv -Encoding UTF8

    $allUsers = Import-Csv $tempCsv

    if (-not $allUsers -or $allUsers.Count -eq 0) {
        throw "No users loaded from CSV: $Path"
    }

    $selectedUsers = $allUsers | Select-Object -First $Limit

    if ($selectedUsers.Count -lt 2) {
        throw "Need at least 2 users. Loaded $($selectedUsers.Count). Check CsvPath and LicensedUserCount."
    }

    return @($selectedUsers)
}

function Get-FirstNameSafe {
    param(
        [Parameter(Mandatory = $true)]
        [object]$User
    )

    if (($User.PSObject.Properties.Name -contains "givenName") -and $User.givenName) {
        return $User.givenName
    }

    if (($User.PSObject.Properties.Name -contains "displayName") -and $User.displayName) {
        return (($User.displayName -split " ")[0])
    }

    if (($User.PSObject.Properties.Name -contains "userPrincipalName") -and $User.userPrincipalName) {
        return (($User.userPrincipalName -split "@")[0])
    }

    return "there"
}

function Read-ErrorResponseBody {
    param(
        [Parameter(Mandatory = $true)]
        [object]$Exception
    )

    try {
        if ($Exception.Response -and $Exception.Response.GetResponseStream()) {
            $reader = New-Object System.IO.StreamReader($Exception.Response.GetResponseStream())
            return $reader.ReadToEnd()
        }
    }
    catch {}

    return ""
}

function Get-SyntheticUserAccessToken {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Upn
    )

    if ($script:TokenCache.ContainsKey($Upn)) {
        $cached = $script:TokenCache[$Upn]

        if ($cached.ExpiresAt -gt (Get-Date).AddMinutes(5)) {
            return $cached.AccessToken
        }
    }

    $tokenBody = @{
        client_id  = $script:GraphClientId
        scope      = "https://graph.microsoft.com/User.Read https://graph.microsoft.com/Mail.Send offline_access openid"
        username   = $Upn
        password   = $script:UserPassword
        grant_type = "password"
    }

    try {
        $tokenResponse = Invoke-RestMethod `
            -Method POST `
            -Uri "https://login.microsoftonline.com/$($script:TenantDomain)/oauth2/v2.0/token" `
            -Body $tokenBody `
            -ContentType "application/x-www-form-urlencoded" `
            -ErrorAction Stop

        $cacheEntry = [PSCustomObject]@{
            AccessToken = $tokenResponse.access_token
            ExpiresAt   = (Get-Date).AddSeconds([int]$tokenResponse.expires_in)
        }

        $script:TokenCache[$Upn] = $cacheEntry
        return $cacheEntry.AccessToken
    }
    catch {
        $errorBody = Read-ErrorResponseBody -Exception $_.Exception
        Write-Warning "Token failed for $Upn : $($_.Exception.Message) $errorBody"
        return $null
    }
}

function Send-SyntheticGraphMail {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FromUpn,

        [Parameter(Mandatory = $true)]
        [string]$ToUpn,

        [Parameter(Mandatory = $true)]
        [string]$Subject,

        [Parameter(Mandatory = $true)]
        [string]$Body
    )

    $accessToken = Get-SyntheticUserAccessToken -Upn $FromUpn

    if (-not $accessToken) {
        return $false
    }

    $payload = @{
        message = @{
            subject = $Subject
            body = @{
                contentType = "Text"
                content = $Body
            }
            toRecipients = @(
                @{
                    emailAddress = @{
                        address = $ToUpn
                    }
                }
            )
        }
        saveToSentItems = $true
    }

    $headers = @{
        Authorization = "Bearer $accessToken"
        "Content-Type" = "application/json"
    }

    try {
        Invoke-RestMethod `
            -Method POST `
            -Uri "https://graph.microsoft.com/v1.0/me/sendMail" `
            -Headers $headers `
            -Body ($payload | ConvertTo-Json -Depth 10) `
            -ErrorAction Stop | Out-Null

        return $true
    }
    catch {
        $status = ""
        try { $status = $_.Exception.Response.StatusCode } catch {}
        $errorBody = Read-ErrorResponseBody -Exception $_.Exception

        Write-Warning "Send failed $FromUpn -> $ToUpn : $status $($_.Exception.Message) $errorBody"
        return $false
    }
}

$baselineSubjects = @(
    "Q1 review meeting notes",
    "Updated client roster for next quarter",
    "Please review the attached engagement letter",
    "Friday lunch and learn topic?",
    "FW: Vendor contract for legal review",
    "Travel approval - Phoenix office",
    "RE: Onboarding for new hire",
    "Monthly close checklist",
    "Updated org chart attached",
    "Team offsite agenda draft",
    "Audit prep - what we still need",
    "Reminder: timesheet due Friday",
    "Re: portal access for new client",
    "Following up on the proposal",
    "Tax season scheduling",
    "Compliance training assignments"
)

$baselineBodies = @(
    "Hi {NAME},`n`nWanted to circle back on this. Let me know when you have a few minutes.`n`nThanks,`n{SENDER}",
    "{NAME} - please review when you can. No rush.`n`n{SENDER}",
    "Looping you in on the below. Thoughts?`n`n{SENDER}",
    "Hey {NAME},`n`nQuick question - do you have bandwidth this week for the {DEPT} review?`n`n{SENDER}",
    "Per our discussion, here's the updated draft. Edits welcome.`n`n{SENDER}"
)

$suspiciousSubjects = @(
    "[URGENT] Verify your account credentials",
    "Action Required: Password expires today",
    "Your DocuSign document is ready to view",
    "Invoice #4471 - Payment overdue",
    "Microsoft Account: Unusual sign-in activity",
    "HR - Updated benefits enrollment login required",
    "Voicemail from +1 555 0142",
    "Shared file Q4 Bonuses.xlsx awaiting your review"
)

$suspiciousBodies = @(
    "Click here to verify: http://login-microsoft365-verify.com/auth?u={USER}`n`nFailure to verify will result in account suspension within 24 hours.",
    "Your Office 365 password expires in 2 hours. Update now: http://office365-renewal.example/portal`n`nIT Department",
    "You have been granted access to a confidential document. Sign in to view:`n`nhttp://docsign-secure-prod.example/d/?id={GUID}",
    "Please remit payment immediately. Past-due invoice attached. Wire instructions below.`n`nWire to: Routing 021000089 Account 1843772910"
)

$users = Get-LabCsvUsers -Path $CsvPath -Domain $TenantDomain -Limit $LicensedUserCount

Write-Host "Tenant: $TenantDomain" -ForegroundColor Cyan
Write-Host "Loaded $($users.Count) mailbox-enabled users for mail simulation." -ForegroundColor Cyan
Write-Host "Mode: $Mode" -ForegroundColor Cyan

function Invoke-BaselineMail {
    Write-Host "Sending $MessageCount baseline internal messages..." -ForegroundColor Cyan

    $sent = 0
    $attempted = 0

    for ($i = 1; $i -le $MessageCount; $i++) {
        $attempted++

        $from = $users | Get-Random
        $to = $users | Where-Object { $_.UserPrincipalName -ne $from.UserPrincipalName } | Get-Random

        $subject = $baselineSubjects | Get-Random
        $bodyTemplate = $baselineBodies | Get-Random

        $recipientName = Get-FirstNameSafe -User $to
        $senderName = Get-FirstNameSafe -User $from
        $recipientDept = if ($to.Department) { $to.Department } else { "team" }

        $body = $bodyTemplate `
            .Replace("{NAME}", $recipientName) `
            .Replace("{SENDER}", $senderName) `
            .Replace("{DEPT}", $recipientDept)

        if (Send-SyntheticGraphMail -FromUpn $from.UserPrincipalName -ToUpn $to.UserPrincipalName -Subject $subject -Body $body) {
            $sent++
            Write-Host "[$sent/$MessageCount] $($from.UserPrincipalName) -> $($to.UserPrincipalName)" -ForegroundColor DarkGray
        }

        if ($MaxDelayMs -gt 0) {
            Start-Sleep -Milliseconds (Get-Random -Minimum $MinDelayMs -Maximum $MaxDelayMs)
        }
    }

    Write-Host "Baseline complete: $sent / $attempted sent." -ForegroundColor Green
}

function Invoke-SuspiciousMail {
    $suspiciousCount = 10
    Write-Host "Sending $suspiciousCount suspicious-pattern internal messages..." -ForegroundColor Cyan

    $hvts = @(
        $users | Where-Object {
            $_.JobTitle -in @(
                "Chief Executive Officer",
                "Chief Financial Officer",
                "Chief Operating Officer",
                "Chief Information Officer",
                "Controller",
                "VP of Finance"
            )
        }
    )

    if (-not $hvts -or $hvts.Count -eq 0) {
        $hvts = @($users | Get-Random -Count ([Math]::Min(5, $users.Count)))
    }

    $sent = 0
    $attempted = 0

    for ($i = 1; $i -le $suspiciousCount; $i++) {
        $attempted++

        $from = $users | Get-Random
        $to = $hvts | Where-Object { $_.UserPrincipalName -ne $from.UserPrincipalName } | Get-Random

        if (-not $to) {
            $to = $users | Where-Object { $_.UserPrincipalName -ne $from.UserPrincipalName } | Get-Random
        }

        $subject = $suspiciousSubjects | Get-Random
        $bodyTemplate = $suspiciousBodies | Get-Random

        $body = $bodyTemplate `
            .Replace("{USER}", $to.UserPrincipalName) `
            .Replace("{GUID}", [Guid]::NewGuid().ToString())

        if (Send-SyntheticGraphMail -FromUpn $from.UserPrincipalName -ToUpn $to.UserPrincipalName -Subject $subject -Body $body) {
            $sent++
            Write-Host "[$sent/$suspiciousCount] suspicious: $($from.UserPrincipalName) -> $($to.UserPrincipalName)" -ForegroundColor DarkYellow
        }

        if ($MaxDelayMs -gt 0) {
            Start-Sleep -Milliseconds (Get-Random -Minimum $MinDelayMs -Maximum $MaxDelayMs)
        }
    }

    Write-Host "Suspicious mail complete: $sent / $attempted sent." -ForegroundColor Green
}

switch ($Mode) {
    "BaselineMail" {
        Invoke-BaselineMail
    }
    "SuspiciousMail" {
        Invoke-SuspiciousMail
    }
    "All" {
        Invoke-BaselineMail
        Invoke-SuspiciousMail
    }
}
