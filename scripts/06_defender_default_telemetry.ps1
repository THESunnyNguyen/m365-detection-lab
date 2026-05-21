<#
.SYNOPSIS
    Generate safe Microsoft 365 Defender / Exchange Online telemetry for an M365 E5 lab.

.DESCRIPTION
    Uses synthetic user self-authentication with direct OAuth ROPC token requests.
    Sends mail from the first licensed/mailbox-enabled users only.

    Modes:
      Baseline           - Normal internal messages.
      PhishLike          - Suspicious-looking internal messages with benign URLs.
      MalwareAttachment  - Sends benign EICAR test-string attachment to test malware scanning/quarantine.
      BulkInternal       - Sends a burst of messages from one sender to many recipients.
      All                - Runs all modes.

    Notes:
      - This script does not use MSAL.PS.
      - This script does not use real malware.
      - EICAR is a standard harmless antivirus test string; it is constructed in memory to avoid the script file itself being quarantined.
      - Defender alerting/detection is not guaranteed. Check EmailEvents, EmailAttachmentInfo, EmailUrlInfo, AlertInfo, AlertEvidence, and Explorer/Incidents after ingestion delay.

.EXAMPLE
    .\06_defender_default_telemetry.ps1 `
      -TenantDomain "SunnyITSolutions.onmicrosoft.com" `
      -CsvPath "..\data\synthetic_users.csv" `
      -UserPassword "LabPass!33181" `
      -Mode All `
      -LicensedUserCount 24
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$TenantDomain,

    [string]$CsvPath = "..\data\synthetic_users.csv",

    [Parameter(Mandatory=$true)]
    [string]$UserPassword,

    [ValidateSet("Baseline","PhishLike","MalwareAttachment","BulkInternal","All")]
    [string]$Mode = "All",

    [int]$LicensedUserCount = 24,

    [int]$BaselineCount = 20,

    [int]$PhishLikeCount = 12,

    [int]$BulkCount = 30,

    [switch]$SelfCheck
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$GraphClientId = "14d82eec-204b-4c2f-b7e8-296a70dab67e"
$TokenCache = @{}

function Invoke-SelfCheck {
    Write-Host "Self-check running..." -ForegroundColor Cyan
    Write-Host "PowerShell version: $($PSVersionTable.PSVersion)" -ForegroundColor DarkGray
    Write-Host "Script path: $PSCommandPath" -ForegroundColor DarkGray

    if (-not (Test-Path $CsvPath)) {
        throw "CSV not found: $CsvPath"
    }

    $rawCheck = Get-Content $CsvPath -Raw
    if ([string]::IsNullOrWhiteSpace($rawCheck)) {
        throw "CSV is empty: $CsvPath"
    }

    Write-Host "CSV found: $CsvPath" -ForegroundColor Green
    Write-Host "Self-check complete. Note: fatal parse errors cannot be checked from inside a script that failed to parse." -ForegroundColor Green
}

if ($SelfCheck) {
    Invoke-SelfCheck
    return
}

function Get-LabUsers {
    $raw = (Get-Content $CsvPath -Raw).Replace("{TENANT_DOMAIN}", $TenantDomain)
    $tempCsv = Join-Path $env:TEMP "defender_default_telemetry_users.csv"
    $raw | Out-File $tempCsv -Encoding UTF8

    $allUsers = Import-Csv $tempCsv
    $selected = $allUsers | Select-Object -First $LicensedUserCount

    if ($selected.Count -lt 2) {
        throw "Need at least 2 users. Check CsvPath and LicensedUserCount."
    }

    return $selected
}

$users = Get-LabUsers
Write-Host "Loaded $($users.Count) licensed/mailbox users from CSV." -ForegroundColor Cyan

function Get-SyntheticUserAccessToken {
    param(
        [Parameter(Mandatory=$true)][string]$Upn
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
        $errorBody = ""
        try {
            $reader = New-Object System.IO.StreamReader($_.Exception.Response.GetResponseStream())
            $errorBody = $reader.ReadToEnd()
        }
        catch {}

        Write-Warning "Token failed for $Upn : $($_.Exception.Message) $errorBody"
        return $null
    }
}

function Send-LabMail {
    param(
        [Parameter(Mandatory=$true)][string]$FromUpn,
        [Parameter(Mandatory=$true)][string[]]$ToUpns,
        [Parameter(Mandatory=$true)][string]$Subject,
        [Parameter(Mandatory=$true)][string]$Body,
        [array]$Attachments = @()
    )

    $accessToken = Get-SyntheticUserAccessToken -Upn $FromUpn
    if (-not $accessToken) { return $false }

    $toRecipients = @()
    foreach ($to in $ToUpns) {
        $toRecipients += @{ emailAddress = @{ address = $to } }
    }

    $message = @{
        subject = $Subject
        body = @{
            contentType = "Text"
            content = $Body
        }
        toRecipients = $toRecipients
    }

    if ($Attachments.Count -gt 0) {
        $message.attachments = $Attachments
    }

    $payload = @{
        message = $message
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
            -Body ($payload | ConvertTo-Json -Depth 20) `
            -ErrorAction Stop | Out-Null

        return $true
    }
    catch {
        $status = $null
        try { $status = $_.Exception.Response.StatusCode } catch {}
        Write-Warning "Send failed $FromUpn -> $($ToUpns -join ',') : $status $($_.Exception.Message)"
        return $false
    }
}

function New-EicarAttachment {
    # EICAR is constructed from pieces so the script file itself is less likely to be quarantined on disk.
    $part1 = 'X5O!P%@AP[4\PZX54(P^)7CC)7}'
    $part2 = '$EICAR-'
    $part3 = 'STANDARD-ANTIVIRUS-TEST-FILE!'
    $part4 = '$H+H*'
    $eicar = $part1 + $part2 + $part3 + $part4
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($eicar)
    $b64 = [Convert]::ToBase64String($bytes)

    return @{
        "@odata.type" = "#microsoft.graph.fileAttachment"
        name = "EICAR-Test-Do-Not-Open.txt"
        contentType = "text/plain"
        contentBytes = $b64
    }
}

function Invoke-Baseline {
    Write-Host "Sending $BaselineCount normal baseline internal messages..." -ForegroundColor Cyan
    $subjects = @(
        "Q1 review notes",
        "Updated project tracker",
        "Follow-up from finance review",
        "Reminder: timesheet due Friday",
        "Onboarding checklist",
        "Monthly close task list"
    )

    $sent = 0
    for ($i = 1; $i -le $BaselineCount; $i++) {
        $from = $users | Get-Random
        $to = $users | Where-Object { $_.UserPrincipalName -ne $from.UserPrincipalName } | Get-Random
        $subject = $subjects | Get-Random
        $body = "Hi $($to.DisplayName),`n`nThis is normal internal lab mail for baseline Exchange and Defender telemetry.`n`nThanks,`n$($from.DisplayName)"

        if (Send-LabMail -FromUpn $from.UserPrincipalName -ToUpns @($to.UserPrincipalName) -Subject $subject -Body $body) {
            $sent++
            Write-Host "baseline [$sent/$BaselineCount] $($from.UserPrincipalName) -> $($to.UserPrincipalName)" -ForegroundColor DarkGray
        }
        Start-Sleep -Milliseconds (Get-Random -Minimum 500 -Maximum 1500)
    }
    Write-Host "Baseline complete: $sent/$BaselineCount sent." -ForegroundColor Green
}

function Invoke-PhishLike {
    Write-Host "Sending $PhishLikeCount phish-like benign internal messages..." -ForegroundColor Cyan
    $subjects = @(
        "[URGENT] Verify your account credentials",
        "Action Required: Password expires today",
        "Microsoft Account: Unusual sign-in activity",
        "Shared file Q4 Bonuses.xlsx awaiting review",
        "Invoice #4471 - Payment overdue"
    )
    $bodies = @(
        "This is a lab simulation. Your account requires verification. Visit http://login-microsoft365-verify.example/auth?id={GUID}",
        "This is a lab simulation. Password expiration notice. Visit http://office365-renewal.example/portal?u={USER}",
        "This is a lab simulation. A shared document is available at http://sharepoint-review.example/doc/{GUID}",
        "This is a lab simulation. Please review invoice details at http://invoice-payment-review.example/{GUID}"
    )

    $hvt = $users | Where-Object { $_.JobTitle -match "Chief|VP|Controller|Director" }
    if (-not $hvt -or $hvt.Count -eq 0) { $hvt = $users }

    $sent = 0
    for ($i = 1; $i -le $PhishLikeCount; $i++) {
        $from = $users | Get-Random
        $to = $hvt | Where-Object { $_.UserPrincipalName -ne $from.UserPrincipalName } | Get-Random
        $subject = $subjects | Get-Random
        $template = $bodies | Get-Random
        $body = $template.Replace("{GUID}", [Guid]::NewGuid().ToString())
        $body = $body.Replace("{USER}", $to.UserPrincipalName)

        if (Send-LabMail -FromUpn $from.UserPrincipalName -ToUpns @($to.UserPrincipalName) -Subject $subject -Body $body) {
            $sent++
            Write-Host "phish-like [$sent/$PhishLikeCount] $($from.UserPrincipalName) -> $($to.UserPrincipalName)" -ForegroundColor DarkYellow
        }
        Start-Sleep -Seconds 1
    }
    Write-Host "Phish-like complete: $sent/$PhishLikeCount sent." -ForegroundColor Green
}

function Invoke-MalwareAttachment {
    Write-Host "Sending benign EICAR test attachment message..." -ForegroundColor Cyan
    $from = $users | Get-Random
    $recipients = $users | Where-Object { $_.UserPrincipalName -ne $from.UserPrincipalName } | Get-Random -Count ([Math]::Min(3, $users.Count - 1))
    $attachment = New-EicarAttachment

    $subject = "LAB TEST - EICAR antivirus test attachment"
    $body = "This is a safe lab test using the standard EICAR antivirus test string as an attachment. Do not open outside the lab. This is intended to validate Defender/EOP malware scanning telemetry."

    $ok = Send-LabMail -FromUpn $from.UserPrincipalName -ToUpns @($recipients.UserPrincipalName) -Subject $subject -Body $body -Attachments @($attachment)
    if ($ok) {
        Write-Host "EICAR test attachment sent from $($from.UserPrincipalName) to $($recipients.UserPrincipalName -join ', ')." -ForegroundColor Green
    }
    else {
        Write-Warning "EICAR test attachment send failed. This can happen if the sender mailbox is not ready or Graph blocks the message."
    }
}

function Invoke-BulkInternal {
    Write-Host "Sending bulk internal burst of $BulkCount messages from one sender..." -ForegroundColor Cyan
    $from = $users | Get-Random
    $recipientPool = $users | Where-Object { $_.UserPrincipalName -ne $from.UserPrincipalName }
    $sent = 0

    for ($i = 1; $i -le $BulkCount; $i++) {
        $to = $recipientPool | Get-Random
        $subject = "Lab bulk notification $i - policy review"
        $body = "This is a lab bulk-mail telemetry message number $i. Sender: $($from.UserPrincipalName)."

        if (Send-LabMail -FromUpn $from.UserPrincipalName -ToUpns @($to.UserPrincipalName) -Subject $subject -Body $body) {
            $sent++
            Write-Host "bulk [$sent/$BulkCount] $($from.UserPrincipalName) -> $($to.UserPrincipalName)" -ForegroundColor DarkGray
        }
        Start-Sleep -Milliseconds 250
    }
    Write-Host "Bulk internal complete: $sent/$BulkCount sent." -ForegroundColor Green
}

switch ($Mode) {
    "Baseline"          { Invoke-Baseline }
    "PhishLike"         { Invoke-PhishLike }
    "MalwareAttachment" { Invoke-MalwareAttachment }
    "BulkInternal"      { Invoke-BulkInternal }
    "All" {
        Invoke-Baseline
        Invoke-PhishLike
        Invoke-MalwareAttachment
        Invoke-BulkInternal
    }
}

Write-Host "Done. Allow time for Defender/Sentinel ingestion, then check Explorer, Incidents/Alerts, Advanced Hunting, and Sentinel Logs." -ForegroundColor Cyan
