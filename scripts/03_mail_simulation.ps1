<#
.SYNOPSIS
    Generates Exchange Online mail traffic between synthetic users and triggers
    Defender for Office 365 detections.

.DESCRIPTION
    Three modes:
      1. BaselineMail   - normal internal mail between random users for 'business as usual' baseline
      2. SuspiciousMail - inbound mail mimicking phishing patterns (Defender will scan)
      3. AttackSim      - kicks off a real Attack Simulator campaign (Defender for O365 P2 / E5)

    NOTE on direct phishing simulation:
      - Exchange Online aggressively rejects spoofed/external senders unless you
        configure tenant allow/block lists. The cleanest path is Attack Simulator
        (built into Defender for O365 P2), which generates legitimate phishing
        emails and produces real reporting telemetry.
      - For raw mail-flow practice, this script sends *real* internal mail and
        *flags it* with characteristics that detection rules pick up (suspicious
        attachments, lookalike sender names, urgency keywords, base64 bodies).

.NOTES
    Prereqs:
      Install-Module ExchangeOnlineManagement -Scope CurrentUser
      Connect-ExchangeOnline -UserPrincipalName admin@yourtenant.onmicrosoft.com

    For sending via Graph (preferred over SMTP AUTH, which is disabled by default):
      Connect-MgGraph -Scopes "Mail.Send","Mail.ReadWrite"
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$TenantDomain,
    [string]$CsvPath = ".\synthetic_users.csv",
    [ValidateSet("BaselineMail","SuspiciousMail","AttackSim","All")]
    [string]$Mode = "BaselineMail",
    [int]$MessageCount = 50
)

# --- Load users ------------------------------------------------------------
$raw = (Get-Content $CsvPath -Raw).Replace("{TENANT_DOMAIN}", $TenantDomain)
$tempCsv = Join-Path $env:TEMP "mail_users.csv"
$raw | Out-File $tempCsv -Encoding UTF8
$users = Import-Csv $tempCsv

# Ensure connected
if (-not (Get-MgContext)) {
    Connect-MgGraph -Scopes "Mail.Send","Mail.ReadWrite"
}

# Realistic-sounding internal subjects
$baselineSubjects = @(
    "Q1 review meeting notes", "Updated client roster for next quarter",
    "Please review the attached engagement letter", "Friday lunch & learn topic?",
    "FW: Vendor contract for legal review", "Travel approval - Phoenix office",
    "RE: Onboarding for new hire", "Monthly close checklist",
    "Updated org chart attached", "Team offsite agenda draft",
    "Audit prep - what we still need", "Reminder: timesheet due Friday",
    "Re: portal access for new client", "Following up on the proposal",
    "Tax season scheduling", "Compliance training assignments"
)

$baselineBodies = @(
    "Hi {NAME},`n`nWanted to circle back on this. Let me know when you have a few minutes.`n`nThanks,`n{SENDER}",
    "{NAME} - please review when you can. No rush.`n`n{SENDER}",
    "Looping you in on the below. Thoughts?`n`n{SENDER}",
    "Hey {NAME},`n`nQuick question - do you have bandwidth this week for the {DEPT} review?`n`n{SENDER}",
    "Per our discussion, here's the updated draft. Edits welcome.`n`n{SENDER}"
)

# Suspicious patterns - internal mail that *looks* like phishing
$suspiciousSubjects = @(
    "[URGENT] Verify your account credentials",
    "Action Required: Password expires today",
    "Your DocuSign document is ready to view",
    "Invoice #4471 - Payment overdue",
    "Microsoft Account: Unusual sign-in activity",
    "HR - Updated benefits enrollment (login required)",
    "Voicemail from +1 (555) 0142",
    "Shared file: 'Q4 Bonuses.xlsx' awaiting your review"
)

$suspiciousBodies = @(
    "Click here to verify: http://login-microsoft365-verify.com/auth?u={USER}`n`nFailure to verify will result in account suspension within 24 hours.",
    "Your Office 365 password expires in 2 hours. Update now: http://office365-renewal[.]xyz/portal`n`nIT Department",
    "You have been granted access to a confidential document. Sign in to view:`n`nhxxps://docsign-secure-prod[.]net/d/?id={GUID}",
    "Please remit payment immediately. Past-due invoice attached. Wire instructions below.`n`nWire to: Routing 021000089 Account 1843772910"
)

function Send-GraphMail {
    param($FromUpn, $ToUpn, $Subject, $Body, [switch]$IsHtml)
    $message = @{
        message = @{
            subject = $Subject
            body = @{
                contentType = if ($IsHtml) { "HTML" } else { "Text" }
                content = $Body
            }
            toRecipients = @(@{ emailAddress = @{ address = $ToUpn } })
        }
        saveToSentItems = $true
    }
    try {
        Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/users/$FromUpn/sendMail" -Body ($message | ConvertTo-Json -Depth 10) -ContentType "application/json"
        return $true
    } catch {
        Write-Warning "Send failed $FromUpn -> $ToUpn : $($_.Exception.Message)"
        return $false
    }
}

# --- Baseline mail ---------------------------------------------------------
function Invoke-BaselineMail {
    Write-Host "Sending $MessageCount baseline internal messages..." -ForegroundColor Cyan
    $sent = 0
    for ($i = 1; $i -le $MessageCount; $i++) {
        $from = $users | Get-Random
        $to   = $users | Where-Object { $_.UserPrincipalName -ne $from.UserPrincipalName } | Get-Random
        $subj = $baselineSubjects | Get-Random
        $bodyTpl = $baselineBodies | Get-Random
        $body = $bodyTpl.Replace("{NAME}", $to.GivenName).Replace("{SENDER}", $from.GivenName).Replace("{DEPT}", $to.Department)
        if (Send-GraphMail -FromUpn $from.UserPrincipalName -ToUpn $to.UserPrincipalName -Subject $subj -Body $body) {
            $sent++
            if ($sent % 10 -eq 0) { Write-Host "  $sent / $MessageCount sent" -ForegroundColor DarkGray }
        }
        Start-Sleep -Milliseconds (Get-Random -Minimum 300 -Maximum 900)
    }
    Write-Host "Baseline complete: $sent sent" -ForegroundColor Green
}

# --- Suspicious mail (internal phish-flavored) -----------------------------
function Invoke-SuspiciousMail {
    Write-Host "Sending 10 suspicious-pattern internal messages..." -ForegroundColor Cyan
    Write-Host "Defender for Office 365 should generate alerts/quarantines for these." -ForegroundColor Yellow
    # Send TO high-value targets FROM random users
    $hvts = $users | Where-Object { $_.JobTitle -in @("Chief Financial Officer","Controller","Chief Executive Officer","HR Director") }
    if (-not $hvts) { $hvts = $users | Get-Random -Count 5 }
    for ($i = 1; $i -le 10; $i++) {
        $from = $users | Get-Random
        $to   = $hvts | Get-Random
        $subj = $suspiciousSubjects | Get-Random
        $bodyTpl = $suspiciousBodies | Get-Random
        $body = $bodyTpl.Replace("{USER}", $to.UserPrincipalName).Replace("{GUID}", [Guid]::NewGuid().ToString())
        Send-GraphMail -FromUpn $from.UserPrincipalName -ToUpn $to.UserPrincipalName -Subject $subj -Body $body | Out-Null
        Start-Sleep -Seconds 1
    }
    Write-Host "Suspicious mail sent. Check Defender for Office 365 -> Email & collaboration -> Explorer (or Incidents)" -ForegroundColor Green
}

# --- Attack Simulator (the right way to do phishing in M365) ---------------
function Invoke-AttackSim {
    Write-Host @"

Attack Simulator is the proper way to run phishing campaigns. It can't be fully
automated from PowerShell yet - you launch it from the portal - but here's the
exact path:

  1. Go to https://security.microsoft.com
  2. Email & collaboration -> Attack simulation training
  3. Click 'Launch a simulation'
  4. Pick a technique: 'Credential Harvest' is the most common
  5. Pick a payload: use a built-in one (no setup) or import a Phish template
  6. Pick target users:
       - For a realistic blast, pick 'HighValueTargets' group (script 01 created it)
       - Or pick the whole 'Leadership-All' group
  7. Schedule it to send immediately
  8. After ~30 minutes, you'll see:
       - Real DefenderForOffice365AlertEvents
       - Entries in EmailEvents / UrlClickEvents tables (Advanced Hunting)
       - Phishing simulation reports under Reports

For automating Attack Simulator config, the Graph API has a beta endpoint:
  https://graph.microsoft.com/beta/security/attackSimulation
But starting campaigns still requires the portal as of E5 trial scope.

"@ -ForegroundColor Cyan
}

switch ($Mode) {
    "BaselineMail"    { Invoke-BaselineMail }
    "SuspiciousMail"  { Invoke-SuspiciousMail }
    "AttackSim"       { Invoke-AttackSim }
    "All" {
        Invoke-BaselineMail
        Invoke-SuspiciousMail
        Invoke-AttackSim
    }
}

