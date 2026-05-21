<#
.SYNOPSIS
    Generates SharePoint and Teams activity to populate Unified Audit Logs.

.DESCRIPTION
    Activities performed (all show up in OfficeActivity / Microsoft 365 audit):
      - SharePoint: file uploads, downloads, sharing (internal + external), permission grants
      - Teams: channel creation, message posting, file sharing in channels
      - Suspicious patterns: mass downloads (data exfil signature), anonymous sharing links

.NOTES
    Prereqs:
      Connect-MgGraph -Scopes "Sites.ReadWrite.All","ChannelMessage.Send","Team.ReadBasic.All","TeamMember.ReadWrite.All","Group.ReadWrite.All","Files.ReadWrite.All"

    NOTE: Most "real-feeling" SharePoint activity comes from interactive user
    behavior (uploads, shares, downloads). This script performs those actions
    server-side via Graph, which still produces full audit log entries.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$TenantDomain,
    [string]$CsvPath = ".\synthetic_users.csv",
    [ValidateSet("Setup","Baseline","Suspicious","All")]
    [string]$Mode = "Setup"
)

$raw = (Get-Content $CsvPath -Raw).Replace("{TENANT_DOMAIN}", $TenantDomain)
$tempCsv = Join-Path $env:TEMP "spo_users.csv"
$raw | Out-File $tempCsv -Encoding UTF8
$users = Import-Csv $tempCsv

if (-not (Get-MgContext)) {
    Connect-MgGraph -Scopes "Sites.ReadWrite.All","ChannelMessage.Send","Team.ReadBasic.All","TeamMember.ReadWrite.All","Group.ReadWrite.All","Files.ReadWrite.All"
}

# --- Setup: Create Teams for each department -------------------------------
function Invoke-Setup {
    Write-Host "Creating department Teams..." -ForegroundColor Cyan
    $depts = $users | Select-Object -ExpandProperty Department -Unique
    foreach ($d in $depts) {
        $deptUsers = $users | Where-Object { $_.Department -eq $d }
        $owner = $deptUsers | Where-Object { $_.IsLeadership -eq "True" } | Select-Object -First 1
        if (-not $owner) { $owner = $deptUsers | Select-Object -First 1 }

        $teamName = "Team-$($d -replace ' ','')"
        $body = @{
            "template@odata.bind" = "https://graph.microsoft.com/v1.0/teamsTemplates('standard')"
            displayName = $teamName
            description = "$d department team (lab)"
            members = @(@{
                "@odata.type" = "#microsoft.graph.aadUserConversationMember"
                roles = @("owner")
                "user@odata.bind" = "https://graph.microsoft.com/v1.0/users('$($owner.UserPrincipalName)')"
            })
        } | ConvertTo-Json -Depth 5

        try {
            Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/teams" -Body $body -ContentType "application/json" | Out-Null
            Write-Host "  [CREATE] $teamName (owner: $($owner.DisplayName))" -ForegroundColor Green
            Start-Sleep -Seconds 3
        } catch {
            Write-Warning "  Failed to create $teamName : $($_.Exception.Message)"
        }
    }
    Write-Host "Team provisioning is async - wait 2-5 min, then run -Mode Baseline" -ForegroundColor Yellow
}

# --- Baseline activity -----------------------------------------------------
function Invoke-Baseline {
    Write-Host "Generating baseline SharePoint + Teams activity..." -ForegroundColor Cyan

    # Get all teams
    $teamsResp = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/teams"
    $teams = $teamsResp.value
    Write-Host "Found $($teams.Count) teams" -ForegroundColor DarkGray

    # Post messages in random teams' General channels
    $sampleMessages = @(
        "Heads up - the audit deadline moved to Friday.",
        "Anyone have the latest client roster file?",
        "Reminder: timesheets are due today",
        "Great work on the Q3 close everyone!",
        "Lunch order going in at 11:45 if anyone wants to add to it",
        "FYI the VPN was acting up this morning - IT is on it",
        "Sharing the updated process doc in the Files tab",
        "Quick standup at 9?"
    )

    foreach ($team in $teams | Get-Random -Count ([Math]::Min(5, $teams.Count))) {
        try {
            $channels = (Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/teams/$($team.id)/channels").value
            $general = $channels | Where-Object { $_.displayName -eq "General" } | Select-Object -First 1
            if (-not $general) { continue }

            for ($i = 1; $i -le 4; $i++) {
                $msg = $sampleMessages | Get-Random
                $body = @{ body = @{ content = $msg } } | ConvertTo-Json
                try {
                    Invoke-MgGraphRequest -Method POST `
                        -Uri "https://graph.microsoft.com/v1.0/teams/$($team.id)/channels/$($general.id)/messages" `
                        -Body $body -ContentType "application/json" | Out-Null
                    Write-Host "  [MSG] $($team.displayName) > General" -ForegroundColor DarkGreen
                } catch {
                    # ChannelMessage.Send needs app context for some scenarios; skip silently
                }
                Start-Sleep -Milliseconds 800
            }
        } catch {
            Write-Warning "Team activity failed for $($team.displayName): $($_.Exception.Message)"
        }
    }

    # SharePoint uploads to each user's OneDrive
    Write-Host "Uploading sample files to user OneDrives..." -ForegroundColor Cyan
    $fileSamples = @(
        @{ Name = "Q4-Pipeline-Review.docx"; Content = "Confidential - Q4 sales pipeline summary" },
        @{ Name = "Client-Roster-2026.xlsx"; Content = "Client list export" },
        @{ Name = "Team-Offsite-Notes.docx"; Content = "Offsite agenda and action items" },
        @{ Name = "Vendor-Contracts.pdf"; Content = "Vendor agreements" },
        @{ Name = "Budget-Worksheet.xlsx"; Content = "Q1 budget" }
    )

    foreach ($u in $users | Get-Random -Count 10) {
        $f = $fileSamples | Get-Random
        $tempPath = Join-Path $env:TEMP $f.Name
        $f.Content | Out-File $tempPath
        try {
            $uri = "https://graph.microsoft.com/v1.0/users/$($u.UserPrincipalName)/drive/root:/$($f.Name):/content"
            Invoke-MgGraphRequest -Method PUT -Uri $uri -InputFilePath $tempPath -ContentType "application/octet-stream" | Out-Null
            Write-Host "  [UPLOAD] $($u.UserPrincipalName) <- $($f.Name)" -ForegroundColor DarkGreen
        } catch {
            # Mailbox provisioning may not be complete - quietly skip
        }
        Remove-Item $tempPath -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
    }
}

# --- Suspicious activity (data exfil patterns) -----------------------------
function Invoke-Suspicious {
    Write-Host "Generating suspicious SharePoint activity (mass download pattern)..." -ForegroundColor Cyan

    # Pick a "compromised" user
    $victim = $users | Get-Random
    Write-Host "Simulated compromise: $($victim.UserPrincipalName)" -ForegroundColor Yellow

    # Mass-download from their OneDrive (the script just reads the files, but the
    # audit log records FileAccessed events that look like exfil)
    try {
        $items = (Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/users/$($victim.UserPrincipalName)/drive/root/children").value
        foreach ($item in $items) {
            if ($item.file) {
                Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/users/$($victim.UserPrincipalName)/drive/items/$($item.id)/content" -OutputFilePath (Join-Path $env:TEMP "exfil_$($item.name)") | Out-Null
                Write-Host "  [DOWNLOAD] $($item.name)" -ForegroundColor DarkRed
                Start-Sleep -Milliseconds 300
            }
        }
    } catch {
        Write-Warning "Mass download failed: $($_.Exception.Message)"
    }

    # Create an anonymous sharing link on one of their files
    try {
        $firstFile = ((Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/users/$($victim.UserPrincipalName)/drive/root/children").value | Where-Object { $_.file } | Select-Object -First 1)
        if ($firstFile) {
            $linkBody = @{ type = "view"; scope = "anonymous" } | ConvertTo-Json
            Invoke-MgGraphRequest -Method POST `
                -Uri "https://graph.microsoft.com/v1.0/users/$($victim.UserPrincipalName)/drive/items/$($firstFile.id)/createLink" `
                -Body $linkBody -ContentType "application/json" | Out-Null
            Write-Host "  [ANON-SHARE] $($firstFile.name) shared anonymously" -ForegroundColor Red
        }
    } catch {
        Write-Warning "Anon share failed (may be blocked by tenant settings - which is correct): $($_.Exception.Message)"
    }

    Write-Host "Check Defender XDR -> Incidents for SharePoint anomaly alerts" -ForegroundColor Yellow
}

switch ($Mode) {
    "Setup"       { Invoke-Setup }
    "Baseline"    { Invoke-Baseline }
    "Suspicious"  { Invoke-Suspicious }
    "All" {
        Invoke-Setup
        Write-Host "Sleeping 60s for Team provisioning..." -ForegroundColor Yellow
        Start-Sleep 60
        Invoke-Baseline
        Invoke-Suspicious
    }
}

