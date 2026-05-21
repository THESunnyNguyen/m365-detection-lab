<#
.SYNOPSIS
    Provisions synthetic users, groups, and licenses into an M365 E5 trial tenant.

.DESCRIPTION
    Reads synthetic_users.csv and creates:
      - All users with Entra ID attributes (job title, dept, manager, location)
      - Department-based security groups
      - A leadership group, a "service accounts" group, and a "high-value targets" group
      - Manager relationships (second pass after all users exist)
      - License assignment (assumes you've activated the E5 trial)
      - A small number of privileged role assignments for realistic IR scenarios

.NOTES
    Prereqs:
        Install-Module Microsoft.Graph -Scope CurrentUser
        Connect-MgGraph -Scopes "User.ReadWrite.All","Group.ReadWrite.All","Directory.ReadWrite.All","RoleManagement.ReadWrite.Directory","Organization.Read.All"

    Run AFTER you've:
        1. Activated the M365 E5 Developer/Trial license in your tenant
        2. Identified your tenant's verified domain (e.g. yourlab.onmicrosoft.com)
        3. Replaced {TENANT_DOMAIN} in synthetic_users.csv with that domain

.PARAMETER CsvPath
    Path to synthetic_users.csv

.PARAMETER TenantDomain
    Your tenant's primary domain (e.g. contoso123.onmicrosoft.com). If supplied, the script will substitute {TENANT_DOMAIN} on the fly.

.PARAMETER DefaultPassword
    Initial password for all users. They will be forced to change on first sign-in unless -SkipPasswordChange is used.

.PARAMETER SkipPasswordChange
    If set, users will NOT be forced to change password. Useful for headless sign-in simulation later.

.PARAMETER AssignLicense
    SKU part number to assign (default DEVELOPERPACK_E5 for the dev tenant; use ENTERPRISEPREMIUM for the standard E5 trial).
#>

[CmdletBinding()]
param(
    [string]$CsvPath = ".\synthetic_users.csv",
    [Parameter(Mandatory=$true)][string]$TenantDomain,
    [string]$DefaultPassword = "LabPass!" + (Get-Random -Minimum 10000 -Maximum 99999),
    [switch]$SkipPasswordChange,
    [string]$AssignLicense = "ENTERPRISEPREMIUM"  # E5; switch to DEVELOPERPACK_E5 for dev tenant
)

$ErrorActionPreference = "Stop"

# --- Connect check ---------------------------------------------------------
$ctx = Get-MgContext
if (-not $ctx) {
    Write-Host "Connecting to Microsoft Graph..." -ForegroundColor Cyan
    Connect-MgGraph -Scopes "User.ReadWrite.All","Group.ReadWrite.All","Directory.ReadWrite.All","RoleManagement.ReadWrite.Directory","Organization.Read.All"
}
Write-Host "Connected as: $((Get-MgContext).Account)" -ForegroundColor Green

# --- Load and substitute domain --------------------------------------------
if (-not (Test-Path $CsvPath)) { throw "CSV not found at $CsvPath" }

$raw = Get-Content $CsvPath -Raw
$raw = $raw.Replace("{TENANT_DOMAIN}", $TenantDomain)
$tempCsv = Join-Path $env:TEMP "synthetic_users_resolved.csv"
$raw | Out-File -FilePath $tempCsv -Encoding UTF8
$users = Import-Csv $tempCsv

Write-Host "Loaded $($users.Count) users from CSV." -ForegroundColor Green
Write-Host "Default password for all accounts: $DefaultPassword" -ForegroundColor Yellow
Write-Host "  >>> Save this somewhere. You'll need it for sign-in simulation." -ForegroundColor Yellow

# --- Check available licenses ----------------------------------------------
$skus = Get-MgSubscribedSku
$targetSku = $skus | Where-Object { $_.SkuPartNumber -eq $AssignLicense }
if (-not $targetSku) {
    Write-Warning "License SKU '$AssignLicense' not found in tenant. Available SKUs:"
    $skus | Select-Object SkuPartNumber, @{n="Available";e={$_.PrepaidUnits.Enabled - $_.ConsumedUnits}} | Format-Table
    $continue = Read-Host "Continue WITHOUT license assignment? (y/n)"
    if ($continue -ne 'y') { exit }
    $targetSku = $null
} else {
    $available = $targetSku.PrepaidUnits.Enabled - $targetSku.ConsumedUnits
    Write-Host "License '$AssignLicense': $available available of $($targetSku.PrepaidUnits.Enabled)" -ForegroundColor Green
    if ($available -lt $users.Count) {
        Write-Warning "Not enough licenses for all $($users.Count) users ($available available). Script will license only the first $available."
    }
}

# --- Pass 1: Create users --------------------------------------------------
Write-Host "`n=== Pass 1: Creating users ===" -ForegroundColor Cyan
$created = @{}
$licensedCount = 0
$availableLicenses = if ($targetSku) { $targetSku.PrepaidUnits.Enabled - $targetSku.ConsumedUnits } else { 0 }

foreach ($u in $users) {
    try {
        $existing = Get-MgUser -Filter "userPrincipalName eq '$($u.UserPrincipalName)'" -ErrorAction SilentlyContinue
        if ($existing) {
            Write-Host "  [SKIP] $($u.UserPrincipalName) already exists" -ForegroundColor DarkGray
            $created[$u.UserPrincipalName] = $existing.Id
            continue
        }

        $passwordProfile = @{
            Password = $DefaultPassword
            ForceChangePasswordNextSignIn = -not $SkipPasswordChange
        }

        $body = @{
            AccountEnabled = $true
            DisplayName = $u.DisplayName
            GivenName = $u.GivenName
            Surname = $u.Surname
            UserPrincipalName = $u.UserPrincipalName
            MailNickname = $u.MailNickname
            JobTitle = $u.JobTitle
            Department = $u.Department
            City = $u.City
            State = $u.State
            Country = $u.Country
            OfficeLocation = $u.OfficeLocation
            UsageLocation = $u.UsageLocation
            EmployeeId = $u.EmployeeId
            PasswordProfile = $passwordProfile
        }

        $new = New-MgUser -BodyParameter $body
        $created[$u.UserPrincipalName] = $new.Id
        Write-Host "  [CREATE] $($u.UserPrincipalName) - $($u.JobTitle)" -ForegroundColor Green

        # Assign license
        if ($targetSku -and $licensedCount -lt $availableLicenses) {
            try {
                Set-MgUserLicense -UserId $new.Id -AddLicenses @(@{SkuId = $targetSku.SkuId}) -RemoveLicenses @() | Out-Null
                $licensedCount++
            } catch {
                Write-Warning "    License assignment failed: $($_.Exception.Message)"
            }
        }
    } catch {
        Write-Warning "  [FAIL] $($u.UserPrincipalName): $($_.Exception.Message)"
    }
}

Write-Host "`nUsers created: $($created.Count)" -ForegroundColor Green
Write-Host "Licenses assigned: $licensedCount" -ForegroundColor Green

# --- Pass 2: Manager relationships -----------------------------------------
Write-Host "`n=== Pass 2: Manager relationships ===" -ForegroundColor Cyan
foreach ($u in $users) {
    if (-not $u.ManagerUPN) { continue }
    if (-not $created.ContainsKey($u.UserPrincipalName)) { continue }
    if (-not $created.ContainsKey($u.ManagerUPN)) { continue }
    try {
        $managerRef = @{ "@odata.id" = "https://graph.microsoft.com/v1.0/users/$($created[$u.ManagerUPN])" }
        Set-MgUserManagerByRef -UserId $created[$u.UserPrincipalName] -BodyParameter $managerRef
        Write-Host "  $($u.UserPrincipalName) -> manager: $($u.ManagerUPN)" -ForegroundColor DarkCyan
    } catch {
        Write-Warning "  Manager assignment failed for $($u.UserPrincipalName): $($_.Exception.Message)"
    }
}

# --- Pass 3: Department + special groups -----------------------------------
Write-Host "`n=== Pass 3: Groups ===" -ForegroundColor Cyan
$groupDefs = @{}
foreach ($u in $users) {
    $g = "Dept-$($u.Department -replace ' ','')"
    if (-not $groupDefs.ContainsKey($g)) { $groupDefs[$g] = @() }
    $groupDefs[$g] += $u.UserPrincipalName
}
# Leadership group
$groupDefs["Leadership-All"] = @($users | Where-Object { $_.IsLeadership -eq "True" } | Select-Object -ExpandProperty UserPrincipalName)
# High-value targets group - CFO, CEO, controllers, IT/security
$hvtTitles = @("Chief Executive Officer","Chief Financial Officer","Chief Information Officer","Controller","IT Director","Security Engineer","General Counsel")
$groupDefs["HighValueTargets"] = @($users | Where-Object { $hvtTitles -contains $_.JobTitle } | Select-Object -ExpandProperty UserPrincipalName)

foreach ($gname in $groupDefs.Keys) {
    try {
        $existing = Get-MgGroup -Filter "displayName eq '$gname'" -ErrorAction SilentlyContinue
        if ($existing) {
            $gid = $existing.Id
            Write-Host "  [SKIP-EXISTS] Group $gname" -ForegroundColor DarkGray
        } else {
            $g = New-MgGroup -DisplayName $gname -MailEnabled:$false -MailNickname ($gname -replace '[^a-zA-Z0-9]','') -SecurityEnabled:$true -Description "Synthetic lab group: $gname"
            $gid = $g.Id
            Write-Host "  [CREATE] Group $gname" -ForegroundColor Green
        }
        foreach ($member in $groupDefs[$gname]) {
            if (-not $created.ContainsKey($member)) { continue }
            try {
                New-MgGroupMember -GroupId $gid -DirectoryObjectId $created[$member] -ErrorAction SilentlyContinue
            } catch {
                # Likely already a member - fine.
            }
        }
    } catch {
        Write-Warning "  Group operation failed for $gname : $($_.Exception.Message)"
    }
}

# --- Pass 4: Privileged role assignments (small, realistic) ----------------
Write-Host "`n=== Pass 4: Privileged roles ===" -ForegroundColor Cyan
# Assign a few users to common roles for IR scenarios
$roleAssignments = @(
    @{ Title = "IT Director";                Role = "Global Administrator" },     # over-privileged on purpose
    @{ Title = "Senior Systems Administrator"; Role = "User Administrator" },
    @{ Title = "Systems Administrator";      Role = "Helpdesk Administrator" },
    @{ Title = "Security Engineer";          Role = "Security Administrator" },
    @{ Title = "Security Engineer";          Role = "Security Reader" }
)
foreach ($r in $roleAssignments) {
    $candidates = $users | Where-Object { $_.JobTitle -eq $r.Title } | Select-Object -First 1
    if (-not $candidates) { continue }
    $userId = $created[$candidates.UserPrincipalName]
    try {
        $role = Get-MgDirectoryRole -Filter "displayName eq '$($r.Role)'" -ErrorAction SilentlyContinue
        if (-not $role) {
            # Activate role from template
            $template = Get-MgDirectoryRoleTemplate | Where-Object { $_.DisplayName -eq $r.Role }
            if ($template) {
                $role = New-MgDirectoryRole -RoleTemplateId $template.Id
            }
        }
        if ($role) {
            $ref = @{ "@odata.id" = "https://graph.microsoft.com/v1.0/directoryObjects/$userId" }
            New-MgDirectoryRoleMemberByRef -DirectoryRoleId $role.Id -BodyParameter $ref -ErrorAction SilentlyContinue
            Write-Host "  $($candidates.UserPrincipalName) -> $($r.Role)" -ForegroundColor Green
        }
    } catch {
        Write-Warning "  Role assignment failed: $($_.Exception.Message)"
    }
}

Write-Host "`n=== Provisioning complete ===" -ForegroundColor Green
Write-Host "Users:    $($created.Count)" -ForegroundColor Green
Write-Host "Groups:   $($groupDefs.Count)" -ForegroundColor Green
Write-Host "Password: $DefaultPassword" -ForegroundColor Yellow
Write-Host "`nNEXT STEPS:" -ForegroundColor Cyan
Write-Host "  1. Disable MFA enforcement temporarily so simulation scripts can sign in headlessly" -ForegroundColor White
Write-Host "  2. Run 02_signin_simulation.ps1 to generate sign-in log activity" -ForegroundColor White
Write-Host "  3. Run 03_mail_simulation.ps1 for Exchange Online traffic" -ForegroundColor White
Write-Host "  4. Configure Defender + Sentinel per the runbook" -ForegroundColor White

