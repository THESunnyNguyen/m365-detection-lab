<#
.SYNOPSIS
    Generates SharePoint/OneDrive collaboration and exfiltration telemetry for a synthetic M365 lab.

.DESCRIPTION
    Uses Microsoft Graph to create test files in OneDrive for selected users, read/download them repeatedly,
    and create sharing links. Intended to drive OfficeActivity and/or Defender for Cloud Apps style workflows.

.NOTES
    Native audit ingestion delays vary. Some events may land in OfficeActivity only after the Microsoft 365 connector is healthy.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$TenantDomain,
    [string]$CsvPath = "..\data\synthetic_users.csv",
    [ValidateSet("Upload","DownloadBurst","Sharing","All")]
    [string]$Mode = "All",
    [int]$TargetCount = 4,
    [int]$FilesPerUser = 8
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

function Ensure-Graph {
    $scopes = @("User.Read.All","Files.ReadWrite.All","Sites.ReadWrite.All","Directory.Read.All")
    if (-not (Get-Module Microsoft.Graph -ListAvailable)) { throw "Install Microsoft.Graph first." }
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
    Connect-MgGraph -Scopes $scopes -NoWelcome
}

function Get-LabUsers {
    if (-not (Test-Path $CsvPath)) { throw "CSV not found: $CsvPath" }
    $raw = (Get-Content $CsvPath -Raw).Replace("{TENANT_DOMAIN}", $TenantDomain)
    $tmp = Join-Path $env:TEMP "spo_lab_users.csv"
    $raw | Out-File $tmp -Encoding UTF8
    return @(Import-Csv $tmp | Select-Object -First $TargetCount)
}

function Invoke-GraphPutTextFile {
    param([string]$Upn, [string]$Path, [string]$Content)
    $uri = "https://graph.microsoft.com/v1.0/users/$Upn/drive/root:/$Path:/content"
    Invoke-MgGraphRequest -Method PUT -Uri $uri -Body $Content -ContentType "text/plain" | Out-Null
}

function Invoke-GraphGetFile {
    param([string]$Upn, [string]$Path)
    $uri = "https://graph.microsoft.com/v1.0/users/$Upn/drive/root:/$Path:/content"
    Invoke-MgGraphRequest -Method GET -Uri $uri | Out-Null
}

function New-SharingLink {
    param([string]$Upn, [string]$Path)
    $itemUri = "https://graph.microsoft.com/v1.0/users/$Upn/drive/root:/$Path"
    $item = Invoke-MgGraphRequest -Method GET -Uri $itemUri
    $shareUri = "https://graph.microsoft.com/v1.0/users/$Upn/drive/items/$($item.id)/createLink"
    $body = @{ type = "view"; scope = "organization" } | ConvertTo-Json
    Invoke-MgGraphRequest -Method POST -Uri $shareUri -Body $body -ContentType "application/json" | Out-Null
}

function Invoke-Upload {
    foreach ($u in Get-LabUsers) {
        for ($i=1; $i -le $FilesPerUser; $i++) {
            $path = "LabSensitive/finance_export_$i.txt"
            $content = "Synthetic confidential accounting export $i for $($u.Department) generated $(Get-Date). This is lab data."
            Write-Host "Uploading $path to $($u.UserPrincipalName)" -ForegroundColor Cyan
            Invoke-GraphPutTextFile -Upn $u.UserPrincipalName -Path $path -Content $content
            Start-Sleep -Milliseconds 500
        }
    }
}

function Invoke-DownloadBurst {
    foreach ($u in Get-LabUsers) {
        for ($round=1; $round -le 3; $round++) {
            for ($i=1; $i -le $FilesPerUser; $i++) {
                $path = "LabSensitive/finance_export_$i.txt"
                Write-Host "Downloading $path from $($u.UserPrincipalName)" -ForegroundColor DarkYellow
                Invoke-GraphGetFile -Upn $u.UserPrincipalName -Path $path
                Start-Sleep -Milliseconds 250
            }
        }
    }
}

function Invoke-Sharing {
    foreach ($u in Get-LabUsers) {
        for ($i=1; $i -le [Math]::Min($FilesPerUser,3); $i++) {
            $path = "LabSensitive/finance_export_$i.txt"
            Write-Host "Creating org sharing link for $path on $($u.UserPrincipalName)" -ForegroundColor Cyan
            New-SharingLink -Upn $u.UserPrincipalName -Path $path
            Start-Sleep -Milliseconds 500
        }
    }
}

Ensure-Graph
switch ($Mode) {
    "Upload" { Invoke-Upload }
    "DownloadBurst" { Invoke-DownloadBurst }
    "Sharing" { Invoke-Sharing }
    "All" { Invoke-Upload; Invoke-Sharing; Invoke-DownloadBurst }
}
Write-Host "Done. Check OfficeActivity for FileUploaded/FileDownloaded/Sharing operations after ingestion delay." -ForegroundColor Green
