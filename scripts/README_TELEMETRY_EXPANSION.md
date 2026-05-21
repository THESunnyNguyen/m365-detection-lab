# M365 Lab Telemetry Expansion Pack

Purpose: expand a Microsoft 365 / Sentinel / Defender XDR lab with realistic, reversible telemetry generation for SC-200 and security engineering practice.

## Files

- `07_identity_audit_telemetry.ps1` — creates Entra ID `AuditLogs` by changing group membership and user properties, optionally creating a temporary app registration/service principal.
- `08_exchange_post_compromise_telemetry.ps1` — creates Exchange/OfficeActivity telemetry for inbox rules, mail forwarding, mailbox permission changes, and cleanup.
- `09_spo_exfil_telemetry.ps1` — creates SharePoint/OneDrive-style collaboration and exfiltration telemetry through file uploads, sharing operations, and download bursts.
- `10_attack_day_runner.ps1` — orchestrates an incident day by calling your existing sign-in, mail, SharePoint, and optional endpoint scripts.
- `KQL_EXPANSION_PACK.md` — hunting queries and workflow prompts mapped to SC-200 / platform security engineering skills.

## Safety model

These scripts are intended for an isolated synthetic lab tenant only. Most actions are reversible and include `-Cleanup` modes where practical. Do not run against production tenants.

## Recommended usage

Run one domain per practice day:

1. Identity day: `07_identity_audit_telemetry.ps1 -Mode GroupChanges`
2. Mail compromise day: `08_exchange_post_compromise_telemetry.ps1 -Mode InboxRules`
3. Data exfil day: `09_spo_exfil_telemetry.ps1 -Mode All`
4. Attack day: `10_attack_day_runner.ps1 -Scenario MailCompromise`

Then investigate using the queries in `KQL_EXPANSION_PACK.md`.
