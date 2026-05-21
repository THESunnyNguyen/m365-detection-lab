# Scripts

These PowerShell scripts build and drive the lab. I will paste the final bodies into the files later; for now this index documents the intended role of each script.

| Script | Purpose | Key parameters | Output telemetry | Dependencies |
| --- | --- | --- | --- | --- |
| `01_provision_users.ps1` | Create the synthetic Microsoft 365 users, groups, and privilege tiers from the CSV seed data. | Tenant ID, admin credentials, CSV path, group names. | `AuditLogs`, possibly `IdentityInfo` after enrichment. | PowerShell 7, Microsoft.Graph. |
| `02_signin_simulation_v2.ps1` | Generate baseline sign-ins, password spray attempts, and after-hours login patterns. | Tenant ID, target users, source IP set, rate limits, time window. | `SigninLogs`. | PowerShell 7, Microsoft.Graph, tenant auth. |
| `03_mail_simulation_v2_fixed.ps1` | Simulate normal and suspicious Exchange Online mail flow plus mailbox persistence behavior. | Mailbox list, sender/recipient pools, forwarding flags, rule templates. | `OfficeActivity`. | PowerShell 7, Exchange Online access, Microsoft Graph as needed. |
| `04_sentinel_bootstrap.ps1` | Set up the Log Analytics workspace, Sentinel onboarding, and baseline connectors. | Subscription, resource group, workspace name, region. | `AzureActivity`, `AuditLogs` for workspace and connector changes. | Az module, Sentinel permissions. |
| `05_spo_teams_activity.ps1` | Drive collaboration activity across SharePoint and Teams to create normal background noise. | Site list, team list, user pool, activity mix. | `OfficeActivity`. | PowerShell 7, Microsoft Graph, SharePoint/Teams permissions. |
| `06_defender_default_telemetry.ps1` | Turn on the default Defender-side telemetry needed for correlation and hunting. | Tenant config switches, connector selection. | `AlertInfo`, `AlertEvidence`, and related Defender tables depending on what is enabled. | PowerShell 7, Defender/XDR permissions. |
| `07_identity_audit_telemetry.ps1` | Generate identity audit events that help validate directory and access patterns. | User list, audit action templates, timing. | `AuditLogs`, `SigninLogs`. | PowerShell 7, Microsoft Graph. |
| `08_exchange_post_compromise_telemetry.ps1` | Create post-compromise mailbox activity such as rule changes or forwarding changes. | Mailboxes, rule templates, action timing. | `OfficeActivity`. | PowerShell 7, Exchange Online access. |
| `09_spo_exfil_telemetry.ps1` | Simulate bulk SharePoint or OneDrive access that looks like collection or staging. | Site targets, file counts, transfer rate. | `OfficeActivity`. | PowerShell 7, Microsoft Graph, SharePoint access. |
| `10_attack_day_runner.ps1` | Run a full scenario sequence in the right order for a single lab exercise. | Scenario toggle set, pacing, sleep intervals. | Combined output from the scripts it calls. | All of the above as needed. |

Notes:

- The exact table names can shift depending on connector configuration and tenant settings.
- I am keeping the script files small and scenario-specific so it is easy to map each action back to one source of telemetry.
- I will refine the table once the final script bodies are pasted in.
