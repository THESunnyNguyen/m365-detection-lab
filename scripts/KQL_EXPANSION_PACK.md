# KQL Expansion Pack — M365 Security Engineering Lab

## How to use

Run one simulation script, wait for ingestion, then answer the workflow questions before looking at the provided query.

## 1. Identity admin abuse / privilege drift

**Telemetry source:** `AuditLogs`  
**Skills:** Entra ID auditing, RBAC review, privilege escalation investigation, SC-200 KQL.

```kql
AuditLogs
| where TimeGenerated > ago(24h)
| where OperationName has_any ("Add member to group", "Remove member from group", "Add member to role", "Add eligible member to role")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName)
| extend Target = tostring(TargetResources[0].userPrincipalName)
| extend TargetName = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, Actor, Target, TargetName, Result
| order by TimeGenerated desc
```

**Workflow:** Identify actor, target, group/role, blast radius, and whether action should be reversed.

## 2. Suspicious app registration / OAuth consent

**Telemetry source:** `AuditLogs`  
**Skills:** OAuth app investigation, consent grant review, cloud persistence.

```kql
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName has_any ("Add application", "Add service principal", "Consent to application", "Add OAuth2PermissionGrant", "Add app role assignment")
| extend Actor = tostring(InitiatedBy.user.userPrincipalName)
| extend App = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, Actor, App, Result, TargetResources
| order by TimeGenerated desc
```

## 3. Inbox rule and forwarding investigation

**Telemetry source:** `OfficeActivity`  
**Skills:** BEC triage, post-compromise mailbox review, containment plan.

```kql
OfficeActivity
| where TimeGenerated > ago(7d)
| where Operation in ("New-InboxRule", "Set-InboxRule", "Set-Mailbox", "Add-MailboxPermission")
| extend Params = todynamic(Parameters)
| project TimeGenerated, UserId, ClientIP, Operation, Params
| order by TimeGenerated desc
```

## 4. FullAccess mailbox delegation audit

```kql
OfficeActivity
| where TimeGenerated > ago(7d)
| where Operation has_any ("Add-MailboxPermission", "Remove-MailboxPermission")
| project TimeGenerated, UserId, Operation, Parameters, ClientIP, ResultStatus
| order by TimeGenerated desc
```

## 5. Mass file download / account data staging

**Telemetry source:** `OfficeActivity`  
**Skills:** insider risk triage, data exfil investigation, tuning thresholds.

```kql
OfficeActivity
| where TimeGenerated > ago(24h)
| where Operation in ("FileDownloaded", "FileSyncDownloadedFull", "FileAccessed")
| summarize FileEvents=count(), DistinctFiles=dcount(OfficeObjectId), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated)
    by UserId, ClientIP, bin(TimeGenerated, 30m)
| where FileEvents > 20 or DistinctFiles > 10
| order by FileEvents desc
```

## 6. Sharing link creation / risky external sharing

```kql
OfficeActivity
| where TimeGenerated > ago(7d)
| where Operation has_any ("AnonymousLinkCreated", "SharingSet", "AddedToSecureLink", "CompanyLinkCreated")
| project TimeGenerated, UserId, ClientIP, Operation, OfficeObjectId, EventData
| order by TimeGenerated desc
```

## 7. Correlation: sign-in failures then mailbox rule

```kql
let failures =
    SigninLogs
    | where TimeGenerated > ago(24h)
    | where ResultType != 0
    | summarize Failures=count(), FirstFailure=min(TimeGenerated), LastFailure=max(TimeGenerated) by UserPrincipalName, IPAddress;
let mailRules =
    OfficeActivity
    | where TimeGenerated > ago(24h)
    | where Operation in ("New-InboxRule", "Set-InboxRule", "Set-Mailbox")
    | project RuleTime=TimeGenerated, UserPrincipalName=UserId, Operation, ClientIP, Parameters;
failures
| join kind=inner mailRules on UserPrincipalName
| where RuleTime between (FirstFailure .. LastFailure + 2h)
| project UserPrincipalName, IPAddress, Failures, FirstFailure, LastFailure, RuleTime, Operation, ClientIP, Parameters
```

## 8. Endpoint: encoded PowerShell / suspicious admin tools

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "schtasks.exe", "sc.exe")
| where ProcessCommandLine has_any ("-enc", "-EncodedCommand", "/create", "http", "downloadstring", "iex", "bypass")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc
```

## Practice deliverables

For each attack day, write a 1-page case note:

- Alert name and data source
- Timeline of events
- Primary account/device involved
- Initial access hypothesis
- Evidence that supports or weakens the hypothesis
- Containment steps
- Detection tuning idea
- One query improvement
