# Detections

This folder contains Sentinel analytic rules that I intend to deploy as scheduled detections. These are the alerts I want Sentinel to raise automatically when the simulated activity crosses a threshold or matches a correlation pattern.

The `hunting/` folder is different: it holds ad-hoc KQL used during triage and exploratory analysis. Hunting queries help me investigate, but they are not meant to fire alerts on their own.

## Rule index

| Rule name | MITRE tactic | MITRE technique ID | Data source | Description | Severity |
| --- | --- | --- | --- | --- | --- |
| `password-spray.kql` | Initial Access | T1110.003 | `SigninLogs` | Detects repeated failed sign-ins across multiple accounts from a small set of sources. | High |
| `impossible-travel.kql` | Initial Access | T1078 | `SigninLogs` | Surfaces sign-ins that do not fit the expected location or travel pattern for a single account. | Medium |
| `after-hours-leadership-signin.kql` | Initial Access | T1078 | `SigninLogs`, `IdentityInfo` | Flags sign-ins to leadership accounts outside the normal business window. | Medium |
| `malicious-inbox-rule.kql` | Persistence, Collection | T1114.003 | `OfficeActivity` | Detects inbox-rule creation, mail redirection, or forwarding changes that can support BEC. | High |
| `bec-correlation-signin-to-inbox-rule.kql` | Initial Access, Persistence | T1078, T1114.003 | `SigninLogs`, `OfficeActivity` | Correlates suspicious sign-ins with mailbox-rule changes to surface a likely BEC chain. | High |
| `spo-mass-download.kql` | Collection | T1213 | `OfficeActivity` | Flags bulk file download or access patterns in SharePoint and OneDrive. | High |
| `spo-anonymous-sharing.kql` | Exfiltration | T1567.002 | `OfficeActivity` | Detects sharing changes that expose files to anonymous or external access. | Medium |

## How to read these rules

- The rule name matches the file name.
- The MITRE mapping is the primary technique I want to defend against.
- The data source column tells me which Sentinel table needs to be healthy before the rule can work.
- The severity reflects the scenario, not the number of alerts I expect to see.

