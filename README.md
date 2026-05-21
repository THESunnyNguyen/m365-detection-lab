# m365-detection-lab

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> Lab project - synthetic data only.

This is a learning and portfolio project built against a synthetic Microsoft 365 tenant. It is not production tooling, not a copy of a live environment, and not a promise that every control is deployed end to end.

What it is: a detection engineering and incident response lab for practicing Microsoft 365 telemetry, KQL, and Sentinel workflows in an isolated E5 tenant.

What it is not: a general-purpose security product, an endpoint lab, or a guide for attacking real tenants.

## Why this exists

I built this repo to practice SC-200 style detection engineering work in a way that looks and feels like the job: model the environment, generate realistic telemetry, write detections, hunt across products, and document the investigation path. The goal is to show how I think about Microsoft 365 security, not to present a polished demo with hidden assumptions.

## Architecture

The lab follows a simple telemetry chain:

PowerShell simulations -> Entra ID / Exchange Online / SharePoint -> diagnostic settings and Defender connectors -> Microsoft Sentinel (Log Analytics workspace, 1 GB daily cap) -> KQL detections and hunting queries.

The scripts generate synthetic user activity and attack-like behavior in the tenant. Microsoft 365 services emit audit and sign-in telemetry, Sentinel ingests the data into Log Analytics, and the detection content in this repo queries that data for the three scenarios below.

## Scenarios covered

| Scenario | What it models | MITRE techniques | Investigation |
| --- | --- | --- | --- |
| Business email compromise | Phishing or credential abuse leads to mailbox persistence through inbox rules or forwarding, then data theft or payment abuse. | T1078, T1114.003, T1110.003 | [investigations/01-business-email-compromise.md](investigations/01-business-email-compromise.md) |
| Password spray and credential abuse | Repeated sign-in attempts against Entra ID with a mix of valid and invalid credentials, followed by suspicious access from a successful account. | T1110.003, T1078 | [investigations/03-password-spray.md](investigations/03-password-spray.md) |
| Mass file download and data staging | Large-scale SharePoint or OneDrive access patterns that look like bulk collection before exfiltration or staging. | T1213, T1567.002 | [investigations/02-sharepoint-mass-download.md](investigations/02-sharepoint-mass-download.md) |

## Detections

| Rule name | MITRE tactic | MITRE technique ID | Data source | Description | Severity |
| --- | --- | --- | --- | --- | --- |
| `password-spray.kql` | Initial Access | T1110.003 | `SigninLogs` | Flags repeated authentication failures across many users from a small set of sources, with enough structure to separate spray behavior from normal user lockouts. | High |
| `impossible-travel.kql` | Initial Access | T1078 | `SigninLogs` | Highlights successful sign-ins that are hard to reconcile with the travel pattern or geolocation history of the same account. | Medium |
| `after-hours-leadership-signin.kql` | Initial Access | T1078 | `SigninLogs`, `IdentityInfo` | Looks for sign-ins to leadership accounts outside the expected time window for those users. | Medium |
| `malicious-inbox-rule.kql` | Persistence, Collection | T1114.003 | `OfficeActivity` | Detects inbox rule creation or forwarding changes that can hide mail, redirect mail, or keep post-compromise access alive. | High |
| `bec-correlation-signin-to-inbox-rule.kql` | Initial Access, Persistence | T1078, T1114.003 | `SigninLogs`, `OfficeActivity` | Correlates suspicious sign-in activity with mailbox rule activity to surface a likely BEC chain. | High |
| `spo-mass-download.kql` | Collection | T1213 | `OfficeActivity` | Flags bulk SharePoint or OneDrive access patterns that suggest data harvesting or staging. | High |
| `spo-anonymous-sharing.kql` | Exfiltration | T1567.002 | `OfficeActivity` | Finds sharing events that move content from internal-only access toward anonymous or externally reachable links. | Medium |

## Repo layout

| Path | What lives here |
| --- | --- |
| `docs/` | Architecture notes, setup steps, threat model, and lessons learned. |
| `scripts/` | PowerShell simulations and the script index. |
| `data/` | Synthetic user seed data and its schema notes. |
| `detections/` | Sentinel analytic rules and detection index. |
| `hunting/` | Ad-hoc hunting queries grouped by domain. |
| `investigations/` | Investigation writeups that follow a shared format. |

## How to use this

Clone the repo:

```bash
git clone https://github.com/thesunnynguyen/m365-detection-lab.git
cd m365-detection-lab
```

Prerequisites:

- PowerShell 7
- Az module
- Microsoft.Graph module
- An isolated Microsoft 365 E5 tenant

The working setup steps live in [docs/setup.md](docs/setup.md). Start there after you clone the repo.

## What is not in scope

- No endpoint or Microsoft Defender for Endpoint coverage in this iteration
- No Intune configuration or telemetry
- No adversary-in-the-middle simulation
- No Microsoft Defender for Identity deployment

## Credits / references

- MITRE ATT&CK: https://attack.mitre.org/
- Microsoft Sentinel documentation: https://learn.microsoft.com/azure/sentinel/
- Microsoft Defender XDR documentation: https://learn.microsoft.com/microsoft-365/security/defender/
- Microsoft Sentinel GitHub repo: https://github.com/Azure/Azure-Sentinel
- Microsoft 365 Defender hunting queries: https://github.com/microsoft/Microsoft-365-Defender-Hunting-Queries
- OTRF Threat Hunter Playbook: https://github.com/OTRF/ThreatHunter-Playbook
- CISA BEC alert: https://www.cisa.gov/news-events/alerts/2015/06/24/business-email-compromise-continues-swindle-and-defraud-us-businesses
- FBI IC3 BEC PSA: https://www.ic3.gov/PSA/2024/PSA240911
