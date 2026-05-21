# Architecture

This lab uses a synthetic Microsoft 365 tenant to generate realistic identity, email, and collaboration telemetry for detection engineering practice.

The flow is:

1. PowerShell scripts create users, sign-in patterns, mailbox activity, SharePoint activity, and alert-enabling behavior.
2. Microsoft 365 services emit audit and activity logs from Entra ID, Exchange Online, SharePoint, and OneDrive.
3. Diagnostic settings and Defender connectors forward the telemetry into Microsoft Sentinel.
4. Sentinel writes the data into a Log Analytics workspace with a 1 GB daily cap.
5. KQL analytics rules and hunting queries query those tables for the three lab scenarios.

## Data flow

```text
                           +----------------------+
                           |  Synthetic users and |
                           |  attack simulations  |
                           |  (PowerShell)        |
                           +----------+-----------+
                                      |
                                      v
     +----------------------+   +-------------------+   +----------------------+
     | Entra ID sign-ins    |   | Exchange Online   |   | SharePoint / OneDrive |
     | AuditLogs / SigninLogs|  | OfficeActivity    |   | OfficeActivity        |
     +----------+-----------+   +---------+---------+   +----------+-----------+
                |                         |                         |
                +-----------+-------------+-------------+-----------+
                            |                           |
                            v                           v
                 +------------------------------------------------+
                 | Diagnostic settings and Defender connectors    |
                 +---------------------------+--------------------+
                                             |
                                             v
                 +------------------------------------------------+
                 | Microsoft Sentinel / Log Analytics workspace   |
                 | Daily cap: 1 GB                                |
                 +---------------------------+--------------------+
                                             |
                                             v
                 +------------------------------------------------+
                 | KQL detections and hunting queries             |
                 +------------------------------------------------+
```

## Notes

- The workspace cap matters because it forces the lab to be selective about what it generates and what it keeps.
- The scripts in `scripts/` are intentionally scenario-driven rather than broad synthetic traffic generators.
- The detection content in `detections/` should map directly to the telemetry the simulation scripts create.
- The hunting content in `hunting/` is where I keep ad-hoc questions that are useful during triage but are not mature enough to ship as scheduled analytics rules.

