# Threat model

This lab focuses on three attack paths that are common in Microsoft 365 environments and especially relevant to professional services and accounting firms: business email compromise, password spray and credential abuse, and SharePoint/OneDrive data harvesting.

These organizations depend on email trust, finance workflows, and document collaboration. That makes them attractive targets for account takeover, payment redirection, and quiet data theft. CISA's BEC alert, published with FS-ISAC and federal law enforcement, and the FBI IC3 BEC reporting both show that this is a recurring fraud pattern in organizations that move money or sit close to financial workflows.

## Why these scenarios matter

Professional services and accounting firms often sit in the middle of client communication, invoices, contracts, tax documents, and approval chains. A small mailbox compromise can expose enough context to impersonate an executive, redirect a payment, or harvest documents that create a second-stage intrusion path.

The financial-services angle matters because the same mailbox and collaboration patterns used by accounting firms are also present in firms that move money or advise clients who do. That is why mailbox persistence, suspicious sign-ins, and bulk file access are high-value behaviors to model together.

## Scenario 1: Business email compromise

The lab models a phishing or credential-abuse path that leads to mailbox control, inbox-rule persistence, and data theft.

Likely technique coverage:

| Behavior | MITRE technique |
| --- | --- |
| Initial credential abuse | T1078 Valid Accounts |
| Password guessing or spray | T1110.003 Password Spraying |
| Inbox rule or forwarding persistence | T1114.003 Email Forwarding Rule |
| Mail collection and exfiltration | T1114 Email Collection |

Detection goals:

- Spot suspicious sign-ins that precede mailbox-rule changes
- Identify inbox rules or forwarding changes that hide or redirect mail
- Correlate sign-in and mailbox activity into one incident path

## Scenario 2: Password spray and credential abuse

The lab models repeated login attempts across a population of synthetic users with a small set of sources and a mix of failure and success.

Likely technique coverage:

| Behavior | MITRE technique |
| --- | --- |
| Repeated authentication attempts | T1110.003 Password Spraying |
| Follow-on access with a valid account | T1078 Valid Accounts |

Detection goals:

- Separate noisy user mistakes from true spray activity
- Track source IPs, user agents, and account clusters
- Flag successful sign-ins that follow the spray window

## Scenario 3: SharePoint and OneDrive mass download

The lab models bulk file access that looks like collection or staging before exfiltration.

Likely technique coverage:

| Behavior | MITRE technique |
| --- | --- |
| Bulk file access from repositories | T1213 Data from Information Repositories |
| Cloud-based exfiltration or public link misuse | T1567.002 Exfiltration to Cloud Storage |

Detection goals:

- Detect abnormal download volume or rapid access patterns
- Flag sharing changes that move content outside the expected trust boundary
- Correlate identity context with the collaboration event

## What I am explicitly testing

- Can I describe a realistic Microsoft 365 attack path from telemetry alone?
- Can I write detections that explain why they fired?
- Can I move between identity, email, and collaboration data without losing the thread of the investigation?

## References

- CISA: https://www.cisa.gov/news-events/alerts/2015/06/24/business-email-compromise-continues-swindle-and-defraud-us-businesses
- FBI IC3: https://www.ic3.gov/PSA/2024/PSA240911
- MITRE ATT&CK: https://attack.mitre.org/
